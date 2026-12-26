package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Flow states.
const (
	StateCreated   = "created"
	StateEmailSent = "email_sent"
	StateConfirmed = "confirmed"
	StateClaimed   = "claimed"
	StateFailed    = "failed"
	StateDenied    = "denied"
)

// Flow kinds.
const (
	KindBuy     = "buy"
	KindRestore = "restore"
)

// Timing constants (seconds).
const (
	FlowTTL        = 24 * 3600
	ClaimRetryTTL  = 5 * 60
	flowRetention  = 7 * 24 * 3600
	maxCodeRetries = 3
)

// ErrCodeCollision means a unique activation code could not be generated.
var ErrCodeCollision = errors.New("activation code collision")

// Flow is a row of the flows table.
type Flow struct {
	ID            string
	AppID         string
	Kind          string
	State         string
	Challenge     []byte
	DeviceLabel   string
	ByAdmin       bool
	Email         string
	LicenseID     string
	PaymentID     string
	PayURL        string
	ConfirmHash   []byte
	Code          string
	CodeExpiresAt int64
	ClaimDev      []byte
	ClaimedAt     int64
	CreatedAt     int64
	ExpiresAt     int64
}

const flowCols = `id, app_id, kind, state, challenge, device_label, by_admin, email, license_id, payment_id, pay_url,
	confirm_hash, code, code_expires_at, claim_dev, claimed_at, created_at, expires_at`

func scanFlow(row interface{ Scan(...any) error }) (Flow, error) {
	var f Flow
	var email, lic, pid, purl, code sql.NullString
	var codeExp, claimedAt sql.NullInt64
	var admin int
	err := row.Scan(&f.ID, &f.AppID, &f.Kind, &f.State, &f.Challenge, &f.DeviceLabel, &admin, &email, &lic, &pid, &purl,
		&f.ConfirmHash, &code, &codeExp, &f.ClaimDev, &claimedAt, &f.CreatedAt, &f.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrNotFound
	}
	f.ByAdmin = admin == 1
	f.Email, f.LicenseID, f.PaymentID, f.PayURL, f.Code = email.String, lic.String, pid.String, purl.String, code.String
	f.CodeExpiresAt, f.ClaimedAt = codeExp.Int64, claimedAt.Int64
	return f, err
}

func (s *Store) flowWhere(ctx context.Context, where string, args ...any) (Flow, error) {
	return scanFlow(s.db.QueryRowContext(ctx, "SELECT "+flowCols+" FROM flows WHERE "+where, args...))
}

// StartFlow stores a new flow. It also purges long-expired flows.
func (s *Store) StartFlow(ctx context.Context, f Flow) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM flows WHERE expires_at < ?", f.CreatedAt-flowRetention); err != nil {
			return err
		}
		var email, confirm any
		if f.Email != "" {
			email = f.Email
		}
		if len(f.ConfirmHash) > 0 {
			confirm = f.ConfirmHash
		}
		admin := 0
		if f.ByAdmin {
			admin = 1
		}
		if confirm != nil && f.Kind == KindRestore && f.Email != "" {
			// One active restore per address: the new link replaces the older ones.
			if _, err := tx.ExecContext(ctx, `UPDATE flows SET confirm_hash = NULL
				WHERE email = ? AND kind = 'restore' AND state = 'email_sent'`, f.Email); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO flows (id, app_id, kind, state, challenge, device_label, by_admin, email, confirm_hash, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.ID, f.AppID, f.Kind, f.State, f.Challenge, f.DeviceLabel, admin, email, confirm, f.CreatedAt, f.ExpiresAt)
		if err != nil && strings.Contains(err.Error(), "UNIQUE") {
			return ErrConflict
		}
		return err
	})
}

// FlowByID returns a flow by id.
func (s *Store) FlowByID(ctx context.Context, id string) (Flow, error) {
	return s.flowWhere(ctx, "id = ?", id)
}

// FlowByConfirmHash returns a restore flow by the hash of its link token.
func (s *Store) FlowByConfirmHash(ctx context.Context, h []byte) (Flow, error) {
	return s.flowWhere(ctx, "confirm_hash = ? AND kind = 'restore'", h)
}

// SetFlowEmail stores the e-mail of a flow that has no payment yet and moves it
// to email_sent. For restore flows a non-nil confirmHash arms a new link and
// disarms the links of other pending restores for the same address. With a nil
// confirmHash (no mail was sent) an existing link stays valid as long as the
// address did not change.
func (s *Store) SetFlowEmail(ctx context.Context, id, email string, confirmHash []byte) (bool, error) {
	email = NormalizeEmail(email)
	changed := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var confirm any
		if len(confirmHash) > 0 {
			confirm = confirmHash
		}
		res, err := tx.ExecContext(ctx, `UPDATE flows SET email = ?, state = 'email_sent',
			confirm_hash = COALESCE(?, CASE WHEN email = ? THEN confirm_hash END)
			WHERE id = ? AND state IN ('created', 'email_sent') AND payment_id IS NULL`, email, confirm, email, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		changed = n == 1
		if changed && confirm != nil {
			_, err = tx.ExecContext(ctx, `UPDATE flows SET confirm_hash = NULL
				WHERE email = ? AND kind = 'restore' AND id != ? AND state = 'email_sent'`, email, id)
		}
		return err
	})
	return changed, err
}

// SetFlowPayment records the payment created for a buy flow. It returns false
// if a payment was already stored (the caller must then use the stored one).
func (s *Store) SetFlowPayment(ctx context.Context, id, paymentID, payURL string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE flows SET payment_id = ?, pay_url = ?
		WHERE id = ? AND kind = 'buy' AND state = 'email_sent' AND payment_id IS NULL`, paymentID, payURL, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// FailFlow marks a pending flow failed (for example a canceled payment).
func (s *Store) FailFlow(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE flows SET state = 'failed' WHERE id = ? AND state IN ('created', 'email_sent')", id)
	return err
}

// PendingPayments returns buy flows that wait for a payment result: a payment
// was created, the flow is not closed and not expired, and it was created after
// sinceCreated. Newest first, at most limit rows. The rows are read completely
// before the method returns, so the caller may make network calls afterwards.
func (s *Store) PendingPayments(ctx context.Context, now, sinceCreated int64, limit int) ([]Flow, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+flowCols+` FROM flows
		WHERE kind = 'buy' AND state = 'email_sent' AND payment_id IS NOT NULL AND payment_id <> ''
		AND created_at > ? AND expires_at > ? ORDER BY created_at DESC LIMIT ?`, sinceCreated, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Flow
	for rows.Next() {
		f, err := scanFlow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// DenyRestore cancels a restore that was not claimed yet (waiting or already
// confirmed): the flow becomes denied, its code and link are removed. It returns
// the number of changed flows; 0 means the restore was already claimed or closed.
func (s *Store) DenyRestore(ctx context.Context, confirmHash []byte) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE flows SET state = 'denied', confirm_hash = NULL, code = NULL, code_expires_at = NULL
		WHERE confirm_hash = ? AND kind = 'restore' AND state IN ('email_sent', 'confirmed')`, confirmHash)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// setCode stores a fresh unique code on the flow, retrying on collisions.
func setCode(ctx context.Context, tx *sql.Tx, id string, gen func() (string, error), set string, args ...any) (string, error) {
	for i := 0; i < maxCodeRetries; i++ {
		code, err := gen()
		if err != nil {
			return "", err
		}
		a := append(append([]any{}, args...), code, id)
		_, err = tx.ExecContext(ctx, "UPDATE flows SET "+set+", code = ? WHERE id = ?", a...)
		if err == nil {
			return code, nil
		}
		if !strings.Contains(err.Error(), "UNIQUE") {
			return "", err
		}
	}
	return "", ErrCodeCollision
}

// ConfirmRestore confirms a restore link. It is idempotent: pressing the button
// again returns the same confirmed flow.
func (s *Store) ConfirmRestore(ctx context.Context, confirmHash []byte, product string, now int64, gen func() (string, error)) (Flow, error) {
	var out Flow
	err := s.tx(ctx, func(tx *sql.Tx) error {
		f, err := scanFlow(tx.QueryRowContext(ctx, "SELECT "+flowCols+" FROM flows WHERE confirm_hash = ? AND kind = 'restore'", confirmHash))
		if err != nil {
			return err
		}
		out = f
		if f.ExpiresAt <= now {
			return ErrExpired
		}
		if f.State != StateEmailSent {
			return nil // already confirmed or claimed: show the same page
		}
		var lic string
		err = tx.QueryRowContext(ctx, `SELECT id FROM licenses WHERE email = ? AND product = ? AND status = 'active'
			ORDER BY created_at, rowid LIMIT 1`, f.Email, product).Scan(&lic)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, "UPDATE flows SET state = 'failed' WHERE id = ?", f.ID); err != nil {
				return err
			}
			out.State = StateFailed
			return nil
		}
		if err != nil {
			return err
		}
		code, err := setCode(ctx, tx, f.ID, gen,
			"state = 'confirmed', license_id = ?, code_expires_at = ?, expires_at = ?", lic, now+FlowTTL, now+FlowTTL)
		if err != nil {
			return err
		}
		out.State, out.LicenseID, out.Code, out.CodeExpiresAt, out.ExpiresAt = StateConfirmed, lic, code, now+FlowTTL, now+FlowTTL
		return nil
	})
	return out, err
}

// FulfillParams describes a verified payment.
type FulfillParams struct {
	PaymentID string
	Email     string
	Product   string
	FlowID    string
	Now       int64
	NewID     string
	Gen       func() (string, error)
}

// FulfillResult tells which side effects happened.
type FulfillResult struct {
	Inserted      bool   // a new license was created
	FlowConfirmed bool   // this call confirmed the flow
	Code          string // activation code (only when FlowConfirmed)
}

// FulfillPayment creates the license for a verified payment (idempotent) and
// confirms the matching flow if it is still open.
func (s *Store) FulfillPayment(ctx context.Context, p FulfillParams) (FulfillResult, error) {
	var res FulfillResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		res.Inserted, err = insertLicense(ctx, tx, License{ID: p.NewID, Email: p.Email, Product: p.Product, DeviceLimit: 3,
			Source: "yookassa", SourceRef: p.PaymentID, CreatedAt: p.Now})
		if err != nil {
			return err
		}
		if p.FlowID == "" {
			return nil
		}
		var lic string
		if err := tx.QueryRowContext(ctx, "SELECT id FROM licenses WHERE source = 'yookassa' AND source_ref = ?", p.PaymentID).Scan(&lic); err != nil {
			return err
		}
		var state string
		var exp int64
		err = tx.QueryRowContext(ctx, "SELECT state, expires_at FROM flows WHERE id = ? AND payment_id = ?", p.FlowID, p.PaymentID).Scan(&state, &exp)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if (state != StateCreated && state != StateEmailSent) || exp <= p.Now {
			return nil
		}
		code, err := setCode(ctx, tx, p.FlowID, p.Gen,
			"state = 'confirmed', license_id = ?, code_expires_at = ?, expires_at = ?", lic, p.Now+FlowTTL, p.Now+FlowTTL)
		if err != nil {
			return err
		}
		res.FlowConfirmed, res.Code = true, code
		return nil
	})
	return res, err
}

// ClaimStatus is the result of polling a flow.
type ClaimStatus string

// Claim statuses.
const (
	ClaimPending ClaimStatus = "pending"
	ClaimFailed  ClaimStatus = "failed"
	ClaimExpired ClaimStatus = "expired"
	ClaimOK      ClaimStatus = "ok"
)

// ClaimFlow lets the app that created the flow collect its token.
func (s *Store) ClaimFlow(ctx context.Context, challenge []byte, p DeviceParams) (ClaimStatus, DeviceResult, error) {
	status := ClaimExpired
	var res DeviceResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		f, err := scanFlow(tx.QueryRowContext(ctx, "SELECT "+flowCols+" FROM flows WHERE challenge = ?", challenge))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		switch f.State {
		case StateFailed, StateDenied:
			status = ClaimFailed
		case StateCreated, StateEmailSent:
			if f.ExpiresAt > p.Now {
				status = ClaimPending
			}
		case StateClaimed:
			if bytes.Equal(f.ClaimDev, p.DevicePubkey) && p.Now-f.ClaimedAt <= ClaimRetryTTL {
				if res, err = reissue(ctx, tx, f.LicenseID, p); err != nil {
					return err
				}
				status = ClaimOK
			}
		case StateConfirmed:
			if f.ExpiresAt <= p.Now {
				return nil
			}
			if res, err = registerDevice(ctx, tx, f.LicenseID, p); err != nil {
				return err
			}
			if err := markClaimed(ctx, tx, f.ID, p); err != nil {
				return err
			}
			status = ClaimOK
		}
		return nil
	})
	if err != nil {
		return "", DeviceResult{}, err
	}
	return status, res, nil
}

// reissue answers a repeated claim without touching the devices.
func reissue(ctx context.Context, tx *sql.Tx, licenseID string, p DeviceParams) (DeviceResult, error) {
	var res DeviceResult
	l, err := loadLicense(ctx, tx, licenseID)
	if err != nil {
		return res, err
	}
	if l.Status != "active" {
		return res, ErrLicenseRevoked
	}
	res.License = l
	err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices WHERE license_id = ? AND revoked_at IS NULL", l.ID).Scan(&res.DevicesUsed)
	return res, err
}

func markClaimed(ctx context.Context, tx *sql.Tx, id string, p DeviceParams) error {
	_, err := tx.ExecContext(ctx, "UPDATE flows SET state = 'claimed', claim_dev = ?, claimed_at = ?, code = NULL, code_expires_at = NULL WHERE id = ?",
		p.DevicePubkey, p.Now, id)
	return err
}

// ActivateCode exchanges an activation code (already normalized) for a device registration.
func (s *Store) ActivateCode(ctx context.Context, code string, p DeviceParams) (DeviceResult, error) {
	var res DeviceResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var id, lic string
		err := tx.QueryRowContext(ctx, "SELECT id, license_id FROM flows WHERE code = ? AND state = 'confirmed' AND code_expires_at > ?", code, p.Now).Scan(&id, &lic)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidCode
		}
		if err != nil {
			return err
		}
		if res, err = registerDevice(ctx, tx, lic, p); err != nil {
			return err
		}
		return markClaimed(ctx, tx, id, p)
	})
	return res, err
}

// DeviceInfo describes a device row for administrators.
type DeviceInfo struct {
	ID         int64
	Label      string
	LastSeenAt int64
	RevokedAt  int64
}

// LicenseInfo is a license with its devices.
type LicenseInfo struct {
	License License
	Devices []DeviceInfo
}

// FindQuery selects licenses; exactly one field is used.
type FindQuery struct {
	Email, PaymentID, LicenseID, Purchase string
}

// FindLicenses searches licenses for the admin CLI.
func (s *Store) FindLicenses(ctx context.Context, q FindQuery) ([]LicenseInfo, error) {
	var where string
	var arg any
	switch {
	case q.Email != "":
		where, arg = "email = ?", NormalizeEmail(q.Email)
	case q.PaymentID != "":
		where, arg = "source = 'yookassa' AND source_ref = ?", q.PaymentID
	case q.Purchase != "":
		where, arg = "source = 'rustore' AND source_ref = ?", q.Purchase
	case q.LicenseID != "":
		where, arg = "id = ?", q.LicenseID
	default:
		return nil, errors.New("empty query")
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM licenses WHERE "+where+" ORDER BY created_at, rowid", arg)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var out []LicenseInfo
	for _, id := range ids {
		l, err := loadLicense(ctx, s.db, id)
		if err != nil {
			return nil, err
		}
		info := LicenseInfo{License: l}
		drows, err := s.db.QueryContext(ctx, "SELECT id, COALESCE(label, ''), last_seen_at, COALESCE(revoked_at, 0) FROM devices WHERE license_id = ? ORDER BY id", id)
		if err != nil {
			return nil, err
		}
		for drows.Next() {
			var d DeviceInfo
			if err := drows.Scan(&d.ID, &d.Label, &d.LastSeenAt, &d.RevokedAt); err != nil {
				drows.Close()
				return nil, err
			}
			info.Devices = append(info.Devices, d)
		}
		if err := drows.Err(); err != nil {
			drows.Close()
			return nil, err
		}
		drows.Close()
		out = append(out, info)
	}
	return out, nil
}
