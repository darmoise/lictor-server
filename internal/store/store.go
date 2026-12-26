// Package store is the SQLite storage layer.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

//go:embed schema.sql
var schema string

const schemaVersion = 2

// Limits for device evictions per license.
const (
	MaxEvictions   = 5
	EvictionWindow = 30 * 24 * 3600 // seconds; also how long an evicted device may reclaim
)

// Errors returned by Store methods.
var (
	ErrInvalidCode    = errors.New("invalid activation code")
	ErrEvictionLimit  = errors.New("eviction limit reached")
	ErrNotFound       = errors.New("not found")
	ErrDeviceRevoked  = errors.New("device revoked")
	ErrLicenseRevoked = errors.New("license revoked")
	ErrExpired        = errors.New("expired")
	ErrConflict       = errors.New("conflict")
)

// Store wraps the database.
type Store struct{ db *sql.DB }

// License is a row of the licenses table.
type License struct {
	ID                 string
	Email              string
	Product            string
	DeviceLimit        int
	Source             string
	SourceRef          string
	Note               string
	Status             string
	CreatedAt          int64
	PurchaseSecretHash []byte
}

// NewID returns a random UUID (version 4).
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// NormalizeEmail trims and lowercases an address.
func NormalizeEmail(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	// One connection: all work is serialized in-process, no lock upgrades.
	db.SetMaxOpenConns(1)
	fail := func(err error) (*Store, error) {
		db.Close()
		return nil, err
	}
	var ver int
	if err := db.QueryRow("PRAGMA user_version").Scan(&ver); err != nil {
		return fail(err)
	}
	if ver > schemaVersion {
		return fail(fmt.Errorf("database schema version %d is newer than supported %d", ver, schemaVersion))
	}
	if _, err := db.Exec(schema); err != nil {
		return fail(fmt.Errorf("apply schema: %w", err))
	}
	// Databases created by schema version 1 lack this column.
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('licenses') WHERE name = 'purchase_secret_hash'").Scan(&n); err != nil {
		return fail(err)
	}
	if n == 0 {
		if _, err := db.Exec("ALTER TABLE licenses ADD COLUMN purchase_secret_hash BLOB"); err != nil {
			return fail(err)
		}
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks that the database answers a trivial query (2 s timeout).
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var one int
	return s.db.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// Backup writes a consistent copy of the database to path (VACUUM INTO).
func (s *Store) Backup(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path)
	return err
}

func (s *Store) tx(ctx context.Context, f func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func insertLicense(ctx context.Context, x execer, l License) (bool, error) {
	if l.DeviceLimit < 1 {
		l.DeviceLimit = 3
	}
	var note any
	if l.Note != "" {
		note = l.Note
	}
	var secret any
	if len(l.PurchaseSecretHash) > 0 {
		secret = l.PurchaseSecretHash
	}
	res, err := x.ExecContext(ctx, `INSERT INTO licenses (id, email, product, device_limit, source, source_ref, note, status, created_at, purchase_secret_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?) ON CONFLICT (source, source_ref) DO NOTHING`,
		l.ID, NormalizeEmail(l.Email), l.Product, l.DeviceLimit, l.Source, l.SourceRef, note, l.CreatedAt, secret)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// InsertLicense inserts a license; inserted is false if (source, source_ref) exists.
func (s *Store) InsertLicense(ctx context.Context, l License) (inserted bool, err error) {
	return insertLicense(ctx, s.db, l)
}

// RevokeLicense marks a license revoked.
func (s *Store) RevokeLicense(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE licenses SET status = 'revoked' WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeDevice revokes one device row of a license. An administrator revocation
// is stored with revoked_at = 1 so that the device is never offered a reclaim.
func (s *Store) RevokeDevice(ctx context.Context, licenseID string, deviceRow int64) error {
	res, err := s.db.ExecContext(ctx, "UPDATE devices SET revoked_at = 1 WHERE id = ? AND license_id = ?", deviceRow, licenseID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetEmail changes the e-mail address of a license.
func (s *Store) SetEmail(ctx context.Context, licenseID, email string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE licenses SET email = ? WHERE id = ?", NormalizeEmail(email), licenseID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// HasActiveLicense reports whether an active license exists for (email, product).
func (s *Store) HasActiveLicense(ctx context.Context, email, product string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM licenses WHERE email = ? AND product = ? AND status = 'active'",
		NormalizeEmail(email), product).Scan(&n)
	return n > 0, err
}

// DeviceParams identifies the device being registered.
type DeviceParams struct {
	DevicePubkey []byte
	Label        string
	Now          int64
}

// DeviceResult is the outcome of registering a device.
type DeviceResult struct {
	License     License
	DevicesUsed int
	Replaced    bool
}

type querier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func loadLicense(ctx context.Context, q querier, id string) (License, error) {
	var l License
	var note sql.NullString
	err := q.QueryRowContext(ctx, `SELECT id, email, product, device_limit, source, source_ref, note, status, created_at, purchase_secret_hash
		FROM licenses WHERE id = ?`, id).
		Scan(&l.ID, &l.Email, &l.Product, &l.DeviceLimit, &l.Source, &l.SourceRef, &note, &l.Status, &l.CreatedAt, &l.PurchaseSecretHash)
	if errors.Is(err, sql.ErrNoRows) {
		return l, ErrNotFound
	}
	l.Note = note.String
	return l, err
}

// registerDevice registers a device for an active license inside tx.
func registerDevice(ctx context.Context, tx *sql.Tx, licenseID string, p DeviceParams) (DeviceResult, error) {
	var res DeviceResult
	l, err := loadLicense(ctx, tx, licenseID)
	if err != nil {
		return res, err
	}
	if l.Status != "active" {
		return res, ErrLicenseRevoked
	}
	res.License = l
	if res.Replaced, err = activateDevice(ctx, tx, &res.License, p); err != nil {
		return res, err
	}
	err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices WHERE license_id = ? AND revoked_at IS NULL", l.ID).Scan(&res.DevicesUsed)
	return res, err
}

func activateDevice(ctx context.Context, tx *sql.Tx, l *License, p DeviceParams) (replaced bool, err error) {
	var devID int64
	var revokedAt sql.NullInt64
	err = tx.QueryRowContext(ctx, "SELECT id, revoked_at FROM devices WHERE license_id = ? AND device_pubkey = ?", l.ID, p.DevicePubkey).
		Scan(&devID, &revokedAt)
	known := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if known && !revokedAt.Valid {
		_, err = tx.ExecContext(ctx, "UPDATE devices SET last_seen_at = ?, label = COALESCE(NULLIF(?, ''), label) WHERE id = ?", p.Now, p.Label, devID)
		return false, err
	}
	var active int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices WHERE license_id = ? AND revoked_at IS NULL", l.ID).Scan(&active); err != nil {
		return false, err
	}
	if active >= l.DeviceLimit {
		var recent int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM evictions WHERE license_id = ? AND ts > ?", l.ID, p.Now-EvictionWindow).Scan(&recent); err != nil {
			return false, err
		}
		if recent >= MaxEvictions {
			return false, ErrEvictionLimit
		}
		var victim int64
		if err := tx.QueryRowContext(ctx, "SELECT id FROM devices WHERE license_id = ? AND revoked_at IS NULL ORDER BY last_seen_at, activated_at, id LIMIT 1", l.ID).Scan(&victim); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE devices SET revoked_at = ? WHERE id = ?", p.Now, victim); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO evictions (license_id, ts) VALUES (?, ?)", l.ID, p.Now); err != nil {
			return false, err
		}
		replaced = true
	}
	if known {
		_, err = tx.ExecContext(ctx, "UPDATE devices SET revoked_at = NULL, last_seen_at = ?, label = COALESCE(NULLIF(?, ''), label) WHERE id = ?", p.Now, p.Label, devID)
	} else {
		var label any
		if p.Label != "" {
			label = p.Label
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO devices (license_id, device_pubkey, label, activated_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
			l.ID, p.DevicePubkey, label, p.Now, p.Now)
	}
	return replaced, err
}

// Refresh checks license and device state and updates last_seen_at. It returns
// the license product on success. When the device is revoked, reclaimable tells
// whether it was evicted recently enough to be reclaimed.
func (s *Store) Refresh(ctx context.Context, licenseID string, devicePubkey []byte, now int64) (product string, reclaimable bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(ctx, "SELECT product, status FROM licenses WHERE id = ?", licenseID).Scan(&product, &status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if status != "active" {
			return ErrLicenseRevoked
		}
		var id int64
		var revoked sql.NullInt64
		err = tx.QueryRowContext(ctx, "SELECT id, revoked_at FROM devices WHERE license_id = ? AND device_pubkey = ?", licenseID, devicePubkey).Scan(&id, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revoked.Valid {
			reclaimable = revoked.Int64 > now-EvictionWindow
			return ErrDeviceRevoked
		}
		_, err = tx.ExecContext(ctx, "UPDATE devices SET last_seen_at = ? WHERE id = ?", now, id)
		return err
	})
	return product, reclaimable, err
}

// Reclaim re-registers a recently evicted device (or just refreshes an active one).
func (s *Store) Reclaim(ctx context.Context, licenseID string, p DeviceParams) (DeviceResult, error) {
	var res DeviceResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, "SELECT revoked_at FROM devices WHERE license_id = ? AND device_pubkey = ?", licenseID, p.DevicePubkey).Scan(&revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		l, err := loadLicense(ctx, tx, licenseID)
		if err != nil {
			return err
		}
		if l.Status != "active" {
			return ErrLicenseRevoked
		}
		if revoked.Valid && revoked.Int64 <= p.Now-EvictionWindow {
			return ErrDeviceRevoked
		}
		res, err = registerDevice(ctx, tx, licenseID, p)
		return err
	})
	return res, err
}

// AddDevice registers a device for a license (used by the RuStore import).
func (s *Store) AddDevice(ctx context.Context, licenseID string, p DeviceParams) (DeviceResult, error) {
	var res DeviceResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		res, err = registerDevice(ctx, tx, licenseID, p)
		return err
	})
	return res, err
}

// LicenseBySource returns the license for (source, source_ref).
func (s *Store) LicenseBySource(ctx context.Context, source, ref string) (License, error) {
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT id FROM licenses WHERE source = ? AND source_ref = ?", source, ref).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return License{}, ErrNotFound
	}
	if err != nil {
		return License{}, err
	}
	return loadLicense(ctx, s.db, id)
}

// ImportLicense creates the license of an imported purchase (idempotent) and
// registers the device in one transaction.
func (s *Store) ImportLicense(ctx context.Context, l License, p DeviceParams) (DeviceResult, error) {
	var res DeviceResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := insertLicense(ctx, tx, l); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRowContext(ctx, "SELECT id FROM licenses WHERE source = ? AND source_ref = ?", l.Source, l.SourceRef).Scan(&id); err != nil {
			return err
		}
		var err error
		res, err = registerDevice(ctx, tx, id, p)
		return err
	})
	return res, err
}

// CountDevices returns active and total device rows for a license (used by tests).
func (s *Store) CountDevices(ctx context.Context, licenseID string) (active, total int, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(revoked_at IS NULL), 0), COUNT(*) FROM devices WHERE license_id = ?", licenseID).Scan(&active, &total)
	return
}

// Now returns the current unix time in seconds.
func Now() int64 { return time.Now().Unix() }
