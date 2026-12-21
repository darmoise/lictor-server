package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestInsertIdempotent(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	l := License{ID: NewID(), Email: " User@Example.com ", Product: "premium", Source: "yookassa", SourceRef: "p1", CreatedAt: 1}
	ok, err := s.InsertLicense(ctx, l)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	l.ID = NewID()
	ok, err = s.InsertLicense(ctx, l)
	if err != nil || ok {
		t.Fatal("duplicate must not insert", ok, err)
	}
	has, _ := s.HasActiveLicense(ctx, "user@example.com", "premium")
	if !has {
		t.Fatal("email must be normalized")
	}
}

func TestNewIDFormat(t *testing.T) {
	id := NewID()
	if len(id) != 36 || id[14] != '4' {
		t.Fatalf("bad uuid %s", id)
	}
}

func TestOpenSchemaV1Database(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`
CREATE TABLE licenses (id TEXT PRIMARY KEY, email TEXT NOT NULL, product TEXT NOT NULL, device_limit INTEGER NOT NULL DEFAULT 3,
  source TEXT NOT NULL, source_ref TEXT NOT NULL, note TEXT, status TEXT NOT NULL DEFAULT 'active', created_at INTEGER NOT NULL, UNIQUE (source, source_ref));
CREATE TABLE recovery_codes (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT, product TEXT, code_hmac BLOB, expires_at INTEGER, attempts INTEGER DEFAULT 0, used_at INTEGER, created_at INTEGER);
INSERT INTO licenses (id, email, product, source, source_ref, created_at) VALUES ('l1', 'user@example.com', 'premium', 'manual', 'x', 1);
PRAGMA user_version = 1;`)
	if err != nil {
		t.Fatal(err)
	}
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var ver int
	s.db.QueryRow("PRAGMA user_version").Scan(&ver)
	if ver != 2 {
		t.Fatalf("user_version %d", ver)
	}
	var n int
	s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'recovery_codes'").Scan(&n)
	if n != 0 {
		t.Fatal("recovery_codes must be dropped")
	}
	if has, _ := s.HasActiveLicense(context.Background(), "user@example.com", "premium"); !has {
		t.Fatal("licenses must survive")
	}
	err = s.StartFlow(context.Background(), Flow{ID: "f1", AppID: "app1", Kind: KindBuy, State: StateCreated, Challenge: make([]byte, 32), CreatedAt: 1, ExpiresAt: 2})
	if err != nil {
		t.Fatalf("flows must work: %v", err)
	}
	if err := s.StartFlow(context.Background(), Flow{ID: "f2", AppID: "app1", Kind: KindBuy, State: StateCreated, Challenge: make([]byte, 32), CreatedAt: 1, ExpiresAt: 2}); err != ErrConflict {
		t.Fatalf("duplicate challenge: %v", err)
	}
	s.Close()
	s2, err := Open(path) // opening twice is idempotent
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}

func TestStartFlowPurgesOldFlows(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	old := Flow{ID: "old", AppID: "a", Kind: KindBuy, State: StateCreated, Challenge: []byte{1}, CreatedAt: 1, ExpiresAt: 100}
	if err := s.StartFlow(ctx, old); err != nil {
		t.Fatal(err)
	}
	now := int64(100 + flowRetention + 10)
	if err := s.StartFlow(ctx, Flow{ID: "new", AppID: "a", Kind: KindBuy, State: StateCreated, Challenge: []byte{2}, CreatedAt: now, ExpiresAt: now + FlowTTL}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FlowByID(ctx, "old"); err != ErrNotFound {
		t.Fatalf("old flow must be purged: %v", err)
	}
}
