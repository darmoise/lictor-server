CREATE TABLE IF NOT EXISTS licenses (
  id                   TEXT PRIMARY KEY,
  email                TEXT NOT NULL,
  product              TEXT NOT NULL,
  device_limit         INTEGER NOT NULL DEFAULT 3,
  source               TEXT NOT NULL,
  source_ref           TEXT NOT NULL,
  note                 TEXT,
  status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  created_at           INTEGER NOT NULL,
  purchase_secret_hash BLOB,
  UNIQUE (source, source_ref)
);
CREATE INDEX IF NOT EXISTS licenses_email_product ON licenses (email, product, status, created_at);

CREATE TABLE IF NOT EXISTS devices (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id    TEXT NOT NULL REFERENCES licenses (id),
  device_pubkey BLOB NOT NULL CHECK (length(device_pubkey) BETWEEN 1 AND 256),
  label         TEXT,
  activated_at  INTEGER NOT NULL,
  last_seen_at  INTEGER NOT NULL,
  revoked_at    INTEGER,
  UNIQUE (license_id, device_pubkey)
);

CREATE TABLE IF NOT EXISTS evictions (
  license_id TEXT NOT NULL REFERENCES licenses (id),
  ts         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS evictions_license ON evictions (license_id, ts);

DROP TABLE IF EXISTS recovery_codes;

CREATE TABLE IF NOT EXISTS flows (
  id              TEXT PRIMARY KEY,
  app_id          TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('buy', 'restore')),
  state           TEXT NOT NULL CHECK (state IN ('created', 'email_sent', 'confirmed', 'claimed', 'failed', 'denied')),
  challenge       BLOB NOT NULL UNIQUE,
  device_label    TEXT NOT NULL DEFAULT '',
  by_admin        INTEGER NOT NULL DEFAULT 0,
  email           TEXT,
  license_id      TEXT REFERENCES licenses (id),
  payment_id      TEXT,
  pay_url         TEXT,
  confirm_hash    BLOB UNIQUE,
  code            TEXT UNIQUE,
  code_expires_at INTEGER,
  claim_dev       BLOB,
  claimed_at      INTEGER,
  created_at      INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS flows_email ON flows (email, kind, state);
CREATE INDEX IF NOT EXISTS flows_payment ON flows (payment_id);

PRAGMA user_version = 2;
