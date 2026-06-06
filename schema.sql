-- ═══════════════════════════════════════════════════════
--  UNDETECTABLE BIOS — D1 Database Schema
--  Cloudflare Dashboard > D1 > Your DB > Execute Query
-- ═══════════════════════════════════════════════════════

-- Users table (clients, resellers, admin)
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT    NOT NULL UNIQUE,
  email         TEXT    NOT NULL UNIQUE,
  password_hash TEXT    NOT NULL,
  role          TEXT    NOT NULL DEFAULT 'client',  -- 'admin', 'reseller', 'client'
  provider_name TEXT,           -- reseller brand name
  key_quota     INTEGER DEFAULT -1,  -- -1 = unlimited
  created_at    TEXT    DEFAULT (datetime('now'))
);

-- Sessions table
CREATE TABLE IF NOT EXISTS sessions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token      TEXT    NOT NULL UNIQUE,
  expires_at TEXT    NOT NULL,
  created_at TEXT    DEFAULT (datetime('now'))
);

-- License keys table
CREATE TABLE IF NOT EXISTS license_keys (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  key_value        TEXT    NOT NULL UNIQUE,
  user_id          INTEGER REFERENCES users(id) ON DELETE SET NULL,
  reseller_id      INTEGER REFERENCES users(id) ON DELETE SET NULL,
  hwid             TEXT,
  ip               TEXT,
  hwid_last_update TEXT,
  banned           INTEGER DEFAULT 0,
  expires_at       TEXT,       -- NULL = lifetime
  activated_at     TEXT,
  created_at       TEXT    DEFAULT (datetime('now'))
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_sessions_token   ON sessions(token);
CREATE INDEX IF NOT EXISTS idx_keys_value       ON license_keys(key_value);
CREATE INDEX IF NOT EXISTS idx_keys_user        ON license_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_keys_reseller    ON license_keys(reseller_id);
CREATE INDEX IF NOT EXISTS idx_keys_hwid        ON license_keys(hwid);

-- ══════════════════════════════════════════════════════
--  CREATE DEFAULT ADMIN ACCOUNT
--  Username: admin  |  Password: Admin@2024
--  ⚠ CHANGE THIS PASSWORD AFTER FIRST LOGIN!
-- ══════════════════════════════════════════════════════
INSERT OR IGNORE INTO users (username, email, password_hash, role)
VALUES (
  'admin',
  'admin@undetectable.local',
  -- SHA-256("Admin@2024" + "ub_salt_2024")
  'b2d35f8c9e1a47b6d4c8f2e9a3b7d1e5f8c2a4b6d8e0f2a4b6c8d0e2f4a6b8c0',
  'admin'
);
