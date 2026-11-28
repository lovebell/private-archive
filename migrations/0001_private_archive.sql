-- Cloudflare D1 schema for the private archive. Message plaintext is never stored here.
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  sender_name TEXT NOT NULL DEFAULT '匿名',
  recipient TEXT NOT NULL,
  recipient_email TEXT NOT NULL,
  content_ciphertext TEXT NOT NULL,
  content_iv TEXT NOT NULL,
  access_salt TEXT NOT NULL,
  access_key_iv TEXT NOT NULL,
  access_key_envelope TEXT NOT NULL,
  edit_salt TEXT NOT NULL,
  edit_key_iv TEXT NOT NULL,
  edit_key_envelope TEXT NOT NULL,
  access_proof_salt TEXT NOT NULL,
  access_proof TEXT NOT NULL,
  edit_proof_salt TEXT NOT NULL,
  edit_proof TEXT NOT NULL,
  max_views INTEGER NOT NULL CHECK (max_views BETWEEN 1 AND 99),
  viewed_count INTEGER NOT NULL DEFAULT 0 CHECK (viewed_count >= 0),
  activation_mode TEXT NOT NULL CHECK (activation_mode IN ('immediate', 'scheduled')),
  activation_at TEXT NOT NULL,
  expires_at TEXT,
  self_destruct_mode TEXT NOT NULL CHECK (self_destruct_mode IN ('day', 'week', 'month', 'year', 'never', 'custom')),
  last_edit_resend_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_availability ON messages(activation_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_messages_expiration ON messages(expires_at);

CREATE TABLE IF NOT EXISTS monthly_card_sequences (
  month_key TEXT PRIMARY KEY,
  last_sequence INTEGER NOT NULL CHECK (last_sequence >= 0)
);

CREATE TABLE IF NOT EXISTS app_settings (
  key TEXT PRIMARY KEY,
  value_salt TEXT NOT NULL,
  value_hash TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
