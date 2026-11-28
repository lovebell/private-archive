-- Security audit events. No plaintext, passwords, proofs, emails, IP addresses, or key material are stored.
CREATE TABLE IF NOT EXISTS security_audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  event_type TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure')),
  card_id TEXT,
  details_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_security_audit_events_created_at ON security_audit_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_card_id ON security_audit_events(card_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_type ON security_audit_events(event_type, created_at DESC);
