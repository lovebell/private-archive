-- Per-IP attempt limits for admin / authorization / bootstrap endpoints.
-- Stores only SHA-256 hashes of (pepper, scope, IP); never plaintext IPs.
-- If this migration has not been applied, checkIpAttempt() fails open so a
-- missing table cannot lock the owner out; the limits simply do not apply.
CREATE TABLE IF NOT EXISTS ip_attempt_limits (
  ip_key TEXT NOT NULL,
  scope TEXT NOT NULL,
  window_start TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  updated_at TEXT NOT NULL,
  PRIMARY KEY (ip_key, scope, window_start)
);

CREATE INDEX IF NOT EXISTS idx_ip_attempt_limits_window
  ON ip_attempt_limits(window_start, updated_at DESC);
