-- Strict application-side quota for Resend transactional messages.
CREATE TABLE IF NOT EXISTS daily_email_usage (
  day_key TEXT PRIMARY KEY,
  sent_count INTEGER NOT NULL DEFAULT 0 CHECK (sent_count >= 0 AND sent_count <= 30),
  updated_at TEXT NOT NULL
);
