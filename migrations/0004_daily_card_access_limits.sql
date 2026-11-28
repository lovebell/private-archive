-- Per-card UTC-day access attempts and password-failure lockouts.
-- Stores only card ID, UTC date, counters and timestamps; never plaintext, passwords, proofs, email or IP.
ALTER TABLE messages ADD COLUMN access_password_format TEXT NOT NULL DEFAULT 'legacy'
  CHECK (access_password_format IN ('legacy', 'six-digit'));

CREATE TABLE IF NOT EXISTS daily_card_access_usage (
  card_id TEXT NOT NULL,
  usage_date TEXT NOT NULL,
  total_attempts INTEGER NOT NULL DEFAULT 0 CHECK (total_attempts >= 0 AND total_attempts <= 99),
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0 AND consecutive_failures <= 9),
  locked_at TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (card_id, usage_date)
);

CREATE INDEX IF NOT EXISTS idx_daily_card_access_usage_date
  ON daily_card_access_usage(usage_date, updated_at DESC);

CREATE TRIGGER IF NOT EXISTS trg_messages_delete_daily_access_usage
AFTER DELETE ON messages
BEGIN
  DELETE FROM daily_card_access_usage WHERE card_id = OLD.id;
END;
