/* auth_migration: 20261207000000 */
CREATE TABLE IF NOT EXISTS {{ index .Options "Namespace" }}.sdx_otp_failed_attempts (
  user_id UUID PRIMARY KEY REFERENCES {{ index .Options "Namespace" }}.users(id) ON DELETE CASCADE,
  failed_attempts INTEGER NOT NULL CHECK (failed_attempts > 0),
  window_expires_at TIMESTAMPTZ NOT NULL
);
