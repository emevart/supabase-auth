package models

import (
	"database/sql"
	"time"

	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
	"github.com/supabase/auth/internal/storage"
)

// LockUserForOTP serializes OTP verification with other requests for the same
// user, including writes that replace the user's tokens. The caller must pass
// a transaction and use the fresh copy of the user returned here.
func LockUserForOTP(tx *storage.Connection, userID uuid.UUID) (*User, error) {
	var locked User
	if err := tx.RawQuery(`SELECT id FROM users WHERE id = ? FOR NO KEY UPDATE`, userID).First(&locked); err != nil {
		if errors.Cause(err) == sql.ErrNoRows {
			return nil, UserNotFoundError{}
		}
		return nil, err
	}
	return FindUserByID(tx, userID)
}

// FindUserByEmailChangeAddress uses the relates_to index to identify the
// account independently of the submitted code. A shared pending address has
// no unique account to charge for a guess, so require a link in that case.
func FindUserByEmailChangeAddress(tx *storage.Connection, email, aud string, secureEmailChange bool, sentAfter time.Time) (*User, error) {
	var matches []User
	err := tx.RawQuery(`SELECT DISTINCT u.id
		FROM one_time_tokens AS ott JOIN users AS u ON u.id = ott.user_id
		WHERE ott.relates_to = ? AND u.aud = ? AND u.instance_id = ? AND NOT u.is_sso_user
			AND u.email_change_sent_at > ?
			AND ((ott.token_type = 'email_change_token_new' AND u.email_change_token_new = ott.token_hash AND lower(u.email_change) = ?)
			  OR (? AND ott.token_type = 'email_change_token_current' AND u.email_change_token_current = ott.token_hash AND lower(u.email) = ?))
		LIMIT 2`, email, aud, uuid.Nil, sentAfter, email, secureEmailChange, email).All(&matches)
	if err != nil {
		return nil, err
	}
	if len(matches) != 1 {
		return nil, UserNotFoundError{}
	}
	return &matches[0], nil
}

func OTPAttemptsBlocked(tx *storage.Connection, userID uuid.UUID, maxFailedAttempts int) (bool, error) {
	var result struct{ Blocked bool }
	err := tx.RawQuery(`SELECT EXISTS (
		SELECT 1 FROM sdx_otp_failed_attempts
		WHERE user_id = ? AND failed_attempts >= ? AND window_expires_at > statement_timestamp()
	) AS blocked`, userID, maxFailedAttempts).First(&result)
	return result.Blocked, err
}

func RecordOTPFailure(tx *storage.Connection, user *User, maxFailedAttempts int, window time.Duration) error {
	var attempt struct {
		FailedAttempts int `db:"failed_attempts"`
	}
	if err := tx.RawQuery(`
		INSERT INTO sdx_otp_failed_attempts (user_id, failed_attempts, window_expires_at)
		VALUES (?, 1, statement_timestamp() + CAST(? AS bigint) * interval '1 microsecond')
		ON CONFLICT (user_id) DO UPDATE SET
			failed_attempts = CASE WHEN sdx_otp_failed_attempts.window_expires_at <= statement_timestamp()
				THEN 1 ELSE sdx_otp_failed_attempts.failed_attempts + 1 END,
			window_expires_at = CASE WHEN sdx_otp_failed_attempts.window_expires_at <= statement_timestamp()
				THEN EXCLUDED.window_expires_at ELSE sdx_otp_failed_attempts.window_expires_at END
		RETURNING failed_attempts`, user.ID, window.Microseconds()).First(&attempt); err != nil {
		return err
	}
	if attempt.FailedAttempts < maxFailedAttempts {
		return nil
	}
	user.ConfirmationToken = ""
	user.RecoveryToken = ""
	user.EmailChangeTokenNew = ""
	user.EmailChangeTokenCurrent = ""
	user.EmailChangeConfirmStatus = 0
	user.PhoneChangeToken = ""
	user.ReauthenticationToken = ""
	if err := tx.UpdateOnly(user, "confirmation_token", "recovery_token", "email_change_token_new",
		"email_change_token_current", "email_change_confirm_status", "phone_change_token", "reauthentication_token"); err != nil {
		return err
	}
	return ClearAllOneTimeTokensForUser(tx, user.ID)
}

func ResetOTPFailures(tx *storage.Connection, userID uuid.UUID) error {
	return tx.RawQuery(`DELETE FROM sdx_otp_failed_attempts WHERE user_id = ?`, userID).Exec()
}
