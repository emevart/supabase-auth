package api

import (
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

func (a *API) checkOTPBlock(tx *storage.Connection, user *models.User, invalid *apierrors.HTTPError) error {
	blocked, err := models.OTPAttemptsBlocked(tx, user.ID, a.config.Security.OTPMaxFailedAttempts)
	if err != nil {
		return apierrors.NewInternalServerError("Database error checking OTP attempts").WithInternalError(err)
	}
	if blocked {
		return invalid
	}
	return nil
}

func (a *API) rejectOTP(tx *storage.Connection, user *models.User, active bool, invalid *apierrors.HTTPError) error {
	if !active {
		return invalid
	}
	security := a.config.Security
	if err := models.RecordOTPFailure(tx, user, security.OTPMaxFailedAttempts, security.OTPFailedAttemptsWindow); err != nil {
		return apierrors.NewInternalServerError("Database error recording OTP attempt").WithInternalError(err)
	}
	// This is an error response after a successful database transaction. Any
	// failure to record the attempt or revoke tokens must still roll back.
	return storage.NewCommitWithError(invalid)
}

func resetOTPFailures(tx *storage.Connection, user *models.User) error {
	if err := models.ResetOTPFailures(tx, user.ID); err != nil {
		return apierrors.NewInternalServerError("Database error clearing OTP attempts").WithInternalError(err)
	}
	return nil
}
