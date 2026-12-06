package api

import (
	"errors"
	"net/http"

	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/api/sms_provider"
	"github.com/supabase/auth/internal/crypto"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

const InvalidNonceMessage = "Nonce has expired or is invalid"

// Reauthenticate sends a reauthentication otp to either the user's email or phone
func (a *API) Reauthenticate(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	config := a.config
	db := a.db.WithContext(ctx)

	user := getUser(ctx)
	email, phone := user.GetEmail(), user.GetPhone()

	if email == "" && phone == "" {
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "Reauthentication requires the user to have an email or a phone number")
	}

	if email != "" {
		if !user.IsConfirmed() {
			return apierrors.NewUnprocessableEntityError(apierrors.ErrorCodeEmailNotConfirmed, "Please verify your email first.")
		}
	} else if phone != "" {
		if !user.IsPhoneConfirmed() {
			return apierrors.NewUnprocessableEntityError(apierrors.ErrorCodePhoneNotConfirmed, "Please verify your phone first.")
		}
	}

	messageID := ""
	err := db.Transaction(func(tx *storage.Connection) error {
		if terr := models.NewAuditLogEntry(config.AuditLog, r, tx, user, models.UserReauthenticateAction, "", nil); terr != nil {
			return terr
		}
		if email != "" {
			return a.sendReauthenticationOtp(r, tx, user)
		} else if phone != "" {
			mID, err := a.sendPhoneConfirmation(r, tx, user, phone, phoneReauthenticationOtp, sms_provider.SMSProvider)
			if err != nil {
				return err
			}

			messageID = mID
		}
		return nil
	})
	if err != nil {
		return err
	}

	ret := map[string]any{}
	if messageID != "" {
		ret["message_id"] = messageID

	}

	return sendJSON(w, http.StatusOK, ret)
}

// verifyReauthentication checks if the nonce provided is valid
func (a *API) verifyReauthentication(nonce string, db *storage.Connection, user *models.User) error {
	config := a.config
	err := db.Transaction(func(tx *storage.Connection) error {
		locked, err := models.LockUserForOTP(tx, user.ID)
		if err != nil {
			return apierrors.NewInternalServerError("Database error locking user for reauthentication").WithInternalError(err)
		}
		invalidNonce := apierrors.NewUnprocessableEntityError(apierrors.ErrorCodeReauthenticationNotValid, InvalidNonceMessage)
		address, expiration := locked.GetEmail(), config.Mailer.OtpExp
		twilioVerify := address == "" && !config.Hook.SendSMS.Enabled && config.Sms.IsTwilioVerifyProvider()
		if address == "" {
			address, expiration = locked.GetPhone(), config.Sms.OtpExp
		}
		if twilioVerify {
			invalidNonce = apierrors.NewForbiddenError(apierrors.ErrorCodeOTPExpired, "Token has expired or is invalid")
		}
		if err := a.checkOTPBlock(tx, locked, invalidNonce); err != nil {
			return err
		}
		if address == "" || !isActiveOTP(locked.ReauthenticationToken, locked.ReauthenticationSentAt, expiration) {
			return invalidNonce
		}
		if twilioVerify {
			smsProvider, err := sms_provider.GetSmsProvider(*config)
			if err != nil {
				return apierrors.NewInternalServerError("Unable to get SMS provider").WithInternalError(err)
			}
			if err := smsProvider.(*sms_provider.TwilioVerifyProvider).VerifyOTP(address, nonce); err != nil {
				return a.rejectOTP(tx, locked, errors.Is(err, sms_provider.ErrTwilioVerifyInvalidOTP), invalidNonce.WithInternalError(err))
			}
		} else if !matchesOTPHash(crypto.GenerateTokenHash(config.JWT.Secret, address, nonce), locked.ReauthenticationToken) {
			return a.rejectOTP(tx, locked, true, invalidNonce)
		}
		if err := locked.ConfirmReauthentication(tx); err != nil {
			return apierrors.NewInternalServerError("Error during reauthentication").WithInternalError(err)
		}
		return resetOTPFailures(tx, locked)
	})
	if rejected, ok := err.(*storage.CommitWithError); ok {
		return rejected.Cause()
	}
	return err
}
