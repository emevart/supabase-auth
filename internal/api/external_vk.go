package api

import (
	"context"
	"net/http"

	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/observability"
	"github.com/supabase/auth/internal/storage"
)

// signalVKAgeRestricted is the SdamEx fork's signal for the operator when VK
// ID refused a user younger than 14 who already has an account: the account
// linked to this VK profile or, failing that, the account with the VK e-mail.
// The operator then "knows" the age and handles the account by hand
// (Положение 01, п. 9.6; docs/legal/25-vk-id-answers-agent.md, answer 4б).
//
// The record is an auth.audit_log_entries row with action vk_age_restricted
// and the account as the actor. It holds no birth date and no VK user id.
// Without an existing account nothing is recorded. A failure is logged with
// the account id only and does not change the refusal.
func (a *API) signalVKAgeRestricted(ctx context.Context, r *http.Request, db *storage.Connection, ageErr *provider.VKAgeRestrictedError) {
	log := observability.GetLogEntry(r).Entry

	user, err := a.findVKAgeRestrictedAccount(ctx, r, db, ageErr)
	if err != nil {
		log.WithError(err).Warn("vk: age-restricted account lookup failed")
		return
	}
	if user == nil {
		return
	}

	if err := models.NewAuditLogEntry(a.config.AuditLog, r, db, user, models.VKAgeRestrictedAction, "", map[string]interface{}{
		"provider": "vk",
		"source":   "vk_birthdate",
	}); err != nil {
		log.WithError(err).WithField("user_id", user.ID).Warn("vk: age-restricted signal not recorded")
	}
}

func (a *API) findVKAgeRestrictedAccount(ctx context.Context, r *http.Request, db *storage.Connection, ageErr *provider.VKAgeRestrictedError) (*models.User, error) {
	if ageErr.Subject != "" {
		identity, err := models.FindIdentityByIdAndProvider(db, ageErr.Subject, "vk")
		if err == nil {
			return models.FindUserByID(db, identity.UserID)
		}
		if !models.IsNotFoundError(err) {
			return nil, err
		}
	}
	if ageErr.Email == "" {
		return nil, nil
	}
	user, err := models.FindUserByEmailAndAudience(db, ageErr.Email, a.requestAud(ctx, r))
	if err != nil {
		if models.IsNotFoundError(err) {
			return nil, nil
		}
		return nil, err
	}
	return user, nil
}
