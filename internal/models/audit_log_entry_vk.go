package models

import (
	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
	"github.com/supabase/auth/internal/storage"
)

// Values of the "match" trait of a vk_age_restricted signal: how the
// refused VK profile was tied to the account.
const (
	VKAgeMatchIdentity       = "vk_identity"
	VKAgeMatchEmailVerified  = "email_verified"
	VKAgeMatchEmailUnchecked = "email_unverified"
)

// NewVKAgeRestrictedSignal records the SdamEx operator signal: VK ID refused
// the account's owner as younger than 14 (Положение 01, п. 9.6).
//
// Unlike NewAuditLogEntry it stores no actor_username or actor_name and
// writes nothing to the request log: the row marks the account as probably
// belonging to a child, so the account e-mail must not travel next to it.
// It is written regardless of AuditLog.DisablePostgres: it is a compliance
// record the operator acts on, not an optional audit trail.
func NewVKAgeRestrictedSignal(tx *storage.Connection, actor *User, match string) error {
	id, err := uuid.NewV4()
	if err != nil {
		return errors.Wrap(err, "Error generating unique id")
	}
	l := AuditLogEntry{
		ID: id,
		Payload: JSONMap{
			"actor_id": actor.ID.String(),
			"action":   string(VKAgeRestrictedAction),
			"log_type": string(ActionLogTypeMap[VKAgeRestrictedAction]),
			"traits": map[string]interface{}{
				"provider": "vk",
				"source":   "vk_birthdate",
				"match":    match,
			},
		},
	}
	if err := tx.Create(&l); err != nil {
		return errors.Wrap(err, "Database error creating vk_age_restricted signal")
	}
	return nil
}
