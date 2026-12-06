package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/crypto"
	mail "github.com/supabase/auth/internal/mailer"
	"github.com/supabase/auth/internal/models"
)

func (ts *VerifyTestSuite) TestOTPFailureWindow() {
	for _, kind := range []string{mail.MagicLinkVerification, mail.RecoveryVerification} {
		ts.Run(kind, func() {
			req := require.New(ts.T())
			const code = "492816"
			u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
			req.NoError(err)
			issue := func() {
				now := time.Now()
				u.RecoverySentAt = &now
				u.RecoveryToken = crypto.GenerateTokenHash(u.GetEmail(), code)
				req.NoError(ts.API.db.UpdateOnly(u, "recovery_token", "recovery_sent_at"))
				req.NoError(models.CreateOneTimeToken(ts.API.db, u.ID, u.GetEmail(), u.RecoveryToken, models.RecoveryToken))
			}
			issue()
			invalid := verifyEmailOTP(ts.API, kind, u.GetEmail(), "000000")
			req.Equal(http.StatusForbidden, invalid.Code)
			req.Equal("otp_expired", invalid.Header().Get("x-sb-error-code"))
			assertInvalid := func(w *httptest.ResponseRecorder) {
				req.Equal(invalid.Code, w.Code)
				req.JSONEq(invalid.Body.String(), w.Body.String())
			}
			assertInvalid(verifyEmailOTP(ts.API, kind, "unknown@example.com", "000000"))
			for range 3 {
				assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), "000000"))
			}
			req.Equal(http.StatusOK, verifyEmailOTP(ts.API, kind, u.GetEmail(), code).Code)

			issue()
			now := time.Now()
			u.ConfirmationToken = crypto.GenerateTokenHash(u.GetEmail(), "941368")
			u.ConfirmationSentAt = &now
			req.NoError(ts.API.db.UpdateOnly(u, "confirmation_token", "confirmation_sent_at"))
			req.NoError(models.CreateOneTimeToken(ts.API.db, u.ID, u.GetEmail(), u.ConfirmationToken, models.ConfirmationToken))
			for range 4 {
				assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), "000000"))
			}
			req.NoError(ts.API.db.Reload(u))
			req.NotEmpty(u.RecoveryToken)
			assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), "000000"))
			assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), code))
			req.NoError(ts.API.db.Reload(u))
			req.Empty(u.RecoveryToken)
			req.Empty(u.ConfirmationToken)
			var tokens []models.OneTimeToken
			req.NoError(ts.API.db.Q().Where("user_id = ?", u.ID).All(&tokens))
			req.Empty(tokens)

			issue()
			assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), code))
			req.NoError(ts.API.db.RawQuery("UPDATE sdx_otp_failed_attempts SET window_expires_at = ? WHERE user_id = ?", time.Now().Add(-time.Minute), u.ID).Exec())
			req.Equal(http.StatusOK, verifyEmailOTP(ts.API, kind, u.GetEmail(), code).Code)
		})
	}
}

func (ts *VerifyTestSuite) TestOTPParallelFailures() {
	req := require.New(ts.T())
	const code = "492816"
	u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
	req.NoError(err)
	now := time.Now()
	u.RecoverySentAt = &now
	u.RecoveryToken = crypto.GenerateTokenHash(u.GetEmail(), code)
	req.NoError(ts.API.db.UpdateOnly(u, "recovery_token", "recovery_sent_at"))
	req.NoError(models.CreateOneTimeToken(ts.API.db, u.ID, u.GetEmail(), u.RecoveryToken, models.RecoveryToken))

	var wg sync.WaitGroup
	responses := make([]*httptest.ResponseRecorder, 8)
	for i := range responses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			responses[i] = verifyEmailOTP(ts.API, mail.MagicLinkVerification, u.GetEmail(), "000000")
		}()
	}
	wg.Wait()
	for _, w := range responses {
		req.Equal(http.StatusForbidden, w.Code)
	}
	req.Equal(http.StatusForbidden, verifyEmailOTP(ts.API, mail.MagicLinkVerification, u.GetEmail(), code).Code)
	var attempts struct {
		FailedAttempts int `db:"failed_attempts"`
	}
	req.NoError(ts.API.db.RawQuery("SELECT failed_attempts FROM sdx_otp_failed_attempts WHERE user_id = ?", u.ID).First(&attempts))
	req.Equal(5, attempts.FailedAttempts)
}

func verifyEmailOTP(api *API, kind, email, code string) *httptest.ResponseRecorder {
	body := fmt.Sprintf(`{"type":%q,"email":%q,"token":%q}`, kind, email, code)
	r := httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(body))
	r.RemoteAddr = "198.51.100.40:1234"
	if kind == mail.RecoveryVerification {
		r.RemoteAddr = "198.51.100.41:1234"
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	api.handler.ServeHTTP(w, r)
	return w
}
