package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/crypto"
	mail "github.com/supabase/auth/internal/mailer"
	"github.com/supabase/auth/internal/models"
)

func TestLegacyOTPLinkFormatRejected(t *testing.T) {
	a := &API{config: &conf.GlobalConfiguration{}}
	for _, prefix := range []string{"", PKCEPrefix} {
		// A synthetic value with the legacy digest width is rejected before lookup.
		_, err := a.verifyTokenHash(nil, &VerifyParams{Type: mail.MagicLinkVerification, TokenHash: prefix + strings.Repeat("a", 56)})
		var response *HTTPError
		require.ErrorAs(t, err, &response)
		require.Equal(t, http.StatusForbidden, response.HTTPStatus)
		require.Equal(t, "otp_expired", response.ErrorCode)
	}
}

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
				u.RecoveryToken = crypto.GenerateTokenHash(ts.Config.JWT.Secret, u.GetEmail(), code)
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
			u.ConfirmationToken = crypto.GenerateTokenHash(ts.Config.JWT.Secret, u.GetEmail(), "941368")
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

func (ts *VerifyTestSuite) TestOTPLinkNotBlocked() {
	for _, kind := range []string{mail.MagicLinkVerification, mail.RecoveryVerification} {
		for _, viaGet := range []bool{false, true} {
			name := kind + "/post"
			if viaGet {
				name = kind + "/get"
			}
			ts.Run(name, func() {
				req := require.New(ts.T())
				const code = "492816"
				u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
				req.NoError(err)
				req.NoError(models.ResetOTPFailures(ts.API.db, u.ID))
				issue := func() {
					now := time.Now()
					u.RecoverySentAt = &now
					u.RecoveryToken = crypto.GenerateTokenHash(ts.Config.JWT.Secret, u.GetEmail(), code)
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
				for range 4 {
					assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), "000000"))
				}

				issue()
				assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), code))

				if viaGet {
					reqURL := fmt.Sprintf("http://localhost/verify?type=%s&token=%s", kind, u.RecoveryToken)
					linkRequest := httptest.NewRequest(http.MethodGet, reqURL, nil)
					linkResponse := httptest.NewRecorder()
					ts.API.handler.ServeHTTP(linkResponse, linkRequest)
					req.Equal(http.StatusSeeOther, linkResponse.Code)
					loc, err := url.Parse(linkResponse.Header().Get("Location"))
					req.NoError(err)
					fragment, err := url.ParseQuery(loc.Fragment)
					req.NoError(err)
					req.Empty(fragment.Get("error_code"))
					req.NotEmpty(fragment.Get("access_token"))
				} else {
					linkBody := fmt.Sprintf(`{"type":%q,"token_hash":%q}`, kind, u.RecoveryToken)
					linkRequest := httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(linkBody))
					linkRequest.Header.Set("Content-Type", "application/json")
					linkResponse := httptest.NewRecorder()
					ts.API.handler.ServeHTTP(linkResponse, linkRequest)
					req.Equal(http.StatusOK, linkResponse.Code)
				}

				var remaining struct {
					Count int `db:"count"`
				}
				req.NoError(ts.API.db.RawQuery("SELECT count(*) AS count FROM sdx_otp_failed_attempts WHERE user_id = ?", u.ID).First(&remaining))
				req.Equal(0, remaining.Count)

				issue()
				assertInvalid(verifyEmailOTP(ts.API, kind, u.GetEmail(), "000000"))
				var attempts struct {
					FailedAttempts int `db:"failed_attempts"`
				}
				req.NoError(ts.API.db.RawQuery("SELECT failed_attempts FROM sdx_otp_failed_attempts WHERE user_id = ?", u.ID).First(&attempts))
				req.Equal(1, attempts.FailedAttempts)
				req.Equal(http.StatusOK, verifyEmailOTP(ts.API, kind, u.GetEmail(), code).Code)
			})
		}
	}
}

func (ts *VerifyTestSuite) TestOTPParallelFailures() {
	req := require.New(ts.T())
	const code = "492816"
	u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
	req.NoError(err)
	now := time.Now()
	u.RecoverySentAt = &now
	u.RecoveryToken = crypto.GenerateTokenHash(ts.Config.JWT.Secret, u.GetEmail(), code)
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
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	api.handler.ServeHTTP(w, r)
	return w
}
