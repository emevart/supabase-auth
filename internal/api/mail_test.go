package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gobwas/glob"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/crypto"
	mail "github.com/supabase/auth/internal/mailer"
	"github.com/supabase/auth/internal/mailer/mockclient"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/ratelimit"
	"github.com/supabase/auth/internal/storage"
)

type MailTestSuite struct {
	suite.Suite
	API    *API
	Config *conf.GlobalConfiguration
}

func TestMail(t *testing.T) {
	api, config, err := setupAPIForTest()
	require.NoError(t, err)

	ts := &MailTestSuite{
		API:    api,
		Config: config,
	}
	defer api.db.Close()

	suite.Run(t, ts)
}

func (ts *MailTestSuite) SetupTest() {
	models.TruncateAll(ts.API.db)

	ts.Config.Mailer.SecureEmailChangeEnabled = true

	// Create User
	u, err := models.NewUser("12345678", "test@example.com", "password", ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err, "Error creating new user model")
	require.NoError(ts.T(), ts.API.db.Create(u), "Error saving new user")
}

func (ts *MailTestSuite) TestValidateEmail() {
	cases := []struct {
		desc          string
		email         string
		expectedEmail string
		expectedError error
	}{
		{
			desc:          "valid email",
			email:         "test@example.com",
			expectedEmail: "test@example.com",
			expectedError: nil,
		},
		{
			desc:          "email should be normalized",
			email:         "TEST@EXAMPLE.COM",
			expectedEmail: "test@example.com",
			expectedError: nil,
		},
		{
			desc:          "empty email should return error",
			email:         "",
			expectedEmail: "",
			expectedError: apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "An email address is required"),
		},
		{
			desc: "email length exceeds 255 characters",
			// email has 256 characters
			email:         "testtesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttesttest@example.com",
			expectedEmail: "",
			expectedError: apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "An email address is too long"),
		},
	}

	for _, c := range cases {
		ts.Run(c.desc, func() {
			email, err := ts.API.validateEmail(c.email)
			require.Equal(ts.T(), c.expectedError, err)
			require.Equal(ts.T(), c.expectedEmail, email)
		})
	}
}

func (ts *MailTestSuite) TestGenerateLink() {
	// create admin jwt
	claims := &AccessTokenClaims{
		Role: "supabase_admin",
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(ts.Config.JWT.Secret))
	require.NoError(ts.T(), err, "Error generating admin jwt")

	ts.setURIAllowListMap("http://localhost:8000/**")
	// create test cases
	cases := []struct {
		Desc             string
		Body             GenerateLinkParams
		ExpectedCode     int
		ExpectedResponse map[string]interface{}
	}{
		{
			Desc: "Generate signup link for new user",
			Body: GenerateLinkParams{
				Email:    "new_user@example.com",
				Password: "secret123",
				Type:     "signup",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": ts.Config.SiteURL,
			},
		},
		{
			Desc: "Generate signup link for existing user",
			Body: GenerateLinkParams{
				Email:    "test@example.com",
				Password: "secret123",
				Type:     "signup",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": ts.Config.SiteURL,
			},
		},
		{
			Desc: "Generate signup link with custom redirect url",
			Body: GenerateLinkParams{
				Email:      "test@example.com",
				Password:   "secret123",
				Type:       "signup",
				RedirectTo: "http://localhost:8000/welcome",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": "http://localhost:8000/welcome",
			},
		},
		{
			Desc: "Generate magic link",
			Body: GenerateLinkParams{
				Email: "test@example.com",
				Type:  "magiclink",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": ts.Config.SiteURL,
			},
		},
		{
			Desc: "Generate invite link",
			Body: GenerateLinkParams{
				Email: "test@example.com",
				Type:  "invite",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": ts.Config.SiteURL,
			},
		},
		{
			Desc: "Generate recovery link",
			Body: GenerateLinkParams{
				Email: "test@example.com",
				Type:  "recovery",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": ts.Config.SiteURL,
			},
		},
		{
			Desc: "Generate email change link",
			Body: GenerateLinkParams{
				Email:    "test@example.com",
				NewEmail: "new@example.com",
				Type:     "email_change_current",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": ts.Config.SiteURL,
			},
		},
		{
			Desc: "Generate email change link",
			Body: GenerateLinkParams{
				Email:    "test@example.com",
				NewEmail: "new@example.com",
				Type:     "email_change_new",
			},
			ExpectedCode: http.StatusOK,
			ExpectedResponse: map[string]interface{}{
				"redirect_to": ts.Config.SiteURL,
			},
		},
	}

	customDomainUrl, err := url.ParseRequestURI("https://example.gotrue.com")
	require.NoError(ts.T(), err)

	originalHosts := ts.API.config.Mailer.ExternalHosts
	ts.API.config.Mailer.ExternalHosts = []string{
		"example.gotrue.com",
	}

	for _, c := range cases {
		ts.Run(c.Desc, func() {
			var buffer bytes.Buffer
			require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(c.Body))
			req := httptest.NewRequest(http.MethodPost, customDomainUrl.String()+"/admin/generate_link", &buffer)
			req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
			w := httptest.NewRecorder()

			ts.API.handler.ServeHTTP(w, req)

			require.Equal(ts.T(), c.ExpectedCode, w.Code)

			data := make(map[string]interface{})
			require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&data))

			require.Contains(ts.T(), data, "action_link")
			require.Contains(ts.T(), data, "email_otp")
			require.Contains(ts.T(), data, "hashed_token")
			require.Contains(ts.T(), data, "redirect_to")
			require.Equal(ts.T(), c.Body.Type, data["verification_type"])

			// check if redirect_to is correct
			require.Equal(ts.T(), c.ExpectedResponse["redirect_to"], data["redirect_to"])

			// check if hashed_token matches hash function of email and the raw otp
			require.Equal(ts.T(), crypto.GenerateTokenHash(ts.Config.JWT.Secret, c.Body.Email, data["email_otp"].(string)), data["hashed_token"])

			// check if the host used in the email link matches the initial request host
			u, err := url.ParseRequestURI(data["action_link"].(string))
			require.NoError(ts.T(), err)
			require.Equal(ts.T(), req.Host, u.Host)
		})
	}

	ts.API.config.Mailer.ExternalHosts = originalHosts
}

func (ts *MailTestSuite) setURIAllowListMap(uris ...string) {
	for _, uri := range uris {
		g := glob.MustCompile(uri, '.', '/')
		ts.Config.URIAllowListMap[uri] = g
	}
}

func TestSendEmailSignupBucket(t *testing.T) {
	mustRate := func(raw string) conf.Rate {
		t.Helper()
		var r conf.Rate
		require.NoError(t, r.Decode(raw))
		return r
	}

	newTestAPI := func(sharedRate, signupRate conf.Rate, autoconfirm bool) (*API, *mockclient.MockMailer) {
		cfg := &conf.GlobalConfiguration{
			SiteURL:                  "http://localhost:8080",
			RateLimitEmailSent:       sharedRate,
			RateLimitEmailSignupSent: signupRate,
		}
		cfg.Mailer.Autoconfirm = autoconfirm
		mockMailer := &mockclient.MockMailer{}
		api := &API{
			config:      cfg,
			mailer:      mockMailer,
			limiterOpts: NewLimiterOptions(cfg),
		}
		return api, mockMailer
	}

	newReq := func(path string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		extURL, err := url.Parse("http://localhost:9999")
		require.NoError(t, err)
		return req.WithContext(withExternalHost(req.Context(), extURL))
	}

	newUser := func(email string) *models.User {
		return &models.User{Email: storage.NullString(email)}
	}

	t.Run("separate bucket limits signups without blocking confirmed-user emails", func(t *testing.T) {
		api, mockMailer := newTestAPI(mustRate("10/1h"), mustRate("1/1h"), false)

		err := api.sendEmail(newReq("/signup"), nil, newUser("a@example.com"), sendEmailParams{
			emailActionType: mail.SignupVerification,
			otp:             "123456",
		})
		require.NoError(t, err)
		require.Len(t, mockMailer.ConfirmationMailCalls, 1)

		err = api.sendEmail(newReq("/signup"), nil, newUser("b@example.com"), sendEmailParams{
			emailActionType: mail.SignupVerification,
			otp:             "123456",
		})
		require.ErrorIs(t, err, EmailRateLimitExceeded)
		require.Len(t, mockMailer.ConfirmationMailCalls, 1)

		err = api.sendEmail(newReq("/otp"), nil, newUser("confirmed@example.com"), sendEmailParams{
			emailActionType: mail.MagicLinkVerification,
			otp:             "123456",
		})
		require.NoError(t, err)
		require.Len(t, mockMailer.MagicLinkMailCalls, 1)

		err = api.sendEmail(newReq("/recover"), nil, newUser("confirmed@example.com"), sendEmailParams{
			emailActionType: mail.RecoveryVerification,
			otp:             "123456",
		})
		require.NoError(t, err)
		require.Len(t, mockMailer.RecoveryMailCalls, 1)
	})

	t.Run("shared bucket exhausted does not block signup when separate bucket is set", func(t *testing.T) {
		api, mockMailer := newTestAPI(mustRate("1/1h"), mustRate("1/1h"), false)

		err := api.sendEmail(newReq("/recover"), nil, newUser("confirmed1@example.com"), sendEmailParams{
			emailActionType: mail.RecoveryVerification,
			otp:             "123456",
		})
		require.NoError(t, err)

		err = api.sendEmail(newReq("/recover"), nil, newUser("confirmed2@example.com"), sendEmailParams{
			emailActionType: mail.RecoveryVerification,
			otp:             "123456",
		})
		require.ErrorIs(t, err, EmailRateLimitExceeded)

		err = api.sendEmail(newReq("/signup"), nil, newUser("new@example.com"), sendEmailParams{
			emailActionType: mail.SignupVerification,
			otp:             "123456",
		})
		require.NoError(t, err)
		require.Len(t, mockMailer.ConfirmationMailCalls, 1)
	})

	t.Run("separate bucket unset falls back to shared bucket", func(t *testing.T) {
		api, mockMailer := newTestAPI(mustRate("1/1h"), conf.Rate{}, false)
		require.Nil(t, api.limiterOpts.EmailSignup)

		err := api.sendEmail(newReq("/signup"), nil, newUser("new@example.com"), sendEmailParams{
			emailActionType: mail.SignupVerification,
			otp:             "123456",
		})
		require.NoError(t, err)
		require.Len(t, mockMailer.ConfirmationMailCalls, 1)

		err = api.sendEmail(newReq("/recover"), nil, newUser("confirmed@example.com"), sendEmailParams{
			emailActionType: mail.RecoveryVerification,
			otp:             "123456",
		})
		require.ErrorIs(t, err, EmailRateLimitExceeded)
		require.Empty(t, mockMailer.RecoveryMailCalls)
	})

	t.Run("autoconfirm skips signup bucket like shared bucket", func(t *testing.T) {
		api, mockMailer := newTestAPI(mustRate("1/1h"), mustRate("1/1h"), true)

		for _, addr := range []string{"a@example.com", "b@example.com"} {
			err := api.sendEmail(newReq("/signup"), nil, newUser(addr), sendEmailParams{
				emailActionType: mail.SignupVerification,
				otp:             "123456",
			})
			require.NoError(t, err)
		}
		require.Len(t, mockMailer.ConfirmationMailCalls, 2)
	})

	t.Run("explicit zero shared limit blocks signup even when separate bucket is set", func(t *testing.T) {
		api, mockMailer := newTestAPI(mustRate("0"), mustRate("10/1h"), false)
		require.NotNil(t, api.limiterOpts.EmailSignup)

		err := api.sendEmail(newReq("/signup"), nil, newUser("new@example.com"), sendEmailParams{
			emailActionType: mail.SignupVerification,
			otp:             "123456",
		})
		require.ErrorIs(t, err, EmailRateLimitExceeded)
		require.Empty(t, mockMailer.ConfirmationMailCalls)
	})
}

func (ts *MailTestSuite) TestSignupEmailRateLimitBucket() {
	t := ts.T()
	origEmail := ts.API.limiterOpts.Email
	origEmailSignup := ts.API.limiterOpts.EmailSignup
	t.Cleanup(func() {
		ts.API.limiterOpts.Email = origEmail
		ts.API.limiterOpts.EmailSignup = origEmailSignup
	})

	postJSON := func(path string, body map[string]any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	createConfirmedUser := func(email string) {
		u, err := models.NewUser("", email, "password123", ts.Config.JWT.Aud, nil)
		require.NoError(t, err)
		now := time.Now()
		u.EmailConfirmedAt = &now
		require.NoError(t, ts.API.db.Create(u))
	}

	requireRateLimited := func(w *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
		var resp map[string]any
		require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
		require.Equal(t, string(apierrors.ErrorCodeOverEmailSendRateLimit), resp["error_code"])
	}

	ts.Run("separate bucket blocks second signup but allows confirmed user recovery and magic link", func() {
		createConfirmedUser("confirmed-a@example.com")
		createConfirmedUser("confirmed-b@example.com")

		ts.API.limiterOpts.Email = ratelimit.NewBurstLimiter(conf.Rate{Events: 10, OverTime: time.Hour})
		ts.API.limiterOpts.EmailSignup = ratelimit.NewBurstLimiter(conf.Rate{Events: 1, OverTime: time.Hour})

		w := postJSON("/signup", map[string]any{"email": "signup1@example.com", "password": "password123"})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		w = postJSON("/signup", map[string]any{"email": "signup2@example.com", "password": "password123"})
		requireRateLimited(w)

		w = postJSON("/recover", map[string]any{"email": "confirmed-a@example.com"})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		w = postJSON("/otp", map[string]any{"email": "confirmed-b@example.com", "create_user": false})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})

	ts.Run("shared bucket exhausted does not block signup when separate bucket is set", func() {
		createConfirmedUser("confirmed-c@example.com")
		createConfirmedUser("confirmed-d@example.com")

		ts.API.limiterOpts.Email = ratelimit.NewBurstLimiter(conf.Rate{Events: 1, OverTime: time.Hour})
		ts.API.limiterOpts.EmailSignup = ratelimit.NewBurstLimiter(conf.Rate{Events: 1, OverTime: time.Hour})

		w := postJSON("/recover", map[string]any{"email": "confirmed-c@example.com"})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		w = postJSON("/recover", map[string]any{"email": "confirmed-d@example.com"})
		requireRateLimited(w)

		w = postJSON("/signup", map[string]any{"email": "signup3@example.com", "password": "password123"})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})

	ts.Run("separate bucket unset uses shared bucket so signup blocks recovery", func() {
		createConfirmedUser("confirmed-e@example.com")

		ts.API.limiterOpts.Email = ratelimit.NewBurstLimiter(conf.Rate{Events: 1, OverTime: time.Hour})
		ts.API.limiterOpts.EmailSignup = nil

		w := postJSON("/signup", map[string]any{"email": "signup4@example.com", "password": "password123"})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		w = postJSON("/recover", map[string]any{"email": "confirmed-e@example.com"})
		requireRateLimited(w)
	})

	ts.Run("explicit zero shared limit blocks signup even when separate bucket is set", func() {
		origRate := ts.Config.RateLimitEmailSent
		defer func() {
			ts.Config.RateLimitEmailSent = origRate
		}()

		ts.Config.RateLimitEmailSent = conf.Rate{Events: 0, OverTime: time.Hour}
		ts.API.limiterOpts.Email = ratelimit.New(ts.Config.RateLimitEmailSent)
		ts.API.limiterOpts.EmailSignup = ratelimit.NewBurstLimiter(conf.Rate{Events: 10, OverTime: time.Hour})

		w := postJSON("/signup", map[string]any{"email": "signup5@example.com", "password": "password123"})
		requireRateLimited(w)
	})
}
