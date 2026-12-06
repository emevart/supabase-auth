package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	mail "github.com/supabase/auth/internal/mailer"
	"github.com/supabase/auth/internal/mailer/mockclient"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/ratelimit"
)

type OtpTestSuite struct {
	suite.Suite
	API    *API
	Config *conf.GlobalConfiguration
	Mailer *mockclient.MockMailer
}

func TestOtp(t *testing.T) {
	mailer := &mockclient.MockMailer{}
	api, config, err := setupAPIForTest(WithMailer(mailer))
	require.NoError(t, err)

	ts := &OtpTestSuite{
		API:    api,
		Config: config,
		Mailer: mailer,
	}
	defer api.db.Close()

	suite.Run(t, ts)
}

func (ts *OtpTestSuite) SetupTest() {
	models.TruncateAll(ts.API.db)
	ts.Mailer.Reset()
}

func (ts *OtpTestSuite) TestOtpPKCE() {
	ts.Config.External.Phone.Enabled = true
	testCodeChallenge := "testtesttesttesttesttesttestteststeststesttesttesttest"

	var buffer bytes.Buffer
	cases := []struct {
		desc     string
		params   OtpParams
		expected struct {
			code     int
			response map[string]interface{}
		}
	}{
		{
			desc: "Test (PKCE) Success Magiclink Otp",
			params: OtpParams{
				Email:               "test@example.com",
				CreateUser:          true,
				CodeChallengeMethod: "s256",
				CodeChallenge:       testCodeChallenge,
			},
			expected: struct {
				code     int
				response map[string]interface{}
			}{
				http.StatusOK,
				make(map[string]interface{}),
			},
		},
		{
			desc: "Test (PKCE) Failure, no code challenge",
			params: OtpParams{
				Email:               "test@example.com",
				CreateUser:          true,
				CodeChallengeMethod: "s256",
			},
			expected: struct {
				code     int
				response map[string]interface{}
			}{
				http.StatusBadRequest,
				map[string]interface{}{
					"code":       float64(http.StatusBadRequest),
					"error_code": apierrors.ErrorCodeValidationFailed,
					"msg":        "PKCE flow requires code_challenge_method and code_challenge",
				},
			},
		},
		{
			desc: "Test (PKCE) Failure, no code challenge method",
			params: OtpParams{
				Email:         "test@example.com",
				CreateUser:    true,
				CodeChallenge: testCodeChallenge,
			},
			expected: struct {
				code     int
				response map[string]interface{}
			}{
				http.StatusBadRequest,
				map[string]interface{}{
					"code":       float64(http.StatusBadRequest),
					"error_code": apierrors.ErrorCodeValidationFailed,
					"msg":        "PKCE flow requires code_challenge_method and code_challenge",
				},
			},
		},
		{
			desc: "Test (PKCE) Success, phone with valid params",
			params: OtpParams{
				Phone:               "123456789",
				CreateUser:          true,
				CodeChallengeMethod: "s256",
				CodeChallenge:       testCodeChallenge,
			},
			expected: struct {
				code     int
				response map[string]interface{}
			}{
				http.StatusInternalServerError,
				map[string]interface{}{
					"code": float64(http.StatusInternalServerError),
					"msg":  "Unable to get SMS provider",
				},
			},
		},
	}
	for _, c := range cases {
		ts.Run(c.desc, func() {
			require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(c.params))

			req := httptest.NewRequest(http.MethodPost, "/otp", &buffer)
			req.Header.Set("Content-Type", "application/json")

			w := httptest.NewRecorder()
			ts.API.handler.ServeHTTP(w, req)

			require.Equal(ts.T(), c.expected.code, w.Code)
			data := make(map[string]interface{})
			require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&data))

		})
	}
}

func (ts *OtpTestSuite) TestOtp() {
	// Configured to allow testing of invalid channel params
	ts.Config.External.Phone.Enabled = true
	cases := []struct {
		desc     string
		params   OtpParams
		expected struct {
			code     int
			response map[string]interface{}
		}
	}{
		{
			desc: "Test Success Magiclink Otp",
			params: OtpParams{
				Email:      "test@example.com",
				CreateUser: true,
				Data: map[string]interface{}{
					"somedata": "metadata",
				},
			},
			expected: struct {
				code     int
				response map[string]interface{}
			}{
				http.StatusOK,
				make(map[string]interface{}),
			},
		},
		{
			desc: "Test Failure Pass Both Email & Phone",
			params: OtpParams{
				Email:      "test@example.com",
				Phone:      "123456789",
				CreateUser: true,
			},
			expected: struct {
				code     int
				response map[string]interface{}
			}{
				http.StatusBadRequest,
				map[string]interface{}{
					"code":       float64(http.StatusBadRequest),
					"error_code": apierrors.ErrorCodeValidationFailed,
					"msg":        "Only an email address or phone number should be provided",
				},
			},
		},
		{
			desc: "Test Failure invalid channel param",
			params: OtpParams{
				Phone:      "123456789",
				Channel:    "invalidchannel",
				CreateUser: true,
			},
			expected: struct {
				code     int
				response map[string]interface{}
			}{
				http.StatusBadRequest,
				map[string]interface{}{
					"code":       float64(http.StatusBadRequest),
					"error_code": apierrors.ErrorCodeValidationFailed,
					"msg":        InvalidChannelError,
				},
			},
		},
	}

	for _, c := range cases {
		ts.Run(c.desc, func() {
			var buffer bytes.Buffer
			require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(c.params))

			req := httptest.NewRequest(http.MethodPost, "/otp", &buffer)
			req.Header.Set("Content-Type", "application/json")

			w := httptest.NewRecorder()

			ts.API.handler.ServeHTTP(w, req)

			require.Equal(ts.T(), c.expected.code, w.Code)

			data := make(map[string]interface{})
			require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&data))

			// response should be empty
			assert.Equal(ts.T(), data, c.expected.response)
		})
	}
}

func (ts *OtpTestSuite) postOTPTestJSON(path string, body map[string]any) *httptest.ResponseRecorder {
	var buffer bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(body))
	req := httptest.NewRequest(http.MethodPost, path, &buffer)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	return w
}

func (ts *OtpTestSuite) requireLoginOnlyOtpSuccess(channel, recipient string) {
	ts.T().Helper()
	w := ts.postOTPTestJSON("/otp", map[string]any{channel: recipient, "create_user": false})
	require.Equal(ts.T(), http.StatusOK, w.Code, w.Body.String())
	require.Equal(ts.T(), "{}", w.Body.String())
}

func (ts *OtpTestSuite) checkUnusedEmailQuota() {
	t := ts.T()
	original := ts.API.limiterOpts.Email
	quota := ratelimit.NewBurstLimiter(conf.Rate{Events: 1, OverTime: time.Hour})
	ts.API.limiterOpts.Email = quota
	t.Cleanup(func() {
		ts.API.limiterOpts.Email = original
		assert.True(t, quota.Allow(), "the login-only request consumed the email quota")
	})
}

func (ts *OtpTestSuite) TestNoSignupsForOtp() {
	ts.checkUnusedEmailQuota()
	const email = "newuser@example.com"
	ts.requireLoginOnlyOtpSuccess("email", email)

	_, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.True(ts.T(), models.IsNotFoundError(err), "unexpected lookup result: %v", err)
	require.Empty(ts.T(), ts.Mailer.ConfirmationMailCalls)
	require.Empty(ts.T(), ts.Mailer.MagicLinkMailCalls)
}

// Login-only OTP must not complete an unfinished signup.
func (ts *OtpTestSuite) TestNoLoginOtpForUnconfirmedUser() {
	ts.checkUnusedEmailQuota()
	const email = "unconfirmed@example.com"
	const password = "password-set-by-someone-else"
	u, err := models.NewUser("", email, password, ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(u))

	ts.requireLoginOnlyOtpSuccess("email", email)
	require.Empty(ts.T(), ts.Mailer.ConfirmationMailCalls)
	require.Empty(ts.T(), ts.Mailer.MagicLinkMailCalls)

	user, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.Equal(ts.T(), u.ID, user.ID)
	require.Empty(ts.T(), user.ConfirmationToken)
	require.Empty(ts.T(), user.RecoveryToken)
	require.False(ts.T(), user.IsConfirmed())

	w := ts.postOTPTestJSON("/token?grant_type=password", map[string]any{"email": email, "password": password})
	require.Equal(ts.T(), http.StatusBadRequest, w.Code, w.Body.String())
	var response map[string]any
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&response))
	require.Equal(ts.T(), string(apierrors.ErrorCodeEmailNotConfirmed), response["error_code"])
	require.NotContains(ts.T(), response, "access_token")
	require.NotContains(ts.T(), response, "refresh_token")
}

func (ts *OtpTestSuite) TestLoginOtpForConfirmedUser() {
	const email = "confirmed@example.com"
	u, err := models.NewUser("", email, "password", ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(u))
	require.NoError(ts.T(), u.Confirm(ts.API.db))

	ts.requireLoginOnlyOtpSuccess("email", email)
	require.Empty(ts.T(), ts.Mailer.ConfirmationMailCalls)
	require.Len(ts.T(), ts.Mailer.MagicLinkMailCalls, 1)
	require.Equal(ts.T(), email, ts.Mailer.MagicLinkMailCalls[0].User.GetEmail())
	user, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.NotEmpty(ts.T(), user.RecoveryToken)
}

func (ts *OtpTestSuite) TestLoginOnlyPhoneOtp() {
	const unknown = "15555550104"
	const unconfirmed = "15555550105"
	const confirmed = "15555550106"
	defer enablePhoneTestOTP(ts.Config, map[string]string{
		unknown: "123456", unconfirmed: "123456", confirmed: "123456",
	})()

	for _, phone := range []string{unconfirmed, confirmed} {
		user, err := models.NewUser(phone, "", "password", ts.Config.JWT.Aud, nil)
		require.NoError(ts.T(), err)
		require.NoError(ts.T(), ts.API.db.Create(user))
		if phone == confirmed {
			require.NoError(ts.T(), user.ConfirmPhone(ts.API.db))
		}
	}

	ts.Run("unknown", func() {
		ts.requireLoginOnlyOtpSuccess("phone", unknown)
		_, err := models.FindUserByPhoneAndAudience(ts.API.db, unknown, ts.Config.JWT.Aud)
		require.True(ts.T(), models.IsNotFoundError(err), "unexpected lookup result: %v", err)
	})
	ts.Run("unconfirmed", func() {
		ts.requireLoginOnlyOtpSuccess("phone", unconfirmed)
		user, err := models.FindUserByPhoneAndAudience(ts.API.db, unconfirmed, ts.Config.JWT.Aud)
		require.NoError(ts.T(), err)
		require.False(ts.T(), user.IsPhoneConfirmed())
		require.Empty(ts.T(), user.ConfirmationToken)
	})
	ts.Run("confirmed", func() {
		ts.requireLoginOnlyOtpSuccess("phone", confirmed)
		user, err := models.FindUserByPhoneAndAudience(ts.API.db, confirmed, ts.Config.JWT.Aud)
		require.NoError(ts.T(), err)
		require.NotEmpty(ts.T(), user.ConfirmationToken)
	})
}

// SdamEx: OTP with create_user=true (or omitted default) on an existing
// unconfirmed account must clear any prior password before sending the code
// that will confirm the account.
func (ts *OtpTestSuite) TestSignupOtpClearsUnconfirmedPassword() {
	prevFreq := ts.Config.SMTP.MaxFrequency
	ts.Config.SMTP.MaxFrequency = 0
	defer func() { ts.Config.SMTP.MaxFrequency = prevFreq }()

	cases := []struct {
		desc       string
		email      string
		otpPayload map[string]interface{}
	}{
		{
			desc:  "default create_user",
			email: "otp-default@example.com",
			otpPayload: map[string]interface{}{
				"email": "otp-default@example.com",
			},
		},
		{
			desc:  "explicit create_user=true",
			email: "otp-explicit@example.com",
			otpPayload: map[string]interface{}{
				"email":       "otp-explicit@example.com",
				"create_user": true,
			},
		},
	}

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	for _, c := range cases {
		ts.Run(c.desc, func() {
			firstVal := "testing-first"

			// 1. Unconfirmed signup with password A.
			require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
				"email":    c.email,
				"password": firstVal,
			}).Code)

			// 2. Owner requests email OTP (create_user=true / default).
			require.Equal(ts.T(), http.StatusOK, postJSON("/otp", c.otpPayload).Code)

			u, err := models.FindUserByEmailAndAudience(ts.API.db, c.email, ts.Config.JWT.Aud)
			require.NoError(ts.T(), err)
			require.False(ts.T(), u.IsConfirmed())
			require.NotEmpty(ts.T(), u.ConfirmationToken)
			assert.False(ts.T(), u.HasPassword(), "OTP signup path must clear prior unconfirmed password")

			// 3. Owner confirms the email with the OTP token.
			require.Equal(ts.T(), http.StatusOK, postJSON("/verify", map[string]interface{}{
				"type":       mail.EmailOTPVerification,
				"token_hash": u.ConfirmationToken,
			}).Code)

			confirmed, err := models.FindUserByEmailAndAudience(ts.API.db, c.email, ts.Config.JWT.Aud)
			require.NoError(ts.T(), err)
			require.True(ts.T(), confirmed.IsConfirmed())

			// 4. Password A must not open the confirmed account.
			wLogin := postJSON("/token?grant_type=password", map[string]interface{}{
				"email":    c.email,
				"password": firstVal,
			})
			assert.Equal(ts.T(), http.StatusBadRequest, wLogin.Code, "prior unconfirmed password must not open confirmed account")
			errBody := make(map[string]interface{})
			require.NoError(ts.T(), json.NewDecoder(wLogin.Body).Decode(&errBody))
			assert.Equal(ts.T(), apierrors.ErrorCodeInvalidCredentials, errBody["error_code"])
		})
	}
}

func (ts *OtpTestSuite) TestSubsequentOtp() {
	ts.Config.SMTP.MaxFrequency = 0
	userEmail := "foo@example.com"
	var buffer bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(map[string]interface{}{
		"email": userEmail,
	}))

	req := httptest.NewRequest(http.MethodPost, "/otp", &buffer)
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)

	require.Equal(ts.T(), http.StatusOK, w.Code)

	newUser, err := models.FindUserByEmailAndAudience(ts.API.db, userEmail, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.NotEmpty(ts.T(), newUser.ConfirmationToken)
	require.NotEmpty(ts.T(), newUser.ConfirmationSentAt)
	require.Empty(ts.T(), newUser.RecoveryToken)
	require.Empty(ts.T(), newUser.RecoverySentAt)
	require.Empty(ts.T(), newUser.EmailConfirmedAt)

	// since the signup process hasn't been completed,
	// subsequent requests for another magiclink should not create a recovery token
	require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(map[string]interface{}{
		"email": userEmail,
	}))

	req = httptest.NewRequest(http.MethodPost, "/otp", &buffer)
	req.Header.Set("Content-Type", "application/json")

	w = httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)

	require.Equal(ts.T(), http.StatusOK, w.Code)

	user, err := models.FindUserByEmailAndAudience(ts.API.db, userEmail, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.NotEmpty(ts.T(), user.ConfirmationToken)
	require.NotEmpty(ts.T(), user.ConfirmationSentAt)
	require.Empty(ts.T(), user.RecoveryToken)
	require.Empty(ts.T(), user.RecoverySentAt)
	require.Empty(ts.T(), user.EmailConfirmedAt)
}

// SdamEx: phone variant of the OTP path. /otp with a phone (create_user
// default) on an existing unconfirmed phone account delegates to /signup with a
// random password, so the earlier password must be cleared before the SMS code
// that confirms the phone is sent.
func (ts *OtpTestSuite) TestPhoneOtpClearsUnconfirmedPassword() {
	phone := "15555550103"
	code := "123456"
	defer enablePhoneTestOTP(ts.Config, map[string]string{phone: code})()

	firstVal := "testing-first"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	// 1. Unconfirmed phone signup with password A.
	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"phone":    phone,
		"password": firstVal,
	}).Code)

	// 2. The phone's owner requests an SMS code.
	require.Equal(ts.T(), http.StatusOK, postJSON("/otp", map[string]interface{}{
		"phone": phone,
	}).Code)

	u, err := models.FindUserByPhoneAndAudience(ts.API.db, phone, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.False(ts.T(), u.IsPhoneConfirmed())
	assert.False(ts.T(), u.HasPassword(), "phone OTP signup path must clear prior unconfirmed password")

	// 3. The owner confirms the phone with the SMS code.
	require.Equal(ts.T(), http.StatusOK, postJSON("/verify", map[string]interface{}{
		"type":  smsVerification,
		"phone": phone,
		"token": code,
	}).Code)

	confirmed, err := models.FindUserByPhoneAndAudience(ts.API.db, phone, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.True(ts.T(), confirmed.IsPhoneConfirmed())

	// 4. Password A must not open the confirmed account.
	wLogin := postJSON("/token?grant_type=password", map[string]interface{}{
		"phone":    phone,
		"password": firstVal,
	})
	assert.Equal(ts.T(), http.StatusBadRequest, wLogin.Code, "prior unconfirmed password must not open confirmed account")
	errBody := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLogin.Body).Decode(&errBody))
	assert.Equal(ts.T(), apierrors.ErrorCodeInvalidCredentials, errBody["error_code"])
}
