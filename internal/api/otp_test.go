package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	mail "github.com/supabase/auth/internal/mailer"
	"github.com/supabase/auth/internal/models"
)

type OtpTestSuite struct {
	suite.Suite
	API    *API
	Config *conf.GlobalConfiguration
}

func TestOtp(t *testing.T) {
	api, config, err := setupAPIForTest()
	require.NoError(t, err)

	ts := &OtpTestSuite{
		API:    api,
		Config: config,
	}
	defer api.db.Close()

	suite.Run(t, ts)
}

func (ts *OtpTestSuite) SetupTest() {
	models.TruncateAll(ts.API.db)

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

func (ts *OtpTestSuite) TestNoSignupsForOtp() {
	var buffer bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(map[string]interface{}{
		"email":       "newuser@example.com",
		"create_user": false,
	}))

	req := httptest.NewRequest(http.MethodPost, "/otp", &buffer)
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)

	require.Equal(ts.T(), http.StatusUnprocessableEntity, w.Code)

	data := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&data))

	// response should be empty
	assert.Equal(ts.T(), data, map[string]interface{}{
		"code":       float64(http.StatusUnprocessableEntity),
		"error_code": apierrors.ErrorCodeOTPDisabled,
		"msg":        "Signups not allowed for otp",
	})
}

// SdamEx: login-only OTP must not be sent to an unconfirmed account, and the
// answer must be identical to the one for an unknown address.
func (ts *OtpTestSuite) TestNoLoginOtpForUnconfirmedUser() {
	ts.Config.SMTP.MaxFrequency = 0
	userEmail := "unconfirmed@example.com"
	u, err := models.NewUser("", userEmail, "password-set-by-someone-else", ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(u))
	require.False(ts.T(), u.IsConfirmed())

	var buffer bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(map[string]interface{}{
		"email":       userEmail,
		"create_user": false,
	}))
	req := httptest.NewRequest(http.MethodPost, "/otp", &buffer)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)

	require.Equal(ts.T(), http.StatusUnprocessableEntity, w.Code)
	data := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&data))
	assert.Equal(ts.T(), map[string]interface{}{
		"code":       float64(http.StatusUnprocessableEntity),
		"error_code": apierrors.ErrorCodeOTPDisabled,
		"msg":        "Signups not allowed for otp",
	}, data)

	// No code was issued and the account stays unconfirmed.
	user, err := models.FindUserByEmailAndAudience(ts.API.db, userEmail, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.Empty(ts.T(), user.ConfirmationToken)
	require.Empty(ts.T(), user.RecoveryToken)
	require.False(ts.T(), user.IsConfirmed())
}

// SdamEx: a confirmed account still gets the login code with create_user=false.
func (ts *OtpTestSuite) TestLoginOtpForConfirmedUser() {
	ts.Config.SMTP.MaxFrequency = 0
	userEmail := "confirmed@example.com"
	u, err := models.NewUser("", userEmail, "password", ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(u))
	require.NoError(ts.T(), u.Confirm(ts.API.db))

	var buffer bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(map[string]interface{}{
		"email":       userEmail,
		"create_user": false,
	}))
	req := httptest.NewRequest(http.MethodPost, "/otp", &buffer)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)

	require.Equal(ts.T(), http.StatusOK, w.Code)
	user, err := models.FindUserByEmailAndAudience(ts.API.db, userEmail, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.NotEmpty(ts.T(), user.RecoveryToken)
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
