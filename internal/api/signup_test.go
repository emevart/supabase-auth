package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	mail "github.com/supabase/auth/internal/mailer"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/crypto"
	"github.com/supabase/auth/internal/models"
)

type SignupTestSuite struct {
	suite.Suite
	API    *API
	Config *conf.GlobalConfiguration
}

func TestSignup(t *testing.T) {
	api, config, err := setupAPIForTest()
	require.NoError(t, err)

	ts := &SignupTestSuite{
		API:    api,
		Config: config,
	}
	defer api.db.Close()

	suite.Run(t, ts)
}

func (ts *SignupTestSuite) SetupTest() {
	models.TruncateAll(ts.API.db)
}

// TestSignup tests API /signup route
func (ts *SignupTestSuite) TestSignup() {
	// Request body
	var buffer bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(map[string]interface{}{
		"email":    "test@example.com",
		"password": "test123",
		"data": map[string]interface{}{
			"a": 1,
		},
	}))

	// Setup request
	req := httptest.NewRequest(http.MethodPost, "/signup", &buffer)
	req.Header.Set("Content-Type", "application/json")

	// Setup response recorder
	w := httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)

	require.Equal(ts.T(), http.StatusOK, w.Code)

	data := models.User{}
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&data))
	assert.Equal(ts.T(), "test@example.com", data.GetEmail())
	assert.Equal(ts.T(), ts.Config.JWT.Aud, data.Aud)
	assert.Equal(ts.T(), 1.0, data.UserMetaData["a"])
	assert.Equal(ts.T(), "email", data.AppMetaData["provider"])
	assert.Equal(ts.T(), []interface{}{"email"}, data.AppMetaData["providers"])
}

// TestSignupTwice checks to make sure the same email cannot be registered twice
func (ts *SignupTestSuite) TestSignupTwice() {
	// Request body
	var buffer bytes.Buffer

	encode := func() {
		require.NoError(ts.T(), json.NewEncoder(&buffer).Encode(map[string]interface{}{
			"email":    "test1@example.com",
			"password": "test123",
			"data": map[string]interface{}{
				"a": 1,
			},
		}))
	}

	encode()

	// Setup request
	req := httptest.NewRequest(http.MethodPost, "http://localhost/signup", &buffer)
	req.Header.Set("Content-Type", "application/json")

	// Setup response recorder
	w := httptest.NewRecorder()
	y := httptest.NewRecorder()

	ts.API.handler.ServeHTTP(y, req)
	u, err := models.FindUserByEmailAndAudience(ts.API.db, "test1@example.com", ts.Config.JWT.Aud)
	if err == nil {
		require.NoError(ts.T(), u.Confirm(ts.API.db))
	}

	encode()
	ts.API.handler.ServeHTTP(w, req)

	data := models.User{}
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&data))

	require.Equal(ts.T(), http.StatusOK, w.Code)

	assert.NotEqual(ts.T(), u.ID, data.ID)
	assert.Equal(ts.T(), "test1@example.com", data.GetEmail())
	assert.Equal(ts.T(), ts.Config.JWT.Aud, data.Aud)
	assert.Equal(ts.T(), 1.0, data.UserMetaData["a"])
	assert.Equal(ts.T(), "email", data.AppMetaData["provider"])
	assert.Equal(ts.T(), []interface{}{"email"}, data.AppMetaData["providers"])
}

func (ts *SignupTestSuite) TestVerifySignup() {
	user, err := models.NewUser("123456789", "test@example.com", "testing", ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err)
	user.ConfirmationToken = crypto.GenerateTokenHash(ts.Config.JWT.Secret, user.GetEmail(), "942735")
	now := time.Now()
	user.ConfirmationSentAt = &now
	require.NoError(ts.T(), ts.API.db.Create(user))
	require.NoError(ts.T(), models.CreateOneTimeToken(ts.API.db, user.ID, user.GetEmail(), user.ConfirmationToken, models.ConfirmationToken))

	// Find test user
	u, err := models.FindUserByEmailAndAudience(ts.API.db, "test@example.com", ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)

	// Setup request
	reqUrl := fmt.Sprintf("http://localhost/verify?type=%s&token=%s", mail.SignupVerification, u.ConfirmationToken)
	req := httptest.NewRequest(http.MethodGet, reqUrl, nil)

	// Setup response recorder
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	assert.Equal(ts.T(), http.StatusSeeOther, w.Code)

	urlVal, err := url.Parse(w.Result().Header.Get("Location"))
	require.NoError(ts.T(), err)
	v, err := url.ParseQuery(urlVal.Fragment)
	require.NoError(ts.T(), err)
	require.NotEmpty(ts.T(), v.Get("access_token"))
	require.NotEmpty(ts.T(), v.Get("expires_in"))
	require.NotEmpty(ts.T(), v.Get("refresh_token"))
}

// SdamEx: pre-account hijacking via contested unconfirmed signup.
// When an address is registered with password A (unconfirmed), a later signup
// with a different password B must clear password A before sending the new
// confirmation so that password A cannot open the account once confirmed.
func (ts *SignupTestSuite) TestContestedUnconfirmedSignupClearsPassword() {
	prevFreq := ts.Config.SMTP.MaxFrequency
	ts.Config.SMTP.MaxFrequency = 0
	defer func() { ts.Config.SMTP.MaxFrequency = prevFreq }()

	email := "contested@example.com"
	firstVal := "testing-first"
	secondVal := "testing-second"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	// 1. First signup (unconfirmed) with password A.
	w1 := postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": firstVal,
	})
	require.Equal(ts.T(), http.StatusOK, w1.Code)

	u1, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.False(ts.T(), u1.IsConfirmed())
	firstToken := u1.ConfirmationToken
	require.NotEmpty(ts.T(), firstToken)

	// Login with password A before confirmation returns email_not_confirmed.
	wLoginBefore := postJSON("/token?grant_type=password", map[string]interface{}{
		"email":    email,
		"password": firstVal,
	})
	require.Equal(ts.T(), http.StatusBadRequest, wLoginBefore.Code)
	errBody := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLoginBefore.Body).Decode(&errBody))
	require.Equal(ts.T(), apierrors.ErrorCodeEmailNotConfirmed, errBody["error_code"])

	// 2. Second signup for the same address with a different password B.
	w2 := postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": secondVal,
	})
	require.Equal(ts.T(), http.StatusOK, w2.Code)
	rawBody2 := w2.Body.String()
	assert.NotContains(ts.T(), rawBody2, firstVal)
	assert.NotContains(ts.T(), rawBody2, secondVal)

	respUser := models.User{}
	require.NoError(ts.T(), json.Unmarshal([]byte(rawBody2), &respUser))
	assert.Equal(ts.T(), email, respUser.GetEmail())
	assert.Equal(ts.T(), ts.Config.JWT.Aud, respUser.Aud)
	assert.Nil(ts.T(), respUser.EmailConfirmedAt)
	assert.Equal(ts.T(), "email", respUser.AppMetaData["provider"])

	u2, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.False(ts.T(), u2.IsConfirmed())
	require.NotEmpty(ts.T(), u2.ConfirmationToken)
	require.NotEqual(ts.T(), firstToken, u2.ConfirmationToken)
	assert.False(ts.T(), u2.HasPassword(), "contested signup must clear prior unconfirmed password")

	// 3. Owner confirms the email with the newly issued confirmation token.
	wVerify := postJSON("/verify", map[string]interface{}{
		"type":       mail.EmailOTPVerification,
		"token_hash": u2.ConfirmationToken,
	})
	require.Equal(ts.T(), http.StatusOK, wVerify.Code)

	u3, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.True(ts.T(), u3.IsConfirmed())

	// 4. Neither password A (from first signup) nor password B (unverified) may open the account.
	wLoginA := postJSON("/token?grant_type=password", map[string]interface{}{
		"email":    email,
		"password": firstVal,
	})
	assert.Equal(ts.T(), http.StatusBadRequest, wLoginA.Code, "password from unfinished signup must not open confirmed account")
	errA := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLoginA.Body).Decode(&errA))
	assert.Equal(ts.T(), apierrors.ErrorCodeInvalidCredentials, errA["error_code"])

	wLoginB := postJSON("/token?grant_type=password", map[string]interface{}{
		"email":    email,
		"password": secondVal,
	})
	assert.Equal(ts.T(), http.StatusBadRequest, wLoginB.Code)
	errB := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLoginB.Body).Decode(&errB))
	assert.Equal(ts.T(), apierrors.ErrorCodeInvalidCredentials, errB["error_code"])
}

// SdamEx: repeating an unconfirmed signup with the same password keeps it.
func (ts *SignupTestSuite) TestRepeatedUnconfirmedSignupSamePasswordKeepsPassword() {
	prevFreq := ts.Config.SMTP.MaxFrequency
	ts.Config.SMTP.MaxFrequency = 0
	defer func() { ts.Config.SMTP.MaxFrequency = prevFreq }()

	email := "same-pass@example.com"
	inputVal := "testing-same"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": inputVal,
	}).Code)

	first, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.True(ts.T(), first.HasPassword())
	storedHash := *first.EncryptedPassword

	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": inputVal,
	}).Code)

	u, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.True(ts.T(), u.HasPassword())
	assert.Equal(ts.T(), storedHash, *u.EncryptedPassword, "same password must keep the stored hash unchanged")

	wVerify := postJSON("/verify", map[string]interface{}{
		"type":       mail.EmailOTPVerification,
		"token_hash": u.ConfirmationToken,
	})
	require.Equal(ts.T(), http.StatusOK, wVerify.Code)

	wLogin := postJSON("/token?grant_type=password", map[string]interface{}{
		"email":    email,
		"password": inputVal,
	})
	require.Equal(ts.T(), http.StatusOK, wLogin.Code)
	tok := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLogin.Body).Decode(&tok))
	assert.NotEmpty(ts.T(), tok["access_token"])
}

// SdamEx: normal single signup keeps the password and login works after confirmation.
func (ts *SignupTestSuite) TestSingleSignupPasswordWorksAfterConfirmation() {
	email := "single@example.com"
	inputVal := "testing-single"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": inputVal,
	}).Code)

	u, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)

	require.Equal(ts.T(), http.StatusOK, postJSON("/verify", map[string]interface{}{
		"type":       mail.EmailOTPVerification,
		"token_hash": u.ConfirmationToken,
	}).Code)

	wLogin := postJSON("/token?grant_type=password", map[string]interface{}{
		"email":    email,
		"password": inputVal,
	})
	require.Equal(ts.T(), http.StatusOK, wLogin.Code)
	tok := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLogin.Body).Decode(&tok))
	assert.NotEmpty(ts.T(), tok["access_token"])
}

// enablePhoneTestOTP turns on phone signups that use fixed test OTPs (no SMS is
// sent) and returns a function that restores the previous configuration.
func enablePhoneTestOTP(config *conf.GlobalConfiguration, otps map[string]string) func() {
	prevPhoneEnabled := config.External.Phone.Enabled
	prevSms := config.Sms

	config.External.Phone.Enabled = true
	config.Sms.Autoconfirm = false
	config.Sms.MaxFrequency = 0
	config.Sms.TestOTP = otps

	return func() {
		config.External.Phone.Enabled = prevPhoneEnabled
		config.Sms = prevSms
	}
}

// SdamEx: phone variant of the contested signup. A later phone signup with a
// different password must clear the earlier password before the SMS code that
// confirms the phone is sent, so that password cannot open the account.
func (ts *SignupTestSuite) TestContestedUnconfirmedPhoneSignupClearsPassword() {
	phone := "15555550101"
	code := "123456"
	defer enablePhoneTestOTP(ts.Config, map[string]string{phone: code})()

	firstVal := "testing-first"
	secondVal := "testing-second"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	// 1. Phone signup (unconfirmed) with password A.
	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"phone":    phone,
		"password": firstVal,
	}).Code)

	u1, err := models.FindUserByPhoneAndAudience(ts.API.db, phone, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.False(ts.T(), u1.IsPhoneConfirmed())
	require.True(ts.T(), u1.HasPassword())

	// 2. The phone's owner signs up with a different password B.
	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"phone":    phone,
		"password": secondVal,
	}).Code)

	u2, err := models.FindUserByPhoneAndAudience(ts.API.db, phone, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.False(ts.T(), u2.IsPhoneConfirmed())
	assert.False(ts.T(), u2.HasPassword(), "contested phone signup must clear prior unconfirmed password")

	// 3. The owner confirms the phone with the SMS code.
	require.Equal(ts.T(), http.StatusOK, postJSON("/verify", map[string]interface{}{
		"type":  smsVerification,
		"phone": phone,
		"token": code,
	}).Code)

	u3, err := models.FindUserByPhoneAndAudience(ts.API.db, phone, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.True(ts.T(), u3.IsPhoneConfirmed())

	// 4. Password A must not open the confirmed account.
	wLogin := postJSON("/token?grant_type=password", map[string]interface{}{
		"phone":    phone,
		"password": firstVal,
	})
	assert.Equal(ts.T(), http.StatusBadRequest, wLogin.Code, "password from unfinished phone signup must not open confirmed account")
	errBody := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLogin.Body).Decode(&errBody))
	assert.Equal(ts.T(), apierrors.ErrorCodeInvalidCredentials, errBody["error_code"])
}

// SdamEx: a normal single phone signup keeps its password through the SMS
// confirmation. This is why smsVerify itself must not clear the password.
func (ts *SignupTestSuite) TestSinglePhoneSignupPasswordWorksAfterConfirmation() {
	phone := "15555550102"
	code := "123456"
	defer enablePhoneTestOTP(ts.Config, map[string]string{phone: code})()

	inputVal := "testing-single"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"phone":    phone,
		"password": inputVal,
	}).Code)

	require.Equal(ts.T(), http.StatusOK, postJSON("/verify", map[string]interface{}{
		"type":  smsVerification,
		"phone": phone,
		"token": code,
	}).Code)

	wLogin := postJSON("/token?grant_type=password", map[string]interface{}{
		"phone":    phone,
		"password": inputVal,
	})
	require.Equal(ts.T(), http.StatusOK, wLogin.Code)
	tok := make(map[string]interface{})
	require.NoError(ts.T(), json.NewDecoder(wLogin.Body).Decode(&tok))
	assert.NotEmpty(ts.T(), tok["access_token"])
}

// SdamEx: /signup against an already confirmed user must not clear or change
// the stored password; the confirmed owner keeps logging in with it.
func (ts *SignupTestSuite) TestSignupAgainstConfirmedUserKeepsPassword() {
	prevFreq := ts.Config.SMTP.MaxFrequency
	ts.Config.SMTP.MaxFrequency = 0
	defer func() { ts.Config.SMTP.MaxFrequency = prevFreq }()

	email := "confirmed-owner@example.com"
	ownerVal := "testing-owner"
	otherVal := "testing-other"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": ownerVal,
	}).Code)

	u, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.Equal(ts.T(), http.StatusOK, postJSON("/verify", map[string]interface{}{
		"type":       mail.EmailOTPVerification,
		"token_hash": u.ConfirmationToken,
	}).Code)

	confirmed, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.True(ts.T(), confirmed.IsConfirmed())
	require.True(ts.T(), confirmed.HasPassword())
	storedHash := *confirmed.EncryptedPassword

	// Someone else signs up with the confirmed address and another password.
	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": otherVal,
	}).Code)

	after, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.True(ts.T(), after.HasPassword(), "signup against a confirmed user must not clear its password")
	assert.Equal(ts.T(), storedHash, *after.EncryptedPassword)

	wLogin := postJSON("/token?grant_type=password", map[string]interface{}{
		"email":    email,
		"password": ownerVal,
	})
	require.Equal(ts.T(), http.StatusOK, wLogin.Code)
}

// SdamEx: a stored hash that cannot be decrypted (for example after its key was
// rotated out) must not turn a repeated signup into a 500 that reveals the
// account. It is treated as a different password and cleared.
func (ts *SignupTestSuite) TestContestedSignupUndecryptablePasswordIsCleared() {
	prevFreq := ts.Config.SMTP.MaxFrequency
	ts.Config.SMTP.MaxFrequency = 0
	defer func() { ts.Config.SMTP.MaxFrequency = prevFreq }()

	email := "undecryptable@example.com"
	firstVal := "testing-first"
	secondVal := "testing-second"

	postJSON := func(path string, body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPost, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	require.Equal(ts.T(), http.StatusOK, postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": firstVal,
	}).Code)

	// Re-store the password encrypted under a key id the server no longer has.
	u, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), u.SetPassword(context.Background(), firstVal, true, "rotated-out", "pwFoiPyybQMqNmYVN0gUnpbfpGQV2sDv9vp0ZAxi_Y4"))
	require.NoError(ts.T(), ts.API.db.UpdateOnly(u, "encrypted_password"))

	w := postJSON("/signup", map[string]interface{}{
		"email":    email,
		"password": secondVal,
	})
	assert.Equal(ts.T(), http.StatusOK, w.Code, "undecryptable stored password must not fail the signup")

	after, err := models.FindUserByEmailAndAudience(ts.API.db, email, ts.Config.JWT.Aud)
	require.NoError(ts.T(), err)
	assert.False(ts.T(), after.HasPassword(), "undecryptable stored password must be cleared")
}
