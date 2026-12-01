package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatih/structs"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
	"golang.org/x/oauth2"
)

// Test values only: no real VK application, keys or personal data.
const (
	vkTestClientID    = "51234567"
	vkTestServiceKey  = "testsecret"
	vkTestRedirectURI = "https://auth.example.com/callback"
	vkTestCode        = "vk-test-code"
	vkTestDeviceID    = "vk-test-device"
	vkTestVerifier    = "vk-test-verifier-0123456789-0123456789-0123456789"
	vkTestJWT         = "eyJhbGciOiJIUzI1NiJ9.eyJwcm92aWRlciI6InZrIn0.c2lnbmF0dXJl"
	vkTestAccess      = "vk-test-access"
	vkTestRefresh     = "vk-test-refresh"
	vkTestIDJWT       = "vk-test-id-jwt"
	vkTestUserID      = "1234567890"
)

var vkTestState = WrapVKState(vkTestJWT)

func vkExchangeBody(state string, userID string) string {
	return fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"id_token":%q,"token_type":"Bearer","expires_in":3600,"user_id":%s,"state":%q,"scope":"vkid.personal_info email"}`,
		vkTestAccess, vkTestRefresh, vkTestIDJWT, userID, state)
}

func vkProfileBody(userID string, email string) string {
	emailField := ""
	if email != "" {
		emailField = fmt.Sprintf(`,"email":%q`, email)
	}
	return fmt.Sprintf(`{"user":{"user_id":%s,"first_name":"Ivan","last_name":"Testov","avatar":"https://avatar.example.com/a.jpg","sex":2,"birthday":"01.01.2000","phone":"70000000000","verified":true%s}}`,
		userID, emailField)
}

type vkRecordedRequest struct {
	method        string
	contentType   string
	authorization string
	rawQuery      string
	form          url.Values
}

type vkMock struct {
	mu sync.Mutex

	exchangeStatus int
	exchangeBody   string
	profileStatus  int
	profileBody    string

	exchanges []vkRecordedRequest
	profiles  []vkRecordedRequest
}

func newVKMock(t *testing.T) (*vkMock, *httptest.Server) {
	m := &vkMock{
		exchangeStatus: http.StatusOK,
		exchangeBody:   vkExchangeBody(vkTestState, vkTestUserID),
		profileStatus:  http.StatusOK,
		profileBody:    vkProfileBody(`"`+vkTestUserID+`"`, "ivan@example.com"),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		form, err := url.ParseQuery(string(body))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rec := vkRecordedRequest{
			method:        r.Method,
			contentType:   r.Header.Get("Content-Type"),
			authorization: r.Header.Get("Authorization"),
			rawQuery:      r.URL.RawQuery,
			form:          form,
		}

		m.mu.Lock()
		defer m.mu.Unlock()
		switch r.URL.Path {
		case "/oauth2/auth":
			m.exchanges = append(m.exchanges, rec)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(m.exchangeStatus)
			fmt.Fprint(w, m.exchangeBody)
		case "/oauth2/user_info":
			m.profiles = append(m.profiles, rec)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(m.profileStatus)
			fmt.Fprint(w, m.profileBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return m, server
}

func (m *vkMock) counts() (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.exchanges), len(m.profiles)
}

func (m *vkMock) lastExchange(t *testing.T) vkRecordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	require.NotEmpty(t, m.exchanges)
	return m.exchanges[len(m.exchanges)-1]
}

func (m *vkMock) lastProfile(t *testing.T) vkRecordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	require.NotEmpty(t, m.profiles)
	return m.profiles[len(m.profiles)-1]
}

func (m *vkMock) set(fn func(m *vkMock)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(m)
}

func vkTestConfig(baseURL string) conf.OAuthProviderConfiguration {
	return conf.OAuthProviderConfiguration{
		Enabled:     true,
		ClientID:    []string{vkTestClientID},
		Secret:      vkTestServiceKey,
		RedirectURI: vkTestRedirectURI,
		URL:         baseURL,
	}
}

func newTestVKProvider(t *testing.T, baseURL string, trustEmail bool) *VKProvider {
	p, err := NewVKProvider(vkTestConfig(baseURL), trustEmail)
	require.NoError(t, err)
	vk, ok := p.(*VKProvider)
	require.True(t, ok, "NewVKProvider must return *VKProvider")
	return vk
}

func vkCallbackQuery(deviceID, state string) url.Values {
	q := url.Values{}
	q.Set("code", vkTestCode)
	q.Set("device_id", deviceID)
	q.Set("state", state)
	return q
}

// vkExchange performs the code exchange the way oAuthCallback does it.
func vkExchange(t *testing.T, p *VKProvider) (*oauth2.Token, error) {
	opts, err := p.CallbackTokenOptions(vkCallbackQuery(vkTestDeviceID, vkTestState))
	require.NoError(t, err)
	opts = append([]oauth2.AuthCodeOption{oauth2.VerifierOption(vkTestVerifier)}, opts...)
	return p.GetOAuthToken(context.Background(), vkTestCode, opts...)
}

func requireNoSensitiveValues(t *testing.T, err error, extra ...string) {
	t.Helper()
	require.Error(t, err)
	msg := err.Error()
	for _, s := range append([]string{vkTestServiceKey, vkTestCode, vkTestDeviceID, vkTestVerifier, vkTestAccess, vkTestRefresh, vkTestIDJWT, vkTestState}, extra...) {
		require.NotContains(t, msg, s)
	}
}

func sortedKeys(v url.Values) []string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestVKProviderConfiguration(t *testing.T) {
	p := newTestVKProvider(t, "", false)
	require.True(t, p.RequiresPKCE())
	require.Equal(t, "https://id.vk.ru/authorize", p.oauth.Endpoint.AuthURL)
	require.Equal(t, "https://id.vk.ru/oauth2/auth", p.oauth.Endpoint.TokenURL)
	require.Equal(t, "https://id.vk.ru/oauth2/user_info", p.userInfoURL)
	require.Equal(t, oauth2.AuthStyleInParams, p.oauth.Endpoint.AuthStyle)
	require.Empty(t, p.oauth.ClientSecret, "VK ID has no client secret; the secret is the service token")
	require.Equal(t, []string{"email"}, p.oauth.Scopes)

	p = newTestVKProvider(t, "http://vk.test/", false)
	require.Equal(t, "http://vk.test/authorize", p.oauth.Endpoint.AuthURL)
	require.Equal(t, "http://vk.test/oauth2/auth", p.oauth.Endpoint.TokenURL)
	require.Equal(t, "http://vk.test/oauth2/user_info", p.userInfoURL)

	disabled := vkTestConfig("")
	disabled.Enabled = false
	_, err := NewVKProvider(disabled, false)
	require.Error(t, err)

	noSecret := vkTestConfig("")
	noSecret.Secret = ""
	_, err = NewVKProvider(noSecret, false)
	require.Error(t, err)
}

func TestVKAuthCodeURLWhitelist(t *testing.T) {
	p := newTestVKProvider(t, "", false)

	// Everything external.go forwards from the /authorize query arrives as
	// options before the PKCE challenge. None of it may reach VK.
	authURL := p.AuthCodeURL(vkTestJWT,
		oauth2.SetAuthURLParam("scope", "phone"),
		oauth2.SetAuthURLParam("scopes", "phone"),
		oauth2.SetAuthURLParam("state", "attacker-state"),
		oauth2.SetAuthURLParam("redirect_to", "https://evil.example.com"),
		oauth2.SetAuthURLParam("invite_token", "invite-123"),
		oauth2.SetAuthURLParam("redirect_uri", "https://evil.example.com/callback"),
		oauth2.SetAuthURLParam("client_id", "999"),
		oauth2.SetAuthURLParam("response_type", "token"),
		oauth2.SetAuthURLParam("prompt", "none"),
		oauth2.SetAuthURLParam("provider", "ok_ru"),
		oauth2.SetAuthURLParam("ip", "203.0.113.1"),
		oauth2.S256ChallengeOption(vkTestVerifier),
	)

	u, err := url.Parse(authURL)
	require.NoError(t, err)
	require.Equal(t, "https", u.Scheme)
	require.Equal(t, "id.vk.ru", u.Host)
	require.Equal(t, "/authorize", u.Path)

	q := u.Query()
	require.Equal(t, []string{"client_id", "code_challenge", "code_challenge_method", "redirect_uri", "response_type", "scope", "state"}, sortedKeys(q))
	for k, v := range q {
		require.Len(t, v, 1, "parameter %s must appear once", k)
	}
	require.Equal(t, "code", q.Get("response_type"))
	require.Equal(t, vkTestClientID, q.Get("client_id"))
	require.Equal(t, vkTestRedirectURI, q.Get("redirect_uri"))
	require.Equal(t, "email", q.Get("scope"))
	require.Equal(t, vkTestState, q.Get("state"))
	require.Equal(t, oauth2.S256ChallengeFromVerifier(vkTestVerifier), q.Get("code_challenge"))
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.NotContains(t, authURL, "evil")
	require.NotContains(t, authURL, "phone")
	require.NotContains(t, authURL, "invite")
}

func TestVKAuthCodeURLWithoutChallengeOmitsPKCE(t *testing.T) {
	p := newTestVKProvider(t, "", false)
	u, err := url.Parse(p.AuthCodeURL(vkTestJWT, oauth2.SetAuthURLParam("code_challenge", "from-request")))
	require.NoError(t, err)
	require.Equal(t, []string{"client_id", "redirect_uri", "response_type", "scope", "state"}, sortedKeys(u.Query()))
}

func TestVKStateWrapper(t *testing.T) {
	wrapped := WrapVKState(vkTestJWT)
	require.NotContains(t, wrapped, ".")
	require.Regexp(t, regexp.MustCompile(`^[A-Za-z0-9_-]{32,}$`), wrapped)

	unwrapped, ok := UnwrapVKState(wrapped)
	require.True(t, ok)
	require.Equal(t, vkTestJWT, unwrapped)

	cases := []struct {
		name  string
		state string
	}{
		{"plain JWT stays as is", vkTestJWT},
		{"empty", ""},
		{"not base64url", "not*base64url"},
		{"decodes without dots", WrapVKState("nodotsatall")},
		{"decodes with one dot", WrapVKState("one.dot")},
		{"decodes with three dots", WrapVKState("a.b.c.d")},
		{"padded base64 is not the wrapper", WrapVKState(vkTestJWT) + "=="},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := UnwrapVKState(c.state)
			require.False(t, ok)
			require.Equal(t, c.state, got)
		})
	}
}

func TestVKCallbackTokenOptions(t *testing.T) {
	p := newTestVKProvider(t, "", false)

	t.Run("valid", func(t *testing.T) {
		opts, err := p.CallbackTokenOptions(vkCallbackQuery(vkTestDeviceID, vkTestState))
		require.NoError(t, err)
		v := authCodeOptionValues(opts)
		require.Equal(t, vkTestDeviceID, v.Get("device_id"))
		require.Equal(t, vkTestState, v.Get("state"))
	})

	t.Run("device_id of 256 printable characters", func(t *testing.T) {
		_, err := p.CallbackTokenOptions(vkCallbackQuery(strings.Repeat("~", 256), vkTestState))
		require.NoError(t, err)
	})

	invalid := []struct {
		name  string
		query url.Values
	}{
		{"missing device_id", url.Values{"code": {vkTestCode}, "state": {vkTestState}}},
		{"empty device_id", vkCallbackQuery("", vkTestState)},
		{"device_id longer than 256", vkCallbackQuery(strings.Repeat("a", 257), vkTestState)},
		{"device_id with newline", vkCallbackQuery("vk-test\ndevice", vkTestState)},
		{"device_id with NUL", vkCallbackQuery("vk-test\x00device", vkTestState)},
		{"device_id with DEL", vkCallbackQuery("vk-test\x7fdevice", vkTestState)},
		{"device_id with non-ASCII", vkCallbackQuery("устройство", vkTestState)},
		{"two device_id values", url.Values{"code": {vkTestCode}, "device_id": {"vk-device-one", "vk-device-two"}, "state": {vkTestState}}},
		{"missing state", url.Values{"code": {vkTestCode}, "device_id": {vkTestDeviceID}}},
		{"state with dots", vkCallbackQuery(vkTestDeviceID, vkTestJWT)},
	}
	for _, c := range invalid {
		t.Run(c.name, func(t *testing.T) {
			opts, err := p.CallbackTokenOptions(c.query)
			require.Error(t, err)
			require.Nil(t, opts)
			for _, d := range c.query["device_id"] {
				if d != "" {
					require.NotContains(t, err.Error(), d)
				}
			}
		})
	}
}

func TestVKGetOAuthTokenRequestShape(t *testing.T) {
	m, server := newVKMock(t)
	p := newTestVKProvider(t, server.URL, false)

	tok, err := vkExchange(t, p)
	require.NoError(t, err)

	req := m.lastExchange(t)
	require.Equal(t, http.MethodPost, req.method)
	require.Equal(t, "application/x-www-form-urlencoded", req.contentType)
	require.Empty(t, req.authorization, "client credentials must not go to the Authorization header")
	require.Empty(t, req.rawQuery, "parameters go in the body")
	require.Equal(t, []string{"client_id", "code", "code_verifier", "device_id", "grant_type", "redirect_uri", "service_token", "state"}, sortedKeys(req.form))
	require.Equal(t, "authorization_code", req.form.Get("grant_type"))
	require.Equal(t, vkTestCode, req.form.Get("code"))
	require.Equal(t, vkTestVerifier, req.form.Get("code_verifier"))
	require.Equal(t, vkTestRedirectURI, req.form.Get("redirect_uri"))
	require.Equal(t, vkTestClientID, req.form.Get("client_id"))
	require.Equal(t, vkTestDeviceID, req.form.Get("device_id"))
	require.Equal(t, vkTestState, req.form.Get("state"))
	require.Equal(t, vkTestServiceKey, req.form.Get("service_token"))

	require.Equal(t, vkTestAccess, tok.AccessToken)
	require.Empty(t, tok.RefreshToken, "the VK refresh token must not leave the provider")
	require.Nil(t, tok.Extra("refresh_token"))
	require.Nil(t, tok.Extra("id_token"))
	require.Equal(t, vkTestUserID, tok.Extra("user_id"))
}

func TestVKGetOAuthTokenRequiresCallbackOptions(t *testing.T) {
	m, server := newVKMock(t)
	p := newTestVKProvider(t, server.URL, false)
	ctx := context.Background()

	cases := []struct {
		name string
		opts []oauth2.AuthCodeOption
	}{
		{"nothing", nil},
		{"verifier only", []oauth2.AuthCodeOption{oauth2.VerifierOption(vkTestVerifier)}},
		{"no verifier", []oauth2.AuthCodeOption{
			oauth2.SetAuthURLParam("device_id", vkTestDeviceID),
			oauth2.SetAuthURLParam("state", vkTestState),
		}},
		{"invalid device_id", []oauth2.AuthCodeOption{
			oauth2.VerifierOption(vkTestVerifier),
			oauth2.SetAuthURLParam("device_id", "bad\ndevice"),
			oauth2.SetAuthURLParam("state", vkTestState),
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := p.GetOAuthToken(ctx, vkTestCode, c.opts...)
			requireNoSensitiveValues(t, err)
		})
	}
	exchanges, profiles := m.counts()
	require.Zero(t, exchanges, "no request may reach VK without device_id, state and verifier")
	require.Zero(t, profiles)
}

func TestVKGetOAuthTokenState(t *testing.T) {
	t.Run("mismatch", func(t *testing.T) {
		m, server := newVKMock(t)
		m.set(func(m *vkMock) { m.exchangeBody = vkExchangeBody(WrapVKState("x.y.z"), vkTestUserID) })
		p := newTestVKProvider(t, server.URL, false)
		_, err := vkExchange(t, p)
		requireNoSensitiveValues(t, err, WrapVKState("x.y.z"))
	})

	t.Run("absent in response", func(t *testing.T) {
		m, server := newVKMock(t)
		m.set(func(m *vkMock) {
			m.exchangeBody = fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","expires_in":3600,"user_id":%s}`, vkTestAccess, vkTestUserID)
		})
		p := newTestVKProvider(t, server.URL, false)
		tok, err := vkExchange(t, p)
		require.NoError(t, err)
		require.Equal(t, vkTestUserID, tok.Extra("user_id"))
	})
}

func TestVKGetOAuthTokenErrors(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantCode string
	}{
		{"error with status 200", http.StatusOK, `{"error":"invalid_client","error_description":"leak-description","state":"leak-state"}`, "invalid_client"},
		{"error with status 400", http.StatusBadRequest, `{"error":"invalid_request","error_description":"leak-description"}`, "invalid_request"},
		{"error with status 401", http.StatusUnauthorized, `{"error":"access_denied"}`, "access_denied"},
		{"error code outside the allowed form", http.StatusBadRequest, `{"error":"Leak Code <script>"}`, ""},
		{"non-JSON 500", http.StatusInternalServerError, `<html>leak-html</html>`, ""},
		{"missing access token", http.StatusOK, fmt.Sprintf(`{"user_id":%s,"state":%q}`, vkTestUserID, vkTestState), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, server := newVKMock(t)
			m.set(func(m *vkMock) {
				m.exchangeStatus = c.status
				m.exchangeBody = c.body
			})
			p := newTestVKProvider(t, server.URL, false)
			_, err := vkExchange(t, p)
			requireNoSensitiveValues(t, err, "leak", "Leak", "<script>")
			if c.wantCode != "" {
				require.Contains(t, err.Error(), c.wantCode)
			}
			_, profiles := m.counts()
			require.Zero(t, profiles)
		})
	}
}

func TestVKGetOAuthTokenUserID(t *testing.T) {
	cases := []struct {
		name   string
		userID string
		want   string
	}{
		{"number", "1234567890", "1234567890"},
		{"string", `"1234567890"`, "1234567890"},
		{"missing", "null", ""},
		{"fraction", "1.5", ""},
		{"negative", "-5", ""},
		{"not digits", `"id-1"`, ""},
		{"empty string", `""`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, server := newVKMock(t)
			m.set(func(m *vkMock) { m.exchangeBody = vkExchangeBody(vkTestState, c.userID) })
			p := newTestVKProvider(t, server.URL, false)
			tok, err := vkExchange(t, p)
			if c.want == "" {
				requireNoSensitiveValues(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.want, tok.Extra("user_id"))
		})
	}
}

func TestVKGetUserDataMapping(t *testing.T) {
	m, server := newVKMock(t)
	p := newTestVKProvider(t, server.URL, true)

	tok, err := vkExchange(t, p)
	require.NoError(t, err)
	data, err := p.GetUserData(context.Background(), tok)
	require.NoError(t, err)

	req := m.lastProfile(t)
	require.Equal(t, http.MethodPost, req.method)
	require.Equal(t, "application/x-www-form-urlencoded", req.contentType)
	require.Empty(t, req.authorization)
	require.Empty(t, req.rawQuery)
	require.Equal(t, []string{"access_token", "client_id"}, sortedKeys(req.form))
	require.Equal(t, vkTestAccess, req.form.Get("access_token"))
	require.Equal(t, vkTestClientID, req.form.Get("client_id"))

	c := data.Metadata
	require.NotNil(t, c)
	require.Equal(t, "https://id.vk.ru", c.Issuer)
	require.Equal(t, vkTestUserID, c.Subject)
	require.Equal(t, vkTestUserID, c.ProviderId)
	require.Equal(t, "Ivan", c.GivenName)
	require.Equal(t, "Testov", c.FamilyName)
	require.Equal(t, "Ivan Testov", c.Name)
	require.Equal(t, "Ivan Testov", c.FullName)
	require.Equal(t, "https://avatar.example.com/a.jpg", c.Picture)
	require.Equal(t, "https://avatar.example.com/a.jpg", c.AvatarURL)
	require.Equal(t, "ivan@example.com", c.Email)
	require.True(t, c.EmailVerified)

	require.Len(t, data.Emails, 1)
	require.Equal(t, Email{Email: "ivan@example.com", Verified: true, Primary: true}, data.Emails[0])
}

func TestVKGetUserDataClaimsExcludeSensitiveFields(t *testing.T) {
	_, server := newVKMock(t)
	p := newTestVKProvider(t, server.URL, true)

	tok, err := vkExchange(t, p)
	require.NoError(t, err)
	data, err := p.GetUserData(context.Background(), tok)
	require.NoError(t, err)

	// identity_data and user_metadata are structs.Map(Claims). Until the
	// privacy policy change (PR-3b) gender, birth date and phone from VK must
	// not reach them.
	m := structs.Map(data.Metadata)
	for _, key := range []string{"birthdate", "gender", "phone", "custom_claims"} {
		_, present := m[key]
		require.False(t, present, "claims must not contain %q", key)
	}
	require.Empty(t, data.Metadata.Gender)
	require.Empty(t, data.Metadata.Birthdate)
	require.Empty(t, data.Metadata.Phone)
	require.Nil(t, data.Metadata.CustomClaims)
}

func TestVKGetUserDataTrustEmail(t *testing.T) {
	for _, trust := range []bool{false, true} {
		t.Run(fmt.Sprintf("trust=%v", trust), func(t *testing.T) {
			_, server := newVKMock(t)
			p := newTestVKProvider(t, server.URL, trust)
			tok, err := vkExchange(t, p)
			require.NoError(t, err)
			data, err := p.GetUserData(context.Background(), tok)
			require.NoError(t, err)
			require.Len(t, data.Emails, 1)
			require.True(t, data.Emails[0].Primary)
			require.Equal(t, trust, data.Emails[0].Verified)
			require.Equal(t, trust, data.Metadata.EmailVerified)
		})
	}
}

func TestVKGetUserDataWithoutEmail(t *testing.T) {
	m, server := newVKMock(t)
	m.set(func(m *vkMock) { m.profileBody = vkProfileBody(vkTestUserID, "") })
	p := newTestVKProvider(t, server.URL, true)
	tok, err := vkExchange(t, p)
	require.NoError(t, err)
	data, err := p.GetUserData(context.Background(), tok)
	require.NoError(t, err)
	require.Empty(t, data.Emails)
	require.Empty(t, data.Metadata.Email)
	require.False(t, data.Metadata.EmailVerified)
}

func TestVKGetUserDataUserID(t *testing.T) {
	cases := []struct {
		name          string
		tokenUserID   string
		profileUserID string
		ok            bool
	}{
		{"number in token, string in profile", "1234567890", `"1234567890"`, true},
		{"number in both", "1234567890", "1234567890", true},
		{"string in both", `"1234567890"`, `"1234567890"`, true},
		{"mismatch", "1234567890", "1234567891", false},
		{"profile without user_id", "1234567890", "null", false},
		{"profile user_id not digits", "1234567890", `"abc"`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, server := newVKMock(t)
			m.set(func(m *vkMock) {
				m.exchangeBody = vkExchangeBody(vkTestState, c.tokenUserID)
				m.profileBody = vkProfileBody(c.profileUserID, "ivan@example.com")
			})
			p := newTestVKProvider(t, server.URL, false)
			tok, err := vkExchange(t, p)
			require.NoError(t, err)
			data, err := p.GetUserData(context.Background(), tok)
			if !c.ok {
				requireNoSensitiveValues(t, err)
				require.Nil(t, data)
				return
			}
			require.NoError(t, err)
			require.Equal(t, vkTestUserID, data.Metadata.Subject)
		})
	}
}

func TestVKGetUserDataErrors(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantCode string
	}{
		{"error with status 200", http.StatusOK, `{"error":"invalid_token","error_description":"leak-description","state":"leak-state"}`, "invalid_token"},
		{"error with status 401", http.StatusUnauthorized, `{"error":"invalid_client","error_description":"leak-description"}`, "invalid_client"},
		{"non-JSON 502", http.StatusBadGateway, `<html>leak-html</html>`, ""},
		{"no user object", http.StatusOK, `{"leak":"value"}`, ""},
		{"broken JSON", http.StatusOK, `{"user":{"user_id":`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, server := newVKMock(t)
			p := newTestVKProvider(t, server.URL, false)
			tok, err := vkExchange(t, p)
			require.NoError(t, err)
			m.set(func(m *vkMock) {
				m.profileStatus = c.status
				m.profileBody = c.body
			})
			data, err := p.GetUserData(context.Background(), tok)
			requireNoSensitiveValues(t, err, "leak")
			require.Nil(t, data)
			if c.wantCode != "" {
				require.Contains(t, err.Error(), c.wantCode)
			}
		})
	}
}

func TestVKTokensClearedAfterUserInfo(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		_, server := newVKMock(t)
		p := newTestVKProvider(t, server.URL, false)
		tok, err := vkExchange(t, p)
		require.NoError(t, err)
		_, err = p.GetUserData(context.Background(), tok)
		require.NoError(t, err)
		// oAuthCallback reads token.AccessToken and token.RefreshToken after
		// GetUserData; empty values keep them out of flow_state and /token.
		require.Empty(t, tok.AccessToken)
		require.Empty(t, tok.RefreshToken)
	})

	t.Run("user_info error", func(t *testing.T) {
		m, server := newVKMock(t)
		p := newTestVKProvider(t, server.URL, false)
		tok, err := vkExchange(t, p)
		require.NoError(t, err)
		m.set(func(m *vkMock) { m.profileStatus = http.StatusInternalServerError })
		_, err = p.GetUserData(context.Background(), tok)
		require.Error(t, err)
		require.Empty(t, tok.AccessToken)
		require.Empty(t, tok.RefreshToken)
	})
}

func TestVKUnderMinAge(t *testing.T) {
	// 02.12.2026 10:00 MSK
	now := time.Date(2026, 12, 2, 7, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		birthday interface{}
		now      time.Time
		want     bool
	}{
		{"adult", "01.01.2000", now, false},
		{"turns 14 today", "02.12.2012", now, false},
		{"turns 14 tomorrow", "03.12.2012", now, true},
		{"ten years old", "15.05.2016", now, true},
		{"single digits", "3.12.2012", now, true},
		{"no year", "03.12", now, false},
		{"empty", "", now, false},
		{"absent", nil, now, false},
		{"number", json.Number("20121203"), now, false},
		{"not a date", "31.04.2015", now, false},
		{"garbage", "3.dec.2012", now, false},
		{"signed year", "01.01.+2016", now, false},
		{"five digit year", "01.01.20160", now, false},
		{"three part day", "003.12.2012", now, false},
		{"surrounding spaces", " 03.12.2012 ", now, true},
		{"year too old", "01.01.1800", now, false},
		{"MSK midnight already 14", "02.12.2012", time.Date(2026, 12, 1, 21, 30, 0, 0, time.UTC), false},
		{"MSK before midnight not yet 14", "02.12.2012", time.Date(2026, 12, 1, 20, 30, 0, 0, time.UTC), true},
		{"29.02 not yet 14 on 28.02", "29.02.2012", time.Date(2026, 2, 28, 9, 0, 0, 0, time.UTC), true},
		{"29.02 is 14 on 01.03", "29.02.2012", time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, vkUnderMinAge(c.birthday, c.now))
		})
	}
}

func TestVKGetUserDataUnderMinAge(t *testing.T) {
	m, server := newVKMock(t)
	p := newTestVKProvider(t, server.URL, true)
	tok, err := vkExchange(t, p)
	require.NoError(t, err)

	birthday := vkNow().AddDate(-10, 0, 0).Format("02.01.2006")
	m.set(func(m *vkMock) {
		m.profileBody = strings.Replace(vkProfileBody(vkTestUserID, "ivan@example.com"), `"birthday":"01.01.2000"`, `"birthday":"`+birthday+`"`, 1)
	})

	data, err := p.GetUserData(context.Background(), tok)
	require.Nil(t, data)
	var ageErr *VKAgeRestrictedError
	require.ErrorAs(t, err, &ageErr)
	require.Equal(t, "ivan@example.com", ageErr.Email)
	require.True(t, ageErr.EmailVerified)
	require.Equal(t, vkTestUserID, ageErr.Subject)
	// The error text is logged by callers: no e-mail, no VK id, no date.
	require.NotContains(t, err.Error(), "ivan@example.com")
	require.NotContains(t, err.Error(), vkTestUserID)
	require.NotContains(t, err.Error(), birthday)
	// The VK token is cleared on the refusal too.
	require.Empty(t, tok.AccessToken)
	require.Empty(t, tok.RefreshToken)
}
