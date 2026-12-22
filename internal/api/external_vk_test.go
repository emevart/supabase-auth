package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gofrs/uuid"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/tokens"
)

// Test values only: no real VK application, keys or personal data.
const (
	vkProfile          string = `{"user":{"user_id":"123","first_name":"Ivan","last_name":"Testov","avatar":"https://avatar.example.com/vk.jpg","email":"vk@example.com","sex":2,"birthday":"01.01.2000","phone":"70000000000","verified":true}}`
	vkProfileNewEmail  string = `{"user":{"user_id":"123","first_name":"Ivan","last_name":"Testov","avatar":"https://avatar.example.com/vk.jpg","email":"vk-new@example.com","sex":2,"birthday":"01.01.2000"}}`
	vkProfileNoEmail   string = `{"user":{"user_id":"123","first_name":"Ivan","last_name":"Testov","avatar":"https://avatar.example.com/vk.jpg","sex":2,"birthday":"01.01.2000"}}`
	vkTestDevice       string = "vk-test-device"
	vkTestAvatar       string = "https://avatar.example.com/vk.jpg"
	vkTestReferrerPath string = "/admin"
)

func VKTestSignupSetup(ts *ExternalTestSuite, tokenCount *int, userCount *int, code string, profile string) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/auth":
			*tokenCount++
			ts.Equal(http.MethodPost, r.Method)
			ts.Equal(code, r.FormValue("code"))
			ts.Equal("authorization_code", r.FormValue("grant_type"))
			ts.Equal(ts.Config.External.VK.RedirectURI, r.FormValue("redirect_uri"))
			ts.Equal(ts.Config.External.VK.ClientID[0], r.FormValue("client_id"))
			ts.Equal(vkTestDevice, r.FormValue("device_id"))
			ts.Equal(ts.Config.External.VK.Secret, r.FormValue("service_token"))
			ts.NotEmpty(r.FormValue("code_verifier"))
			ts.NotEmpty(r.FormValue("state"))
			ts.NotContains(r.FormValue("state"), ".")
			ts.Empty(r.Form["client_secret"])
			ts.Empty(r.Form["ip"])

			w.Header().Add("Content-Type", "application/json")
			fmt.Fprintf(w, `{"access_token":"vk_token","refresh_token":"vk_refresh","id_token":"vk_id","token_type":"Bearer","expires_in":3600,"user_id":123,"state":%q,"scope":"vkid.personal_info email"}`, r.FormValue("state"))
		case "/oauth2/user_info":
			*userCount++
			ts.Equal(http.MethodPost, r.Method)
			ts.Equal("vk_token", r.FormValue("access_token"))
			ts.Equal(ts.Config.External.VK.ClientID[0], r.FormValue("client_id"))

			w.Header().Add("Content-Type", "application/json")
			fmt.Fprint(w, profile)
		default:
			w.WriteHeader(500)
			ts.Fail("unknown VK ID call %s", r.URL.Path)
		}
	}))

	ts.Config.External.VK.URL = server.URL

	return server
}

// setupVK resets the VK configuration for one test; the suite shares Config.
func (ts *ExternalTestSuite) setupVK(trustEmail bool) {
	ts.Config.External.VK.Enabled = true
	ts.Config.External.VK.EmailOptional = false
	ts.Config.External.VKTrustEmail = trustEmail
	ts.Config.External.VKAutoLink = false
	ts.T().Cleanup(func() {
		ts.Config.External.VK.Enabled = true
		ts.Config.External.VK.URL = ""
		ts.Config.External.VKTrustEmail = false
		ts.Config.External.VKAutoLink = false
	})
}

func performVKAuthorizationRequest(ts *ExternalTestSuite, extraQuery string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://localhost/authorize?provider=vk"+extraQuery, nil)
	req.Header.Set("Referer", "https://example.netlify.com/admin")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	return w
}

func vkStateFromAuthorize(ts *ExternalTestSuite, w *httptest.ResponseRecorder) string {
	ts.Require().Equal(http.StatusFound, w.Code)
	u, err := url.Parse(w.Header().Get("Location"))
	ts.Require().NoError(err, "redirect url parse failed")
	state := u.Query().Get("state")
	ts.Require().NotEmpty(state)
	return state
}

func performVKCallback(ts *ExternalTestSuite, q url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://localhost/callback?"+q.Encode(), nil)
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	return w
}

// performVKAuthorization runs /authorize and the VK callback. An empty
// deviceID leaves device_id out of the callback.
func performVKAuthorization(ts *ExternalTestSuite, code string, deviceID string, extraAuthorizeQuery string) *url.URL {
	state := vkStateFromAuthorize(ts, performVKAuthorizationRequest(ts, extraAuthorizeQuery))

	q := url.Values{}
	q.Set("code", code)
	q.Set("state", state)
	if deviceID != "" {
		q.Set("device_id", deviceID)
	}
	w := performVKCallback(ts, q)
	ts.Require().Equal(http.StatusFound, w.Code)
	u, err := url.Parse(w.Header().Get("Location"))
	ts.Require().NoError(err, "redirect url parse failed")
	ts.Require().Equal(vkTestReferrerPath, u.Path)
	return u
}

func (ts *ExternalTestSuite) assertNoVKIdentity() {
	_, err := models.FindIdentityByIdAndProvider(ts.API.db, "123", "vk")
	ts.Require().True(models.IsNotFoundError(err), "no vk identity expected")
}

func (ts *ExternalTestSuite) assertVKIdentityWithoutSensitiveData() *models.Identity {
	identity, err := models.FindIdentityByIdAndProvider(ts.API.db, "123", "vk")
	ts.Require().NoError(err)
	user, err := models.FindUserByID(ts.API.db, identity.UserID)
	ts.Require().NoError(err)
	for _, key := range []string{"birthdate", "gender", "phone", "custom_claims"} {
		ts.NotContains(identity.IdentityData, key)
		ts.NotContains(user.UserMetaData, key)
	}
	return identity
}

func (ts *ExternalTestSuite) TestSignupExternalVK_Authorize() {
	ts.setupVK(true)
	appChallenge := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

	w := performVKAuthorizationRequest(ts, "&scopes=phone&scope=phone&prompt=none&redirect_to=https%3A%2F%2Fevil.example.com&code_challenge="+appChallenge+"&code_challenge_method=s256")
	ts.Require().Equal(http.StatusFound, w.Code)
	u, err := url.Parse(w.Header().Get("Location"))
	ts.Require().NoError(err, "redirect url parse failed")
	ts.Equal("id.vk.ru", u.Host)
	ts.Equal("/authorize", u.Path)

	q := u.Query()
	keys := make([]string, 0, len(q))
	for k, v := range q {
		keys = append(keys, k)
		ts.Len(v, 1, "parameter %s must appear once", k)
	}
	ts.ElementsMatch([]string{"client_id", "code_challenge", "code_challenge_method", "redirect_uri", "response_type", "scope", "state"}, keys)
	ts.Equal("code", q.Get("response_type"))
	ts.Equal(ts.Config.External.VK.ClientID, []string{q.Get("client_id")})
	ts.Equal(ts.Config.External.VK.RedirectURI, q.Get("redirect_uri"))
	ts.Equal("email", q.Get("scope"))
	ts.Equal("S256", q.Get("code_challenge_method"))
	ts.NotEmpty(q.Get("code_challenge"))
	ts.NotEqual(appChallenge, q.Get("code_challenge"), "the app PKCE challenge stays in GoTrue")

	state := q.Get("state")
	ts.NotContains(state, ".")
	ts.Regexp(regexp.MustCompile(`^[A-Za-z0-9_-]{32,}$`), state)

	jwtState, ok := provider.UnwrapVKState(state)
	ts.Require().True(ok)
	claims := ExternalProviderClaims{}
	p := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Name}))
	_, err = p.ParseWithClaims(jwtState, &claims, func(token *jwt.Token) (interface{}, error) {
		return []byte(ts.Config.JWT.Secret), nil
	})
	ts.Require().NoError(err)
	ts.Equal("vk", claims.Provider)
	ts.Equal(ts.Config.SiteURL, claims.SiteURL)
	ts.NotEmpty(claims.OAuthClientStateID, "VK requires PKCE between GoTrue and VK")
	ts.NotEmpty(claims.FlowStateID)
}

func (ts *ExternalTestSuite) TestSignupExternalVK_AuthorizationCode() {
	ts.setupVK(true)
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")

	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)

	user, err := models.FindUserByEmailAndAudience(ts.API.db, "vk@example.com", ts.Config.JWT.Aud)
	ts.Require().NoError(err)
	ts.True(user.IsConfirmed())
	ts.Equal("vk", user.AppMetaData["provider"])

	identity := ts.assertVKIdentityWithoutSensitiveData()
	ts.Equal(user.ID, identity.UserID)
	ts.Equal(true, identity.IdentityData["email_verified"])

	// implicit flow: VK tokens are not handed to the client
	v, err := url.ParseQuery(u.Fragment)
	ts.Require().NoError(err)
	ts.Empty(v.Get("provider_token"))
	ts.Empty(v.Get("provider_refresh_token"))
}

func (ts *ExternalTestSuite) TestSignupExternalVK_PKCEDoesNotExposeVKTokens() {
	ts.setupVK(true)
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	codeVerifier := "testtesttesttesttesttesttesttesttesttesttesttesttesttest"
	hashed := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(hashed[:])

	u := performVKAuthorization(ts, code, vkTestDevice, "&code_challenge="+codeChallenge+"&code_challenge_method=s256")
	authCode := u.Query().Get("code")
	ts.Require().NotEmpty(authCode)

	flowState, err := models.FindFlowStateByAuthCode(ts.API.db, authCode)
	ts.Require().NoError(err)
	ts.Empty(flowState.ProviderAccessToken)
	ts.Empty(flowState.ProviderRefreshToken)

	var buffer bytes.Buffer
	ts.Require().NoError(json.NewEncoder(&buffer).Encode(map[string]interface{}{
		"code_verifier": codeVerifier,
		"auth_code":     authCode,
	}))
	req := httptest.NewRequest(http.MethodPost, "http://localhost/token?grant_type=pkce", &buffer)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	ts.Require().Equal(http.StatusOK, w.Code)

	data := AccessTokenResponse{}
	ts.Require().NoError(json.NewDecoder(w.Body).Decode(&data))
	ts.NotEmpty(data.Token)
	ts.NotEmpty(data.RefreshToken)
	ts.Empty(data.ProviderAccessToken)
	ts.Empty(data.ProviderRefreshToken)
	ts.Equal(1, tokenCount)
	ts.Equal(1, userCount)
}

func (ts *ExternalTestSuite) TestSignupExternalVK_InvalidDeviceIDRejectedBeforeVK() {
	ts.setupVK(true)
	cases := []struct {
		desc     string
		deviceID string
	}{
		{"missing", ""},
		{"newline", "vk-test\ndevice"},
		{"too long", string(bytes.Repeat([]byte("a"), 257))},
	}
	for _, c := range cases {
		ts.Run(c.desc, func() {
			tokenCount, userCount := 0, 0
			code := "authcode"
			server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
			defer server.Close()

			u := performVKAuthorization(ts, code, c.deviceID, "")

			ts.Equal("bad_oauth_callback", u.Query().Get("error_code"))
			ts.Equal("invalid_request", u.Query().Get("error"))
			ts.Zero(tokenCount, "no request may reach VK")
			ts.Zero(userCount)
			ts.assertNoVKIdentity()
		})
	}
}

func (ts *ExternalTestSuite) TestSignupExternalVK_LinksToExistingUserViaEmailIdentity() {
	ts.setupVK(true)
	ts.Config.External.VKAutoLink = true
	existing, err := ts.createUser("existing", "vk@example.com", "Existing", "", "")
	ts.Require().NoError(err)
	ts.Require().NoError(existing.Confirm(ts.API.db))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)

	identity := ts.assertVKIdentityWithoutSensitiveData()
	ts.Equal(existing.ID, identity.UserID)
	identities, err := models.FindIdentitiesByUserID(ts.API.db, existing.ID)
	ts.Require().NoError(err)
	ts.Len(identities, 2)
}

func (ts *ExternalTestSuite) TestSignupExternalVK_LinksToExistingUserWithoutIdentity() {
	ts.setupVK(true)
	ts.Config.External.VKAutoLink = true
	// a user with this email but no identity rows: DetermineAccountLinking
	// links through similarUsers
	existing, err := models.NewUser("", "vk@example.com", "test", ts.Config.JWT.Aud, nil)
	ts.Require().NoError(err)
	ts.Require().NoError(ts.API.db.Create(existing))
	ts.Require().NoError(existing.Confirm(ts.API.db))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)

	identity := ts.assertVKIdentityWithoutSensitiveData()
	ts.Equal(existing.ID, identity.UserID)
}

// assertVKLinkRefused checks the answer for a verified VK e-mail that already
// belongs to a confirmed account: no session, no VK identity on that account.
func (ts *ExternalTestSuite) assertVKLinkRefused(u *url.URL, existing *models.User) {
	v, err := url.ParseQuery(u.RawQuery)
	ts.Require().NoError(err)
	ts.Require().Equal("provider_link_requires_sign_in", v.Get("error_code"))
	ts.Equal("access_denied", v.Get("error"))
	ts.NotContains(u.String(), "vk%40example.com")
	ts.NotContains(u.String(), "vk@example.com")
	ts.Empty(v.Get("code"))
	fragment, err := url.ParseQuery(u.Fragment)
	ts.Require().NoError(err)
	ts.Empty(fragment.Get("access_token"))

	identities, err := models.FindIdentitiesByUserID(ts.API.db, existing.ID)
	ts.Require().NoError(err)
	for _, identity := range identities {
		ts.NotEqual("vk", identity.Provider)
	}
	user, err := models.FindUserByID(ts.API.db, existing.ID)
	ts.Require().NoError(err)
	ts.NotEqual("Ivan Testov", user.UserMetaData["full_name"], "profile of the existing account must not change")
}

func (ts *ExternalTestSuite) TestSignupExternalVK_TrustedNewEmailSignsInAtOnce() {
	ts.setupVK(true)
	ts.Config.Mailer.AllowUnverifiedEmailSignIns = false
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)

	user, err := models.FindUserByEmailAndAudience(ts.API.db, "vk@example.com", ts.Config.JWT.Aud)
	ts.Require().NoError(err)
	ts.True(user.IsConfirmed())
	ts.Nil(user.ConfirmationSentAt, "no confirmation letter for a trusted e-mail")
}

func (ts *ExternalTestSuite) TestSignupExternalVK_ConfirmedAccountIsNotLinkedSilently() {
	ts.setupVK(true)
	existing, err := ts.createUser("existing", "vk@example.com", "Existing", "", "")
	ts.Require().NoError(err)
	ts.Require().NoError(existing.Confirm(ts.API.db))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKLinkRefused(u, existing)
	// unlike the untrusted branch, no account without an e-mail is left behind
	ts.assertNoVKIdentity()
}

func (ts *ExternalTestSuite) TestSignupExternalVK_ConfirmedAccountWithoutIdentityIsNotLinkedSilently() {
	ts.setupVK(true)
	existing, err := models.NewUser("", "vk@example.com", "test", ts.Config.JWT.Aud, nil)
	ts.Require().NoError(err)
	ts.Require().NoError(ts.API.db.Create(existing))
	ts.Require().NoError(existing.Confirm(ts.API.db))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKLinkRefused(u, existing)
	ts.assertNoVKIdentity()
}

// a.Provider lowercases the name, so "VK" reaches the same provider: the name
// kept in the state must not slip past the checks that compare it with "vk".
func (ts *ExternalTestSuite) TestSignupExternalVK_UppercaseProviderIsNotLinkedSilently() {
	ts.setupVK(true)
	existing, err := ts.createUser("existing", "vk@example.com", "Existing", "", "")
	ts.Require().NoError(err)
	ts.Require().NoError(existing.Confirm(ts.API.db))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	req := httptest.NewRequest(http.MethodGet, "http://localhost/authorize?provider=VK", nil)
	req.Header.Set("Referer", "https://example.netlify.com/admin")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	wrapped := vkStateFromAuthorize(ts, w)
	unwrapped, ok := provider.UnwrapVKState(wrapped)
	ts.Require().True(ok)

	// the query keeps the wrapped state for the exchange, the body wins in FormValue
	q := url.Values{"code": {code}, "state": {wrapped}, "device_id": {vkTestDevice}}
	body := url.Values{"state": {unwrapped}}
	post := httptest.NewRequest(http.MethodPost, "http://localhost/callback?"+q.Encode(), strings.NewReader(body.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, post)

	identities, err := models.FindIdentitiesByUserID(ts.API.db, existing.ID)
	ts.Require().NoError(err)
	ts.Require().Len(identities, 1)
	ts.Equal("email", identities[0].Provider)
	ts.NotContains(w.Header().Get("Location"), "access_token")
}

func (ts *ExternalTestSuite) TestSignupExternalVK_InvitedAccountNeedsInvite() {
	ts.setupVK(true)
	existing, err := ts.createUser("existing", "vk@example.com", "Invited", "", "")
	ts.Require().NoError(err)
	now := time.Now()
	existing.InvitedAt = &now
	ts.Require().NoError(ts.API.db.UpdateOnly(existing, "invited_at"))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKLinkRefused(u, existing)
	ts.assertNoVKIdentity()
}

func (ts *ExternalTestSuite) TestSignupExternalVK_PhoneConfirmedAccountIsNotLinkedSilently() {
	ts.setupVK(true)
	existing, err := ts.createUser("existing", "vk@example.com", "Phone owner", "", "")
	ts.Require().NoError(err)
	now := time.Now()
	existing.PhoneConfirmedAt = &now
	ts.Require().NoError(ts.API.db.UpdateOnly(existing, "phone_confirmed_at"))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKLinkRefused(u, existing)
	ts.assertNoVKIdentity()
}

// The untrusted mode left users without an e-mail that hold the vk identity.
// After the switch they must not become empty accounts with a session.
func (ts *ExternalTestSuite) TestSignupExternalVK_OrphanFromUntrustedModeIsNotSignedIn() {
	ts.setupVK(false)
	ts.Config.Mailer.AllowUnverifiedEmailSignIns = false
	existing, err := ts.createUser("existing", "vk@example.com", "Existing", "", "")
	ts.Require().NoError(err)
	ts.Require().NoError(existing.Confirm(ts.API.db))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()
	performVKAuthorization(ts, code, vkTestDevice, "")
	orphanIdentity, err := models.FindIdentityByIdAndProvider(ts.API.db, "123", "vk")
	ts.Require().NoError(err)

	ts.Config.External.VKTrustEmail = true
	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKLinkRefused(u, existing)
	orphan, err := models.FindUserByID(ts.API.db, orphanIdentity.UserID)
	ts.Require().NoError(err)
	ts.False(orphan.IsConfirmed())
}

// The way to connect VK to an existing account: sign in first, then link.
func (ts *ExternalTestSuite) TestSignupExternalVK_LinkedAfterSignIn() {
	ts.setupVK(true)
	ts.Config.Security.ManualLinkingEnabled = true
	ts.T().Cleanup(func() { ts.Config.Security.ManualLinkingEnabled = false })
	existing, err := ts.createUser("existing", "vk@example.com", "Existing", "", "")
	ts.Require().NoError(err)
	ts.Require().NoError(existing.Confirm(ts.API.db))
	session, err := models.NewSession(existing.ID, nil)
	ts.Require().NoError(err)
	ts.Require().NoError(ts.API.db.Create(session))
	accessToken, _, err := ts.API.generateAccessToken(httptest.NewRequest(http.MethodPost, "/token?grant_type=password", nil), ts.API.db, existing, &session.ID, models.PasswordGrant)
	ts.Require().NoError(err)

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	req := httptest.NewRequest(http.MethodGet, "http://localhost/user/identities/authorize?provider=vk", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Referer", "https://example.netlify.com/admin")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	q := url.Values{}
	q.Set("code", code)
	q.Set("state", vkStateFromAuthorize(ts, w))
	q.Set("device_id", vkTestDevice)
	ts.Require().Equal(http.StatusFound, performVKCallback(ts, q).Code)

	identity, err := models.FindIdentityByIdAndProvider(ts.API.db, "123", "vk")
	ts.Require().NoError(err)
	ts.Equal(existing.ID, identity.UserID)

	// from now on VK opens the same account at once
	u := performVKAuthorization(ts, code, vkTestDevice, "")
	fragment, err := url.ParseQuery(u.Fragment)
	ts.Require().NoError(err)
	ts.NotEmpty(fragment.Get("access_token"))
}

func (ts *ExternalTestSuite) TestSignupExternalVK_UnconfirmedExistingUserLosesOtherAccess() {
	ts.setupVK(true)
	// pre-registered with this email and a password, never confirmed
	existing, err := ts.createUser("existing", "vk@example.com", "Someone Else", "", "")
	ts.Require().NoError(err)
	ts.Require().False(existing.IsConfirmed())

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)

	user, err := models.FindUserByID(ts.API.db, existing.ID)
	ts.Require().NoError(err)
	ts.True(user.IsConfirmed())
	ts.True(user.EncryptedPassword == nil || *user.EncryptedPassword == "", "password of the unconfirmed account must be removed")
	identities, err := models.FindIdentitiesByUserID(ts.API.db, existing.ID)
	ts.Require().NoError(err)
	ts.Require().Len(identities, 1)
	ts.Equal("vk", identities[0].Provider)
	ts.Equal("Ivan Testov", user.UserMetaData["full_name"])
}

func (ts *ExternalTestSuite) TestSignupExternalVK_EmailChangedInVK() {
	ts.setupVK(true)
	code := "authcode"

	tokenCount, userCount := 0, 0
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)
	server.Close()
	first, err := models.FindUserByEmailAndAudience(ts.API.db, "vk@example.com", ts.Config.JWT.Aud)
	ts.Require().NoError(err)

	tokenCount, userCount = 0, 0
	server = VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfileNewEmail)
	defer server.Close()
	u = performVKAuthorization(ts, code, vkTestDevice, "")
	// the identity (subject 123) already exists: same account, user email unchanged
	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)

	user, err := models.FindUserByID(ts.API.db, first.ID)
	ts.Require().NoError(err)
	ts.Equal("vk@example.com", user.GetEmail())

	identity := ts.assertVKIdentityWithoutSensitiveData()
	ts.Equal(first.ID, identity.UserID)
	ts.Equal("vk-new@example.com", identity.IdentityData["email"])

	_, err = models.FindUserByEmailAndAudience(ts.API.db, "vk-new@example.com", ts.Config.JWT.Aud)
	ts.True(models.IsNotFoundError(err), "no second account for the new VK email")
}

func (ts *ExternalTestSuite) TestSignupExternalVK_TrustEmailFalseNewEmail() {
	ts.setupVK(false)
	ts.Config.Mailer.AllowUnverifiedEmailSignIns = false
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationFailure(ts, u, "Unverified email with vk. A confirmation email has been sent to your vk email", "access_denied", "")

	user, err := models.FindUserByEmailAndAudience(ts.API.db, "vk@example.com", ts.Config.JWT.Aud)
	ts.Require().NoError(err)
	ts.False(user.IsConfirmed())
	identity := ts.assertVKIdentityWithoutSensitiveData()
	ts.Equal(false, identity.IdentityData["email_verified"])
}

func (ts *ExternalTestSuite) TestSignupExternalVK_TrustEmailFalseExistingEmail() {
	ts.setupVK(false)
	ts.Config.Mailer.AllowUnverifiedEmailSignIns = false
	existing, err := ts.createUser("existing", "vk@example.com", "Existing", "", "")
	ts.Require().NoError(err)
	ts.Require().NoError(existing.Confirm(ts.API.db))

	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationFailure(ts, u, "Unverified email with vk. Verify the email with vk in order to sign in", "access_denied", "")

	// not linked to the existing account...
	identities, err := models.FindIdentitiesByUserID(ts.API.db, existing.ID)
	ts.Require().NoError(err)
	ts.Require().Len(identities, 1)
	ts.Equal("email", identities[0].Provider)

	// ...but upstream commits a user without email holding the vk identity
	// (spec 3.5, item 2: clean these up before switching TRUST_EMAIL on)
	identity, err := models.FindIdentityByIdAndProvider(ts.API.db, "123", "vk")
	ts.Require().NoError(err)
	ts.NotEqual(existing.ID, identity.UserID)
	orphan, err := models.FindUserByID(ts.API.db, identity.UserID)
	ts.Require().NoError(err)
	ts.Empty(orphan.GetEmail())
}

func (ts *ExternalTestSuite) TestSignupExternalVK_NoEmail() {
	ts.setupVK(true)
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfileNoEmail)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationFailure(ts, u, "Error getting user email from external provider", "server_error", "")
	ts.assertNoVKIdentity()
}

func (ts *ExternalTestSuite) signVKTestState(providerType string, expiresAt time.Time) string {
	claims := ExternalProviderClaims{
		AuthMicroserviceClaims: AuthMicroserviceClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				ExpiresAt: jwt.NewNumericDate(expiresAt),
			},
			SiteURL:    ts.Config.SiteURL,
			InstanceID: uuid.Nil.String(),
		},
		Provider: providerType,
		Referrer: "https://example.netlify.com/admin",
	}
	state, err := tokens.SignJWT(&ts.Config.JWT, claims)
	ts.Require().NoError(err)
	return state
}

func (ts *ExternalTestSuite) TestSignupExternalVK_StateRejected() {
	ts.setupVK(true)

	cases := []struct {
		desc  string
		state string
	}{
		{"expired", provider.WrapVKState(ts.signVKTestState("vk", time.Now().Add(-time.Minute)))},
		{"wrapped state of another provider", provider.WrapVKState(ts.signVKTestState("github", time.Now().Add(time.Minute)))},
		{"forged wrapper", provider.WrapVKState("eyJhbGciOiJIUzI1NiJ9.eyJwcm92aWRlciI6InZrIn0.Zm9yZ2Vk")},
	}
	for _, c := range cases {
		ts.Run(c.desc, func() {
			tokenCount, userCount := 0, 0
			code := "authcode"
			server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
			defer server.Close()

			w := performVKCallback(ts, url.Values{
				"code":      {code},
				"state":     {c.state},
				"device_id": {vkTestDevice},
			})
			ts.Require().Equal(http.StatusSeeOther, w.Code)
			u, err := url.Parse(w.Header().Get("Location"))
			ts.Require().NoError(err)
			ts.Equal("bad_oauth_state", u.Query().Get("error_code"))
			ts.Zero(tokenCount)
			ts.Zero(userCount)
		})
	}
}

func (ts *ExternalTestSuite) TestSignupExternalVK_PlainJWTStateRejectedBeforeVK() {
	ts.setupVK(true)
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	defer server.Close()

	wrapped := vkStateFromAuthorize(ts, performVKAuthorizationRequest(ts, ""))
	plain, ok := provider.UnwrapVKState(wrapped)
	ts.Require().True(ok)

	w := performVKCallback(ts, url.Values{
		"code":      {code},
		"state":     {plain},
		"device_id": {vkTestDevice},
	})
	ts.Require().Equal(http.StatusFound, w.Code)
	u, err := url.Parse(w.Header().Get("Location"))
	ts.Require().NoError(err)
	ts.Equal("bad_oauth_callback", u.Query().Get("error_code"))
	ts.Zero(tokenCount)
	ts.Zero(userCount)
}

func (ts *ExternalTestSuite) TestSignupExternalVK_Disabled() {
	ts.setupVK(true)
	ts.Config.External.VK.Enabled = false

	w := performVKAuthorizationRequest(ts, "")
	ts.Equal(http.StatusBadRequest, w.Code)
}

// vkProfileUnder14 is vkProfile with the birthday of a ten-year-old.
func vkProfileUnder14() (profile string, birthday string) {
	birthday = time.Now().AddDate(-10, 0, 0).Format("02.01.2006")
	return strings.Replace(vkProfile, `"birthday":"01.01.2000"`, `"birthday":"`+birthday+`"`, 1), birthday
}

func (ts *ExternalTestSuite) vkAgeSignals() []*models.AuditLogEntry {
	logs, err := models.FindAuditLogEntries(ts.API.db, []string{"action"}, string(models.VKAgeRestrictedAction), nil)
	ts.Require().NoError(err)
	return logs
}

func (ts *ExternalTestSuite) assertVKAgeRestricted(u *url.URL, tokenCount, userCount int) {
	ts.Equal("signup_age_restricted", u.Query().Get("error_code"))
	ts.Equal("access_denied", u.Query().Get("error"))
	f, err := url.ParseQuery(u.Fragment)
	ts.Require().NoError(err)
	ts.Empty(f.Get("access_token"))
	ts.Empty(f.Get("refresh_token"))
	// the code was exchanged and the profile read, nothing else
	ts.Equal(1, tokenCount)
	ts.Equal(1, userCount)
	ts.assertNoVKIdentity()
}

func (ts *ExternalTestSuite) TestSignupExternalVK_Under14Rejected() {
	ts.setupVK(true)
	profile, _ := vkProfileUnder14()
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, profile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKAgeRestricted(u, tokenCount, userCount)

	_, err := models.FindUserByEmailAndAudience(ts.API.db, "vk@example.com", ts.Config.JWT.Aud)
	ts.True(models.IsNotFoundError(err), "no account may be created")
	// no account to report: nothing is recorded
	ts.Empty(ts.vkAgeSignals())
}

func (ts *ExternalTestSuite) TestSignupExternalVK_Under14ExistingEmailSignalled() {
	ts.setupVK(true)
	existing, err := models.NewUser("", "vk@example.com", "test", ts.Config.JWT.Aud, nil)
	ts.Require().NoError(err)
	ts.Require().NoError(ts.API.db.Create(existing))
	ts.Require().NoError(existing.Confirm(ts.API.db))

	profile, birthday := vkProfileUnder14()
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, profile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKAgeRestricted(u, tokenCount, userCount)

	signals := ts.vkAgeSignals()
	ts.Require().Len(signals, 1)
	ts.Equal(existing.ID.String(), signals[0].Payload["actor_id"])
	raw, err := json.Marshal(signals[0].Payload)
	ts.Require().NoError(err)
	// no birth date, no VK user id in the record
	ts.NotContains(string(raw), birthday)
	ts.NotContains(string(raw), `"123"`)
	traits, ok := signals[0].Payload["traits"].(map[string]interface{})
	ts.Require().True(ok, "traits expected")
	ts.Equal(map[string]interface{}{"provider": "vk", "source": "vk_birthdate", "match": "email_verified"}, traits)
	// the account e-mail is not stored next to the signal
	ts.NotContains(string(raw), "vk@example.com")
	ts.NotContains(signals[0].Payload, "actor_username")
}

func (ts *ExternalTestSuite) TestSignupExternalVK_Under14UnverifiedEmailMatchMarked() {
	// trust_email off: VK may not have confirmed the address, so the e-mail
	// match is marked as weak for the operator
	ts.setupVK(false)
	existing, err := models.NewUser("", "vk@example.com", "test", ts.Config.JWT.Aud, nil)
	ts.Require().NoError(err)
	ts.Require().NoError(ts.API.db.Create(existing))
	ts.Require().NoError(existing.Confirm(ts.API.db))

	profile, _ := vkProfileUnder14()
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, profile)
	defer server.Close()

	u := performVKAuthorization(ts, code, vkTestDevice, "")
	ts.assertVKAgeRestricted(u, tokenCount, userCount)

	signals := ts.vkAgeSignals()
	ts.Require().Len(signals, 1)
	ts.Equal(existing.ID.String(), signals[0].Payload["actor_id"])
	traits, ok := signals[0].Payload["traits"].(map[string]interface{})
	ts.Require().True(ok, "traits expected")
	ts.Equal("email_unverified", traits["match"])
}

func (ts *ExternalTestSuite) TestSignupExternalVK_Under14PKCERejected() {
	ts.setupVK(true)
	profile, _ := vkProfileUnder14()
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, profile)
	defer server.Close()

	hashed := sha256.Sum256([]byte("testtesttesttesttesttesttesttesttesttesttesttesttesttest"))
	codeChallenge := base64.RawURLEncoding.EncodeToString(hashed[:])

	u := performVKAuthorization(ts, code, vkTestDevice, "&code_challenge="+codeChallenge+"&code_challenge_method=s256")
	ts.assertVKAgeRestricted(u, tokenCount, userCount)
	// no auth code for /token?grant_type=pkce
	ts.Empty(u.Query().Get("code"))
	_, err := models.FindUserByEmailAndAudience(ts.API.db, "vk@example.com", ts.Config.JWT.Aud)
	ts.True(models.IsNotFoundError(err), "no account may be created")
}

func (ts *ExternalTestSuite) TestSignupExternalVK_Under14LinkedAccountSignalled() {
	ts.setupVK(true)
	// first sign-in as an adult links the VK profile
	tokenCount, userCount := 0, 0
	code := "authcode"
	server := VKTestSignupSetup(ts, &tokenCount, &userCount, code, vkProfile)
	u := performVKAuthorization(ts, code, vkTestDevice, "")
	assertAuthorizationSuccess(ts, u, tokenCount, userCount, "vk@example.com", "Ivan Testov", "123", vkTestAvatar)
	server.Close()
	identity := ts.assertVKIdentityWithoutSensitiveData()

	// later VK reports a birth date under 14 and another e-mail: the linked
	// account is found by the VK profile, not by the e-mail
	profile, _ := vkProfileUnder14()
	profile = strings.Replace(profile, `"email":"vk@example.com"`, `"email":"vk-other@example.com"`, 1)
	tokenCount, userCount = 0, 0
	server = VKTestSignupSetup(ts, &tokenCount, &userCount, code, profile)
	defer server.Close()

	u = performVKAuthorization(ts, code, vkTestDevice, "")
	ts.Equal("signup_age_restricted", u.Query().Get("error_code"))
	f, err := url.ParseQuery(u.Fragment)
	ts.Require().NoError(err)
	ts.Empty(f.Get("access_token"))

	signals := ts.vkAgeSignals()
	ts.Require().Len(signals, 1)
	ts.Equal(identity.UserID.String(), signals[0].Payload["actor_id"])
	traits, ok := signals[0].Payload["traits"].(map[string]interface{})
	ts.Require().True(ok, "traits expected")
	ts.Equal("vk_identity", traits["match"])
}
