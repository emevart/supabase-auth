package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/utilities"
	"golang.org/x/oauth2"
)

// VK ID (SdamEx fork) is an OAuth 2.1 provider with mandatory PKCE.
// Docs: https://id.vk.ru/about/business/go/docs/ru/vkid/latest/vk-id/connection/api-description
//
// It differs from the generic providers in five ways: PKCE, device_id and
// state in the code exchange, a POST user_info request, service_token instead
// of client_secret, and a state without dots (see WrapVKState).
const (
	defaultVKHost = "id.vk.ru"
	vkIssuer      = "https://id.vk.ru"

	// vkScope is fixed: the scopes from the /authorize request are ignored so
	// that nobody can make the VK consent screen ask for more (e.g. phone).
	vkScope = "email"

	vkMaxDeviceIDLength = 256
	vkMaxResponseSize   = 1 << 20
)

var (
	vkStateRegexp     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	vkUserIDRegexp    = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	vkErrorCodeRegexp = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

	errVKInvalidDeviceID = errors.New("vk: callback device_id is missing or invalid")
	errVKInvalidState    = errors.New("vk: callback state is missing or invalid")
	errVKMissingVerifier = errors.New("vk: code exchange requires a PKCE code verifier")
	errVKInvalidUserID   = errors.New("user_id is missing or invalid")
)

// VKProvider implements OAuthProvider for VK ID.
//
// Errors returned by this provider never contain codes, tokens, device_id,
// the service token or VK response bodies: GoTrue logs internal errors.
type VKProvider struct {
	oauth        *oauth2.Config
	userInfoURL  string
	serviceToken string
	trustEmail   bool
}

type vkUserInfoResponse struct {
	User  *vkUser `json:"user"`
	Error string  `json:"error"`
}

// vkUser lists the fields GoTrue stores plus the birth date, which is read
// only for the age check (vkUnderMinAge) and never reaches Claims. Gender
// (sex) and phone are deliberately not decoded: they must not reach Claims
// until the privacy policy covers storing them (spec PR-3b, second step).
type vkUser struct {
	UserID    interface{} `json:"user_id"`
	FirstName string      `json:"first_name"`
	LastName  string      `json:"last_name"`
	Avatar    string      `json:"avatar"`
	Email     string      `json:"email"`
	// Birthday is interface{} so that an unexpected JSON type does not fail
	// the whole user_info decode; only a "D.M.YYYY" string is evaluated.
	Birthday interface{} `json:"birthday"`
}

// VKMinAge is the minimum age for VK ID sign-in without a parent's consent
// (SdamEx Положение 01, п. 9.6; spec VK ID, section 5).
const VKMinAge = 14

// vkAgeZone is the calendar used for the age check: SdamEx serves Russia,
// and a birthday starts at local midnight, not at UTC midnight.
var vkAgeZone = time.FixedZone("MSK", 3*60*60)

// vkNow is replaced in tests.
var vkNow = time.Now

// vkBirthdayFormat is VK's "D.M.YYYY" with one or two digit day and month.
var vkBirthdayFormat = regexp.MustCompile(`^([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{4})$`)

// VKAgeRestrictedError is returned by VKProvider.GetUserData when the VK
// birth date says the user is younger than VKMinAge. Email is the user_info
// e-mail; the callback uses it only to find an existing account and leave a
// signal for the operator. Error() carries neither the e-mail nor the date,
// so the error is safe to log.
type VKAgeRestrictedError struct {
	Email string
	// EmailVerified is the provider's trust_email: false means the e-mail
	// match is a weak signal (VK may not have confirmed the address).
	EmailVerified bool
	// Subject is the VK user_id: it finds an account already linked to this
	// VK profile when the e-mail differs. Never logged.
	Subject string
}

func (e *VKAgeRestrictedError) Error() string {
	return "vk: user is younger than the minimum age"
}

// vkUnderMinAge reports whether the VK birthday says the user is younger
// than VKMinAge on the given day. VK sends "DD.MM.YYYY"; a date without a
// year ("DD.MM", the year is hidden in VK), an empty value or anything that
// does not parse says nothing about the age, and the self-confirmation rule
// applies (Положение 01, п. 9.1).
func vkUnderMinAge(birthday interface{}, now time.Time) bool {
	s, ok := birthday.(string)
	if !ok {
		return false
	}
	parts := vkBirthdayFormat.FindStringSubmatch(strings.TrimSpace(s))
	if parts == nil {
		return false
	}
	day, _ := strconv.Atoi(parts[1])
	month, _ := strconv.Atoi(parts[2])
	year, _ := strconv.Atoi(parts[3])
	if year < 1900 || month < 1 || month > 12 || day < 1 || day > 31 {
		return false
	}
	born := time.Date(year, time.Month(month), day, 0, 0, 0, 0, vkAgeZone)
	if born.Day() != day {
		// 31.04 and the like: not a real date.
		return false
	}
	today := now.In(vkAgeZone)
	// A 29.02 birthday turns into 01.03 in non-leap years (AddDate
	// normalises), which is the common legal reading.
	return today.Before(born.AddDate(VKMinAge, 0, 0))
}

// NewVKProvider creates a VK ID provider. ext.Secret is the VK service token
// (сервисный ключ доступа); trustEmail marks the user_info e-mail as verified
// (GOTRUE_EXTERNAL_VK_TRUST_EMAIL).
func NewVKProvider(ext conf.OAuthProviderConfiguration, trustEmail bool) (OAuthProvider, error) {
	if err := ext.ValidateOAuth(); err != nil {
		return nil, err
	}

	host := chooseHost(ext.URL, defaultVKHost)

	return &VKProvider{
		oauth: &oauth2.Config{
			ClientID: ext.ClientID[0],
			// VK ID has no client secret. With AuthStyleInParams and an empty
			// secret x/oauth2 sends client_id in the body and no client_secret.
			ClientSecret: "",
			Endpoint: oauth2.Endpoint{
				AuthURL:   host + "/authorize",
				TokenURL:  host + "/oauth2/auth",
				AuthStyle: oauth2.AuthStyleInParams,
			},
			RedirectURL: ext.RedirectURI,
			Scopes:      []string{vkScope},
		},
		userInfoURL:  host + "/oauth2/user_info",
		serviceToken: ext.Secret,
		trustEmail:   trustEmail,
	}, nil
}

// AuthCodeURL builds the VK authorize URL from an explicit whitelist.
//
// GoTrue forwards every /authorize query parameter as an option (external.go),
// e.g. scope, redirect_to, invite_token. Only the PKCE challenge is taken from
// the options; everything else is dropped.
func (p *VKProvider) AuthCodeURL(state string, opts ...oauth2.AuthCodeOption) string {
	extra := authCodeOptionValues(opts)

	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("client_id", p.oauth.ClientID)
	v.Set("redirect_uri", p.oauth.RedirectURL)
	v.Set("scope", vkScope)
	v.Set("state", WrapVKState(state))
	if challenge := extra.Get("code_challenge"); challenge != "" && extra.Get("code_challenge_method") == "S256" {
		v.Set("code_challenge", challenge)
		v.Set("code_challenge_method", "S256")
	}

	return p.oauth.Endpoint.AuthURL + "?" + v.Encode()
}

// RequiresPKCE is true: VK ID rejects an authorization request without S256.
func (p *VKProvider) RequiresPKCE() bool {
	return true
}

// CallbackTokenOptions returns the callback parameters VK requires in the code
// exchange: device_id and the raw (wrapped) state. It is called by
// oAuthCallback before GetOAuthToken, so an invalid callback fails before any
// request to VK.
func (p *VKProvider) CallbackTokenOptions(q url.Values) ([]oauth2.AuthCodeOption, error) {
	deviceIDs := q["device_id"]
	if len(deviceIDs) != 1 || !isValidVKDeviceID(deviceIDs[0]) {
		return nil, errVKInvalidDeviceID
	}
	state := q.Get("state")
	if !isValidVKState(state) {
		return nil, errVKInvalidState
	}
	return []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("device_id", deviceIDs[0]),
		oauth2.SetAuthURLParam("state", state),
	}, nil
}

// GetOAuthToken exchanges the code at /oauth2/auth.
//
// The request body is built from a whitelist: grant_type, code, redirect_uri,
// client_id (x/oauth2) plus code_verifier, device_id and state from the
// options and service_token from the configuration. The returned token keeps
// only the access token (needed for user_info) and user_id; the VK refresh and
// ID tokens are dropped here.
func (p *VKProvider) GetOAuthToken(ctx context.Context, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	params := authCodeOptionValues(opts)
	verifier := params.Get("code_verifier")
	deviceID := params.Get("device_id")
	state := params.Get("state")
	if verifier == "" {
		return nil, errVKMissingVerifier
	}
	if !isValidVKDeviceID(deviceID) {
		return nil, errVKInvalidDeviceID
	}
	if !isValidVKState(state) {
		return nil, errVKInvalidState
	}

	tok, err := p.oauth.Exchange(vkHTTPContext(ctx), code,
		oauth2.VerifierOption(verifier),
		oauth2.SetAuthURLParam("device_id", deviceID),
		oauth2.SetAuthURLParam("state", state),
		oauth2.SetAuthURLParam("service_token", p.serviceToken),
	)
	if err != nil {
		return nil, vkTokenError(err)
	}

	if raw := tok.Extra("state"); raw != nil {
		if s, ok := raw.(string); !ok || s != state {
			return nil, errors.New("vk: state in the token response does not match the request")
		}
	}

	userID, err := vkUserID(tok.Extra("user_id"))
	if err != nil {
		return nil, fmt.Errorf("vk: token response: %w", err)
	}

	out := &oauth2.Token{
		AccessToken: tok.AccessToken,
		TokenType:   tok.TokenType,
		Expiry:      tok.Expiry,
	}
	return out.WithExtra(map[string]interface{}{"user_id": userID}), nil
}

// GetUserData reads the profile with a POST to /oauth2/user_info.
//
// The VK access token is cleared on the passed token before the request:
// oAuthCallback reads token.AccessToken after GetUserData, so it reaches
// neither flow_state nor the /token response.
func (p *VKProvider) GetUserData(ctx context.Context, tok *oauth2.Token) (*UserProvidedData, error) {
	if tok == nil {
		return nil, errors.New("vk: missing token")
	}
	accessToken := tok.AccessToken
	tok.AccessToken = ""
	tok.RefreshToken = ""

	if accessToken == "" {
		return nil, errors.New("vk: missing access token")
	}
	tokenUserID, err := vkUserID(tok.Extra("user_id"))
	if err != nil {
		return nil, fmt.Errorf("vk: token: %w", err)
	}

	u, err := p.fetchUserInfo(ctx, accessToken)
	if err != nil {
		return nil, err
	}

	userID, err := vkUserID(u.UserID)
	if err != nil {
		return nil, fmt.Errorf("vk: user_info: %w", err)
	}
	if userID != tokenUserID {
		return nil, errors.New("vk: user_info user_id does not match the token response")
	}

	email := strings.TrimSpace(u.Email)
	if vkUnderMinAge(u.Birthday, vkNow()) {
		// Rejected before Claims exist: nothing from this profile is written,
		// the birth date is not kept, the VK token is already cleared above.
		return nil, &VKAgeRestrictedError{Email: email, EmailVerified: p.trustEmail, Subject: userID}
	}
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)

	data := &UserProvidedData{
		Metadata: &Claims{
			Issuer:        vkIssuer,
			Subject:       userID,
			Name:          name,
			GivenName:     u.FirstName,
			FamilyName:    u.LastName,
			Picture:       u.Avatar,
			Email:         email,
			EmailVerified: email != "" && p.trustEmail,

			// To be deprecated, kept for backward compatibility with other providers
			FullName:   name,
			AvatarURL:  u.Avatar,
			ProviderId: userID,
		},
	}

	if email != "" {
		data.Emails = []Email{{
			Email: email,
			// Whether VK confirms every user_info e-mail is not verified yet,
			// so trust is a deployment switch (default false), not a constant.
			Verified: p.trustEmail,
			Primary:  true,
		}}
	}

	return data, nil
}

func (p *VKProvider) fetchUserInfo(ctx context.Context, accessToken string) (*vkUser, error) {
	form := url.Values{}
	form.Set("client_id", p.oauth.ClientID)
	form.Set("access_token", accessToken)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.userInfoURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("vk: cannot build user_info request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := vkHTTPClient(ctx).Do(req)
	if err != nil {
		return nil, fmt.Errorf("vk: user_info request failed: %w", err)
	}
	defer utilities.SafeClose(res.Body)

	body, err := io.ReadAll(io.LimitReader(res.Body, vkMaxResponseSize))
	if err != nil {
		return nil, errors.New("vk: cannot read user_info response")
	}

	var resp vkUserInfoResponse
	decodeErr := decodeVKJSON(body, &resp)
	if res.StatusCode < http.StatusOK || res.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("vk: user_info failed: status %d, error %s", res.StatusCode, vkErrorCode(resp.Error))
	}
	if decodeErr != nil {
		return nil, errors.New("vk: cannot decode user_info response")
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("vk: user_info failed: status %d, error %s", res.StatusCode, vkErrorCode(resp.Error))
	}
	if resp.User == nil {
		return nil, errors.New("vk: user_info response has no user")
	}
	return resp.User, nil
}

// WrapVKState encodes GoTrue's signed state JWT for VK ID, which accepts state
// only from [A-Za-z0-9_-] (at least 32 characters). JWTs contain dots.
func WrapVKState(state string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(state))
}

// UnwrapVKState reverses WrapVKState. A value without dots that decodes to a
// string with exactly two dots is returned decoded with ok == true; any other
// value is returned unchanged with ok == false. The caller still verifies the
// JWT signature, expiry and claims.
func UnwrapVKState(state string) (string, bool) {
	if state == "" || strings.Contains(state, ".") {
		return state, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil {
		return state, false
	}
	s := string(decoded)
	if strings.Count(s, ".") != 2 {
		return state, false
	}
	return s, true
}

func isValidVKDeviceID(deviceID string) bool {
	// The VK device_id format is not documented: accept up to 256 printable
	// ASCII characters.
	if deviceID == "" || len(deviceID) > vkMaxDeviceIDLength {
		return false
	}
	for i := 0; i < len(deviceID); i++ {
		if deviceID[i] < 0x20 || deviceID[i] > 0x7e {
			return false
		}
	}
	return true
}

func isValidVKState(state string) bool {
	return vkStateRegexp.MatchString(state)
}

// vkUserID normalises user_id, which VK may send as a JSON number or string.
func vkUserID(v interface{}) (string, error) {
	var s string
	switch id := v.(type) {
	case string:
		s = id
	case json.Number:
		s = id.String()
	case float64:
		if id != math.Trunc(id) || id < 1 || id > float64(1<<53) {
			return "", errVKInvalidUserID
		}
		s = strconv.FormatFloat(id, 'f', -1, 64)
	case int64:
		s = strconv.FormatInt(id, 10)
	default:
		return "", errVKInvalidUserID
	}
	if !vkUserIDRegexp.MatchString(s) {
		return "", errVKInvalidUserID
	}
	return s, nil
}

func vkErrorCode(code string) string {
	if code == "" {
		return "none"
	}
	if vkErrorCodeRegexp.MatchString(code) {
		return code
	}
	return "unrecognized"
}

func vkTokenError(err error) error {
	var rErr *oauth2.RetrieveError
	if errors.As(err, &rErr) {
		status := 0
		if rErr.Response != nil {
			status = rErr.Response.StatusCode
		}
		// RetrieveError.Error() includes the response body; keep only the
		// status and a well-formed error code.
		return fmt.Errorf("vk: token exchange failed: status %d, error %s", status, vkErrorCode(rErr.ErrorCode))
	}
	return fmt.Errorf("vk: token exchange failed: %w", err)
}

func decodeVKJSON(body []byte, dst interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	return dec.Decode(dst)
}

func vkHTTPClient(ctx context.Context) *http.Client {
	if c, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && c != nil {
		return c
	}
	return &http.Client{Timeout: defaultTimeout}
}

func vkHTTPContext(ctx context.Context) context.Context {
	if c, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && c != nil {
		return ctx
	}
	return context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: defaultTimeout})
}

// authCodeOptionValues reads the parameters carried by AuthCodeOption values.
// x/oauth2 keeps them opaque, so they are applied to an empty configuration
// and read back from the resulting query string.
func authCodeOptionValues(opts []oauth2.AuthCodeOption) url.Values {
	probe := (&oauth2.Config{}).AuthCodeURL("", opts...)
	values, err := url.ParseQuery(strings.TrimPrefix(probe, "?"))
	if err != nil {
		return url.Values{}
	}
	return values
}
