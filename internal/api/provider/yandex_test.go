package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
	"golang.org/x/oauth2"
)

const (
	yandexTestClientID    = "yandex-test-client"
	yandexTestClientKey   = "yandex-test-val"
	yandexTestRedirectURI = "https://auth.example.com/callback"
	yandexTestAccess      = "yandex-test-access"
)

func newTestYandexProvider(t *testing.T, apiBase string) *yandexProvider {
	t.Helper()
	p, err := NewYandexProvider(conf.OAuthProviderConfiguration{
		Enabled:     true,
		ClientID:    []string{yandexTestClientID},
		Secret:      yandexTestClientKey,
		RedirectURI: yandexTestRedirectURI,
	}, "")
	require.NoError(t, err)

	yp, ok := p.(*yandexProvider)
	require.True(t, ok, "NewYandexProvider must return *yandexProvider")
	yp.APIPath = apiBase
	return yp
}

func newYandexInfoServer(t *testing.T, profile yandexUser) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/info" || r.URL.Query().Get("format") != "json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(profile); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestYandexGetUserDataEmails(t *testing.T) {
	cases := []struct {
		name              string
		defaultEmail      string
		emails            []string
		wantEmails        []Email
		wantMetaEmail     string
		wantEmailVerified bool
	}{
		{
			name:         "default_email only",
			defaultEmail: "primary@example.com",
			wantEmails: []Email{
				{Email: "primary@example.com", Verified: true, Primary: true},
			},
			wantMetaEmail:     "primary@example.com",
			wantEmailVerified: true,
		},
		{
			name:         "default_email with secondary in emails",
			defaultEmail: "primary@example.com",
			emails:       []string{"primary@example.com", "secondary@example.com"},
			wantEmails: []Email{
				{Email: "primary@example.com", Verified: true, Primary: true},
				{Email: "secondary@example.com", Verified: false, Primary: false},
			},
			wantMetaEmail:     "primary@example.com",
			wantEmailVerified: true,
		},
		{
			name:         "default_email repeated in emails",
			defaultEmail: "primary@example.com",
			emails:       []string{"primary@example.com"},
			wantEmails: []Email{
				{Email: "primary@example.com", Verified: true, Primary: true},
			},
			wantMetaEmail:     "primary@example.com",
			wantEmailVerified: true,
		},
		{
			name:              "empty default_email with non-empty emails",
			defaultEmail:      "",
			emails:            []string{"secondary@example.com"},
			wantEmails:        nil,
			wantMetaEmail:     "",
			wantEmailVerified: false,
		},
		{
			name:              "both default_email and emails empty",
			defaultEmail:      "",
			emails:            nil,
			wantEmails:        nil,
			wantMetaEmail:     "",
			wantEmailVerified: false,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			server := newYandexInfoServer(t, yandexUser{
				ID:           "123456789",
				Login:        "ivan.test",
				DisplayName:  "Ivan Testov",
				DefaultEmail: c.defaultEmail,
				Emails:       c.emails,
			})
			p := newTestYandexProvider(t, server.URL)

			tok := &oauth2.Token{AccessToken: yandexTestAccess}
			data, err := p.GetUserData(context.Background(), tok)
			require.NoError(t, err)
			require.NotNil(t, data)
			require.NotNil(t, data.Metadata)

			if len(c.wantEmails) == 0 {
				require.Empty(t, data.Emails)
			} else {
				require.Equal(t, c.wantEmails, data.Emails)
			}
			require.Equal(t, c.wantMetaEmail, data.Metadata.Email)
			require.Equal(t, c.wantEmailVerified, data.Metadata.EmailVerified)
		})
	}
}
