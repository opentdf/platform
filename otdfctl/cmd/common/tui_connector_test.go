package common

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opentdf/platform/otdfctl/internal/profilestore/pkg/store"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
)

func TestTUIConnectorProfilesAndFlagIsolation(t *testing.T) {
	useMemoryProfileStores(t)
	p, err := profiles.CreateProfiler(profiles.ProfileDriverFileSystem)
	require.NoError(t, err)
	_, err = profiles.RegisterProfile(p, &profiles.ProfileConfig{Name: "saved", Endpoint: "https://example.invalid"})
	require.NoError(t, err)
	require.NoError(t, profiles.SetDefault(p, "saved"))
	c := &tuiConnector{flags: sessionFlags{host: "https://flag.invalid", clientCreds: "bad secret-json"}}
	names, preferred, err := c.Profiles(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{ephemeralProfile}, names)
	require.Equal(t, ephemeralProfile, preferred)
	_, err = c.Connect(t.Context(), ephemeralProfile, false, "")
	require.ErrorContains(t, err, "client credentials")
	require.NotContains(t, err.Error(), "secret-json")
	_, err = c.Connect(t.Context(), "saved", false, "")
	require.ErrorContains(t, err, "credentials are missing or expired")
	require.NotContains(t, err.Error(), "flag.invalid")
	_, err = c.Connect(t.Context(), ephemeralProfile, true, "")
	require.ErrorContains(t, err, "saved profile")

	c.flags = sessionFlags{}
	names, preferred, err = c.Profiles(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{"saved"}, names)
	require.Equal(t, "saved", preferred)
	c.flags.profile = "explicit"
	_, preferred, err = c.Profiles(t.Context())
	require.NoError(t, err)
	require.Equal(t, "explicit", preferred)
}

func TestTUIConnectorEphemeralProfilesDoNotOpenStores(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", home)
	keyring.MockInitWithError(errors.New("unexpected keyring access"))
	t.Cleanup(keyring.MockInit)

	keyringStore, fileStore := store.NewKeyringStore, store.NewFileStore
	t.Cleanup(func() {
		store.NewKeyringStore, store.NewFileStore = keyringStore, fileStore
	})
	keyringCalls, fileCalls := 0, 0
	store.NewKeyringStore = func(string, string, ...store.DriverOpt) (store.Interface, error) {
		keyringCalls++
		return nil, errors.New("unexpected keyring store access")
	}
	store.NewFileStore = func(string, string, ...store.DriverOpt) (store.Interface, error) {
		fileCalls++
		return nil, errors.New("unexpected filesystem store access")
	}

	for _, tc := range []struct {
		name  string
		flags sessionFlags
	}{
		{"host and credentials", sessionFlags{host: "https://example.invalid", clientCreds: "secret"}},
		{"host only", sessionFlags{host: "https://example.invalid"}},
		{"insecure only", sessionFlags{insecure: true}},
		{"client credentials only", sessionFlags{clientCreds: "secret"}},
		{"credentials file only", sessionFlags{clientCredsFile: "credentials.json"}},
		{"access token only", sessionFlags{accessToken: "secret"}},
		{"explicit profile and host", sessionFlags{profile: "saved", host: "https://example.invalid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names, preferred, err := (&tuiConnector{flags: tc.flags}).Profiles(t.Context())
			require.NoError(t, err)
			require.Equal(t, []string{ephemeralProfile}, names)
			require.Equal(t, ephemeralProfile, preferred)
		})
	}
	require.Zero(t, keyringCalls)
	require.Zero(t, fileCalls)
	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	require.Empty(t, entries)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	names, preferred, err := (&tuiConnector{flags: sessionFlags{host: "https://example.invalid"}}).Profiles(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, names)
	require.Empty(t, preferred)
	require.Zero(t, keyringCalls)
	require.Zero(t, fileCalls)
}

func TestTUIConnectorSanitizesFailuresAndCancellation(t *testing.T) {
	err := safeSessionError(failure("Failed to connect to the platform with secret", errors.New("secret token")))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
	require.Equal(t, "https://example.com:443", displayHost("https://user:password@example.com:443/path?token=secret"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = (&tuiConnector{}).Connect(ctx, "profile", false, "")
	require.ErrorIs(t, err, context.Canceled)
}

func TestResolveProfileFlagValidation(t *testing.T) {
	tests := []struct {
		flags   sessionFlags
		message string
	}{
		{sessionFlags{accessToken: "x"}, "Host must be set"},
		{sessionFlags{host: "https://example.com"}, "One of"},
		{sessionFlags{host: "https://example.com", accessToken: "x", clientCreds: "x"}, "Only one of"},
		{sessionFlags{host: "https://example.com", accessToken: "secret"}, "Failed to get access token"},
	}
	for _, tt := range tests {
		t.Run(tt.message, func(t *testing.T) {
			_, err := resolveProfile(tt.flags, "", true)
			require.ErrorContains(t, err, tt.message)
		})
	}
}

func TestResolveProfileFlagCredentials(t *testing.T) {
	const jsonCreds = `{"clientId":"client","clientSecret":"secret","scopes":["one two"]}`
	path := filepath.Join(t.TempDir(), "credentials.json")
	require.NoError(t, os.WriteFile(path, []byte(jsonCreds), 0o600))
	for _, f := range []sessionFlags{
		{host: "https://example.com", clientCreds: jsonCreds},
		{host: "https://example.com", clientCredsFile: path},
	} {
		cp, err := resolveProfile(f, "", true)
		require.NoError(t, err)
		creds := cp.GetAuthCredentials()
		require.Equal(t, profiles.AuthTypeClientCredentials, creds.AuthType)
		require.Equal(t, "client", creds.ClientID)
		require.Equal(t, "secret", creds.ClientSecret)
		require.Equal(t, []string{"one", "two"}, creds.Scopes)
	}
	const token = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDB9.c2ln"
	cp, err := resolveProfile(sessionFlags{host: "https://example.com", accessToken: token}, "", true)
	require.NoError(t, err)
	creds := cp.GetAuthCredentials()
	require.Equal(t, profiles.AuthTypeAccessToken, creds.AuthType)
	require.Equal(t, token, creds.AccessToken.AccessToken)
	require.EqualValues(t, 4102444800, creds.AccessToken.Expiration)
}

func TestTUIErrorsAreDisplaySafe(t *testing.T) {
	for _, err := range []error{
		safeSessionError(failure("Failed to validate TLS certificates at secret", errors.New("secret"))),
		safeSessionError(failure("Failed to get client credentials", errors.New("secret"))),
		safeTUIAuthError(errors.New("secret")),
	} {
		var display console.ConnectionError
		require.ErrorAs(t, err, &display)
		require.NotContains(t, err.Error(), "secret")
	}
	err := safeSessionError(failure("Failed to validate TLS", nil))
	require.Contains(t, err.Error(), "TLS verification failed")
}

func TestTUIHandlerSetupFailureDoesNotCommitBrowserCredentials(t *testing.T) {
	useMemoryProfileStores(t)
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	p, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverFileSystem, &profiles.ProfileConfig{Name: "saved", Endpoint: server.URL}, false)
	require.NoError(t, err)
	before := profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{AccessToken: "old", RefreshToken: "old-refresh", Expiration: time.Now().Add(time.Hour).Unix()}}
	require.NoError(t, p.SetAuthCredentials(before))
	staged := profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{ClientID: "cli-client", AccessToken: "new", RefreshToken: "new-refresh", Expiration: time.Now().Add(time.Hour).Unix(), TokenEndpoint: "https://idp.example/token"}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = buildTUIHandler(ctx, p, false, &staged)
	require.Error(t, err)
	fresh, err := profiles.LoadOtdfctlProfileStore(profiles.ProfileDriverFileSystem, "saved")
	require.NoError(t, err)
	require.Equal(t, before, fresh.GetAuthCredentials())
}
