package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestProfile(t *testing.T, authType string, accessToken, refreshToken string, expiration int64) *profiles.OtdfctlProfileStore {
	t.Helper()
	cfg := &profiles.ProfileConfig{
		Name:        "test",
		Endpoint:    "https://localhost",
		TLSNoVerify: false,
	}
	store, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, cfg, false)
	require.NoError(t, err)
	err = store.SetAuthCredentials(profiles.AuthCredentials{
		AuthType: authType,
		AccessToken: profiles.AuthCredentialsAccessToken{
			ClientID:     "cli-client",
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			Expiration:   expiration,
		},
	})
	require.NoError(t, err)
	return store
}

func TestIsTokenExpired(t *testing.T) {
	tests := []struct {
		name     string
		authType string
		exp      int64
		want     bool
	}{
		{
			name:     "expired token",
			authType: profiles.AuthTypeAccessToken,
			exp:      time.Now().Add(-time.Hour).Unix(),
			want:     true,
		},
		{
			name:     "valid token",
			authType: profiles.AuthTypeAccessToken,
			exp:      time.Now().Add(time.Hour).Unix(),
			want:     false,
		},
		{
			name:     "token within expiry buffer",
			authType: profiles.AuthTypeAccessToken,
			exp:      time.Now().Add(10 * time.Second).Unix(),
			want:     true,
		},
		{
			name:     "non-access-token auth type",
			authType: profiles.AuthTypeClientCredentials,
			exp:      time.Now().Add(-time.Hour).Unix(),
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := newTestProfile(t, tt.authType, "tok", "refresh", tt.exp)
			got := IsTokenExpired(profile)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestHasRefreshToken(t *testing.T) {
	tests := []struct {
		name         string
		authType     string
		refreshToken string
		want         bool
	}{
		{
			name:         "has refresh token",
			authType:     profiles.AuthTypeAccessToken,
			refreshToken: "refresh-tok",
			want:         true,
		},
		{
			name:         "no refresh token",
			authType:     profiles.AuthTypeAccessToken,
			refreshToken: "",
			want:         false,
		},
		{
			name:         "wrong auth type",
			authType:     profiles.AuthTypeClientCredentials,
			refreshToken: "refresh-tok",
			want:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := newTestProfile(t, tt.authType, "tok", tt.refreshToken, time.Now().Add(time.Hour).Unix())
			got := HasRefreshToken(profile)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRefreshAccessTokenWrongAuthType(t *testing.T) {
	profile := newTestProfile(t, profiles.AuthTypeClientCredentials, "tok", "refresh", time.Now().Add(time.Hour).Unix())
	err := RefreshAccessToken(t.Context(), profile)
	require.ErrorIs(t, err, ErrInvalidAuthType)
}

func TestRefreshAccessTokenNoRefreshToken(t *testing.T) {
	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "tok", "", time.Now().Add(-time.Hour).Unix())
	err := RefreshAccessToken(t.Context(), profile)
	require.ErrorIs(t, err, ErrNoRefreshToken)
}

func TestRefreshAccessTokenSuccess(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-access-token",
			"refresh_token": "new-refresh-token",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
		assert.NoError(t, err)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "old-token", "old-refresh", time.Now().Add(-time.Hour).Unix())

	err := refreshAccessToken(t.Context(), profile, resolver)
	require.NoError(t, err)

	creds := profile.GetAuthCredentials()
	assert.Equal(t, "new-access-token", creds.AccessToken.AccessToken)
	assert.Equal(t, "new-refresh-token", creds.AccessToken.RefreshToken)
	assert.Greater(t, creds.AccessToken.Expiration, time.Now().Unix(),
		"expiration should be updated to a future timestamp")
}

func TestRefreshAccessTokenZeroExpiry(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-token",
			"refresh_token": "new-refresh",
			"token_type":    "Bearer",
		})
		assert.NoError(t, err)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "old", "refresh", time.Now().Add(-time.Hour).Unix())
	err := refreshAccessToken(t.Context(), profile, resolver)
	require.NoError(t, err)

	creds := profile.GetAuthCredentials()
	assert.Greater(t, creds.AccessToken.Expiration, time.Now().Unix(),
		"zero expiry should default to ~1 hour from now")
}

func TestRefreshAccessTokenEndpointError(t *testing.T) {
	resolver := func(string, bool) (string, error) {
		return "", errors.New("gRPC connection failed")
	}

	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "tok", "refresh", time.Now().Add(-time.Hour).Unix())
	err := refreshAccessToken(t.Context(), profile, resolver)
	require.ErrorContains(t, err, "failed to get token endpoint")
}

func TestRefreshAccessTokenInvalidGrant(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		err := json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		assert.NoError(t, err)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "tok", "refresh", time.Now().Add(-time.Hour).Unix())
	err := refreshAccessToken(t.Context(), profile, resolver)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrRefreshTokenInvalid)

	// Creds should be wiped so the next command re-prompts login.
	creds := profile.GetAuthCredentials()
	assert.Empty(t, creds.AuthType)
	assert.Empty(t, creds.AccessToken.RefreshToken)
}

func TestRefreshAccessTokenGenericFailure(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "tok", "refresh", time.Now().Add(-time.Hour).Unix())
	err := refreshAccessToken(t.Context(), profile, resolver)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrRefreshFailed)
	// Creds should NOT be wiped on transient failures.
	creds := profile.GetAuthCredentials()
	assert.Equal(t, "refresh", creds.AccessToken.RefreshToken)
}

func TestRefreshAccessTokenNoRotationKeepsOldRefreshToken(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string]any{
			"access_token": "new-access",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
		assert.NoError(t, err)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "old-access", "original-refresh", time.Now().Add(-time.Hour).Unix())
	err := refreshAccessToken(t.Context(), profile, resolver)
	require.NoError(t, err)

	creds := profile.GetAuthCredentials()
	assert.Equal(t, "new-access", creds.AccessToken.AccessToken)
	assert.Equal(t, "original-refresh", creds.AccessToken.RefreshToken,
		"when IdP omits refresh_token, the existing one must be preserved")
}

func TestRefreshAccessTokenRotationStoresNewRefreshToken(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-access",
			"refresh_token": "rotated-refresh",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
		assert.NoError(t, err)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	profile := newTestProfile(t, profiles.AuthTypeAccessToken, "old-access", "original-refresh", time.Now().Add(-time.Hour).Unix())
	err := refreshAccessToken(t.Context(), profile, resolver)
	require.NoError(t, err)

	creds := profile.GetAuthCredentials()
	assert.Equal(t, "rotated-refresh", creds.AccessToken.RefreshToken,
		"when IdP returns a new refresh_token, it must replace the old one")
}

func TestRefreshAccessTokenEmptyClientID(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "new-token",
			"refresh_token": "new-refresh",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
		assert.NoError(t, err)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	cfg := &profiles.ProfileConfig{
		Name:     "test",
		Endpoint: "https://localhost",
	}
	profile, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, cfg, false)
	require.NoError(t, err)
	err = profile.SetAuthCredentials(profiles.AuthCredentials{
		AuthType: profiles.AuthTypeAccessToken,
		AccessToken: profiles.AuthCredentialsAccessToken{
			ClientID:     "",
			AccessToken:  "old-token",
			RefreshToken: "old-refresh",
			Expiration:   time.Now().Add(-time.Hour).Unix(),
		},
	})
	require.NoError(t, err)

	err = refreshAccessToken(t.Context(), profile, resolver)
	require.NoError(t, err)

	creds := profile.GetAuthCredentials()
	assert.Equal(t, DefaultPublicClientID, creds.AccessToken.ClientID)
}

func TestRefreshAccessTokenTLSNoVerify(t *testing.T) {
	tokenServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "tls-token",
			"refresh_token": "tls-refresh",
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
		assert.NoError(t, err)
	}))
	defer tokenServer.Close()

	resolver := func(string, bool) (string, error) {
		return tokenServer.URL, nil
	}

	cfg := &profiles.ProfileConfig{
		Name:        "test",
		Endpoint:    "https://example.com",
		TLSNoVerify: true,
	}
	profile, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, cfg, false)
	require.NoError(t, err)
	err = profile.SetAuthCredentials(profiles.AuthCredentials{
		AuthType: profiles.AuthTypeAccessToken,
		AccessToken: profiles.AuthCredentialsAccessToken{
			ClientID:     "cli-client",
			AccessToken:  "old-token",
			RefreshToken: "old-refresh",
			Expiration:   time.Now().Add(-time.Hour).Unix(),
		},
	})
	require.NoError(t, err)

	err = refreshAccessToken(t.Context(), profile, resolver)
	require.NoError(t, err)

	creds := profile.GetAuthCredentials()
	assert.Equal(t, "tls-token", creds.AccessToken.AccessToken)
}

func TestGetTokenEndpointBadEndpoint(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	_, err := getTokenEndpoint(server.URL, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to get platform configuration")
}

func TestGetTokenEndpointEmptyEndpoint(t *testing.T) {
	_, err := getTokenEndpoint("", false)
	require.Error(t, err)
}

func TestRefreshAccessTokenNilProfile(t *testing.T) {
	err := RefreshAccessToken(t.Context(), nil)
	require.Error(t, err)
}

func TestIsTokenExpiredNilProfile(t *testing.T) {
	assert.True(t, IsTokenExpired(nil))
}

func TestHasRefreshTokenNilProfile(t *testing.T) {
	assert.False(t, HasRefreshToken(nil))
}

func TestRefreshAccessTokenEndpointPolicy(t *testing.T) {
	testCLIRefreshEndpointPolicy(t, func(profile *profiles.OtdfctlProfileStore, resolve tokenEndpointResolver) error {
		return refreshAccessToken(t.Context(), profile, resolve)
	})
}

func testCLIRefreshEndpointPolicy(t *testing.T, refresh func(*profiles.OtdfctlProfileStore, tokenEndpointResolver) error) {
	t.Helper()
	for _, tc := range []struct {
		name                             string
		pinned, remotePlatform, redirect bool
	}{
		{name: "pinned", pinned: true},
		{name: "discovered"},
		{name: "unsafe pin", pinned: true, remotePlatform: true},
		{name: "unsafe discovery", remotePlatform: true},
		{name: "pinned redirect", pinned: true, redirect: true},
		{name: "discovered redirect", redirect: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var contacted, redirected atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" {
					redirected.Store(true)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				contacted.Store(true)
				assert.Equal(t, "old-refresh", r.PostFormValue("refresh_token"))
				if tc.redirect {
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"fresh","refresh_token":"rotated","expires_in":3600}`))
			}))
			defer server.Close()

			platform := server.URL
			if tc.remotePlatform {
				platform = "https://platform.example"
			}
			endpoint := server.URL + "/token"
			var pin string
			if tc.pinned {
				pin = endpoint
			}
			profile, before := savedTUIProfile(t, platform, pin)
			discovered := false
			err := refresh(profile, func(string, bool) (string, error) {
				discovered = true
				return endpoint, nil
			})
			assert.Equal(t, !tc.pinned, discovered)
			assert.Equal(t, !tc.remotePlatform, contacted.Load())
			assert.False(t, redirected.Load())
			after := loadTUIProfile(t).GetAuthCredentials()
			switch {
			case tc.remotePlatform:
				require.ErrorContains(t, err, "unsafe token endpoint")
				assert.Equal(t, before, after)
			case tc.redirect:
				require.Error(t, err)
				assert.Equal(t, before, after)
			default:
				require.NoError(t, err)
				assert.Equal(t, pin, after.AccessToken.TokenEndpoint)
				assert.Equal(t, "fresh", after.AccessToken.AccessToken)
				assert.Equal(t, "rotated", after.AccessToken.RefreshToken)
			}
		})
	}
}
