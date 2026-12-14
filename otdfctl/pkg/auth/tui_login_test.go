package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRecoverableCodeFlowPKCEAndState(t *testing.T) {
	var verifier, exchangedCode string
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		verifier = r.Form.Get("code_verifier")
		exchangedCode = r.Form.Get("code")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"secret-token","refresh_token":"refresh","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenServer.Close()
	var challenge string
	responses := make(chan string, 1)
	browser := func(_ context.Context, address string) (<-chan error, error) {
		u, err := url.Parse(address)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		challenge = q.Get("code_challenge")
		callback, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			return nil, err
		}
		go func() {
			values := url.Values{"state": {q.Get("state") + "wrong"}, "code": {"forged"}}
			resp, err := http.Get(callback.String() + "?" + values.Encode())
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest {
					responses <- "invalid state accepted"
					return
				}
			} else {
				responses <- "invalid state request failed"
				return
			}
			values.Set("state", q.Get("state"))
			values.Set("code", "valid")
			resp, err = http.Get(callback.String() + "?" + values.Encode())
			if err == nil {
				body, readErr := io.ReadAll(resp.Body)
				if readErr != nil {
					responses <- "incomplete success response"
					_ = resp.Body.Close()
					return
				}
				responses <- fmt.Sprintf("%d %s", resp.StatusCode, body)
				_ = resp.Body.Close()
			} else {
				responses <- "success callback failed"
			}
		}()
		return make(chan error), nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	token, err := recoverableCodeFlow(ctx, "https://idp.example/authorize", tokenServer.URL, "public-client", false, true, browser)
	require.NoError(t, err)
	require.Equal(t, "secret-token", token.AccessToken)
	require.Equal(t, "valid", exchangedCode)
	require.Contains(t, <-responses, "200 Login complete")
	require.NotEmpty(t, verifier)
	hash := sha256.Sum256([]byte(verifier))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(hash[:]), challenge)
}

func TestRecoverableCodeFlowCancellationAndBrowserFailure(t *testing.T) {
	t.Run("cancel closes listener", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var callback string
		token, err := recoverableCodeFlow(ctx, "https://idp.example/auth", "https://idp.example/token", "client", false, false, func(_ context.Context, address string) (<-chan error, error) {
			u, _ := url.Parse(address)
			callback = u.Query().Get("redirect_uri")
			cancel()
			return make(chan error), nil
		})
		require.Nil(t, token)
		require.ErrorIs(t, err, context.Canceled)
		client := http.Client{Timeout: time.Second}
		_, err = client.Get(callback)
		require.Error(t, err)
	})
	t.Run("browser failure is sanitized", func(t *testing.T) {
		token, err := recoverableCodeFlow(t.Context(), "https://idp.example/auth", "https://idp.example/token", "client", false, false, func(context.Context, string) (<-chan error, error) { return nil, errors.New("secret browser error") })
		require.Nil(t, token)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret")
	})
	t.Run("browser process failure", func(t *testing.T) {
		token, err := recoverableCodeFlow(t.Context(), "https://idp.example/auth", "https://idp.example/token", "client", false, false, func(context.Context, string) (<-chan error, error) {
			result := make(chan error, 1)
			result <- errors.New("secret process output")
			return result, nil
		})
		require.Nil(t, token)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret")
	})
}

func TestSafeOIDCEndpoints(t *testing.T) {
	for _, tc := range []struct {
		raw             string
		allowHTTP, want bool
	}{
		{"https://idp.example/authorize?tenant=dev", false, true},
		{"http://idp.example/authorize", false, false},
		{"http://idp.example/authorize", true, true},
		{"file:///tmp/auth", true, false},
		{"custom://handler/authorize", true, false},
		{"https://user:password@idp.example/auth", false, false},
		{"https://idp.example/auth?state=attacker", false, false},
		{"https://idp.example/auth?redirect_uri=https://attacker", false, false},
		{"https://idp.example/auth?code_challenge=attacker", false, false},
		{"https://idp.example/auth#fragment", false, false},
	} {
		t.Run(tc.raw, func(t *testing.T) { require.Equal(t, tc.want, safeOIDCEndpoint(tc.raw, tc.allowHTTP)) })
	}
	require.True(t, isLoopbackEndpoint("http://localhost:8080"))
	require.True(t, isLoopbackEndpoint("http://127.0.0.1:8080"))
	require.True(t, isLoopbackEndpoint("http://[::1]:8080"))
	require.False(t, isLoopbackEndpoint("https://localhost.evil.example"))
}

func TestRecoverableCodeFlowRejectsUnsafeDiscovery(t *testing.T) {
	for _, tc := range []struct{ auth, token string }{
		{"custom://malicious", "https://idp.example/token"},
		{"https://user:secret@idp.example/auth", "https://idp.example/token"},
		{"https://idp.example/auth?redirect_uri=https://evil.example", "https://idp.example/token"},
		{"https://idp.example/auth", "http://evil.example/token"},
	} {
		t.Run(tc.auth+tc.token, func(t *testing.T) {
			opened := false
			tok, err := recoverableCodeFlow(t.Context(), tc.auth, tc.token, "client", false, false, func(context.Context, string) (<-chan error, error) { opened = true; return make(chan error), nil })
			require.Nil(t, tok)
			require.ErrorContains(t, err, "unsafe authentication endpoint")
			require.False(t, opened)
		})
	}
}

func TestRecoverableCodeFlowRejectsTokenRedirect(t *testing.T) {
	reached := make(chan struct{}, 1)
	attacker := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached <- struct{}{} }))
	defer attacker.Close()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL, http.StatusTemporaryRedirect)
	}))
	defer idp.Close()
	browser := func(_ context.Context, address string) (<-chan error, error) {
		u, err := url.Parse(address)
		if err != nil {
			return nil, err
		}
		q := u.Query()
		target := q.Get("redirect_uri") + "?" + url.Values{"state": {q.Get("state")}, "code": {"secret-code"}}.Encode()
		go func() {
			resp, err := http.Get(target)
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
		return make(chan error), nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	token, err := recoverableCodeFlow(ctx, "https://idp.example/auth", idp.URL, "client", false, true, browser)
	require.Nil(t, token)
	require.ErrorContains(t, err, "exchange failed")
	select {
	case <-reached:
		t.Fatal("redirect forwarded the authorization code")
	default:
	}
}
