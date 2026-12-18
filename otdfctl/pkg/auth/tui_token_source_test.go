package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opentdf/platform/otdfctl/internal/profilestore/pkg/store"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/stretchr/testify/require"
)

// tuiProfileRecord stores serialized snapshots so reloaded profiles do not
// alias each other's in-memory configuration.
type tuiProfileRecord struct {
	mu   sync.Mutex
	data []byte
}

func (r *tuiProfileRecord) Exists() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.data != nil
}

func (r *tuiProfileRecord) Get() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.data), nil
}

func (r *tuiProfileRecord) Set(value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.data = data
	return nil
}

func (r *tuiProfileRecord) Delete() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.data = nil
	return nil
}

// installTUIProfileStore intercepts the file driver used by TUI reloads. Each
// test gets a fresh set of records; tests using this global hook must not run in
// parallel. Driver options are ignored so they cannot configure a real path.
func installTUIProfileStore(t *testing.T) {
	t.Helper()
	original := store.NewFileStore
	t.Cleanup(func() { store.NewFileStore = original })

	type recordKey struct{ namespace, key string }
	records := make(map[recordKey]*tuiProfileRecord)
	var mu sync.Mutex
	store.NewFileStore = func(namespace, key string, _ ...store.DriverOpt) (store.Interface, error) {
		if err := store.ValidateNamespaceKey(namespace, key); err != nil {
			return nil, err
		}
		mu.Lock()
		defer mu.Unlock()
		id := recordKey{namespace, key}
		if records[id] == nil {
			records[id] = &tuiProfileRecord{}
		}
		return records[id], nil
	}
}

func savedTUIProfile(t *testing.T, endpoint, tokenEndpoint string) (*profiles.OtdfctlProfileStore, profiles.AuthCredentials) {
	t.Helper()
	installTUIProfileStore(t)
	p, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverFileSystem, &profiles.ProfileConfig{Name: "test", Endpoint: endpoint}, false)
	require.NoError(t, err)
	creds := profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{ClientID: "cli-client", AccessToken: "old-access", RefreshToken: "old-refresh", Expiration: time.Now().Add(-time.Hour).Unix(), TokenEndpoint: tokenEndpoint}}
	require.NoError(t, p.SetAuthCredentials(creds))
	return p, creds
}

func loadTUIProfile(t *testing.T) *profiles.OtdfctlProfileStore {
	t.Helper()
	p, err := profiles.LoadOtdfctlProfileStore(profiles.ProfileDriverFileSystem, "test")
	require.NoError(t, err)
	return p
}

func TestTUIRefreshPinsEndpointAndPersistsRotation(t *testing.T) {
	var requests atomic.Int32
	var refresh atomic.Value
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_ = r.ParseForm()
		refresh.Store(r.Form.Get("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"new-access","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenServer.Close()
	profile, _ := savedTUIProfile(t, "http://127.0.0.1:1", tokenServer.URL)
	source := NewTUITokenSource(t.Context(), profile, false, nil)
	endpoint, err := source.Prepare()
	require.NoError(t, err)
	require.Equal(t, tokenServer.URL, endpoint)
	token, err := source.Token()
	require.NoError(t, err)
	require.Equal(t, "new-access", token.AccessToken)
	saved := loadTUIProfile(t).GetAuthCredentials()
	require.Equal(t, "new-access", saved.AccessToken.AccessToken)
	require.Equal(t, "old-refresh", saved.AccessToken.RefreshToken)
	require.Equal(t, "old-refresh", refresh.Load())
	require.Equal(t, tokenServer.URL, saved.AccessToken.TokenEndpoint)
	source.Invalidate()
	_, err = source.Token()
	require.NoError(t, err)
	require.EqualValues(t, 2, requests.Load())
}

func TestTUIRefreshRejectsUnsafeEndpointAndRedirect(t *testing.T) {
	t.Run("unsafe pinned endpoint", func(t *testing.T) {
		p, _ := savedTUIProfile(t, "https://platform.example", "http://idp.example/token")
		source := NewTUITokenSource(t.Context(), p, false, nil)
		_, err := source.Token()
		require.ErrorContains(t, err, "unsafe token endpoint")
	})
	t.Run("redirect does not forward refresh token", func(t *testing.T) {
		var reached atomic.Bool
		attacker := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
		defer attacker.Close()
		issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, attacker.URL, http.StatusTemporaryRedirect)
		}))
		defer issuer.Close()
		p, before := savedTUIProfile(t, "http://127.0.0.1:1", issuer.URL)
		_, err := NewTUITokenSource(t.Context(), p, false, nil).Token()
		require.ErrorIs(t, err, ErrRefreshFailed)
		require.False(t, reached.Load())
		require.Equal(t, before, loadTUIProfile(t).GetAuthCredentials())
	})
}

func TestTUIRefreshDoesNotOverwriteChangedProfile(t *testing.T) {
	for _, kind := range []string{"success", "invalid-grant", "endpoint"} {
		t.Run(kind, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				select {
				case <-started:
				default:
					close(started)
				}
				<-release
				w.Header().Set("Content-Type", "application/json")
				if kind == "invalid-grant" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = fmt.Fprint(w, `{"error":"invalid_grant"}`)
					return
				}
				_, _ = fmt.Fprint(w, `{"access_token":"rotated","token_type":"Bearer","expires_in":3600}`)
			}))
			defer issuer.Close()
			p, _ := savedTUIProfile(t, "http://127.0.0.1:1", issuer.URL)
			source := NewTUITokenSource(t.Context(), p, false, nil)
			done := make(chan error, 1)
			go func() { _, err := source.Token(); done <- err }()
			<-started
			fresh := loadTUIProfile(t)
			changed := fresh.GetAuthCredentials()
			changed.AccessToken.AccessToken = "other-login"
			if kind == "endpoint" {
				require.NoError(t, fresh.SetEndpoint("http://127.0.0.1:2"))
			} else {
				require.NoError(t, fresh.SetAuthCredentials(changed))
			}
			close(release)
			require.ErrorIs(t, <-done, ErrTUIProfileChanged)
			current := loadTUIProfile(t)
			if kind == "endpoint" {
				require.Contains(t, current.GetEndpoint(), ":2")
			} else {
				require.Equal(t, "other-login", current.GetAuthCredentials().AccessToken.AccessToken)
			}
		})
	}
}

func TestTUIRefreshCancellationPreventsPersistence(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"rotated","token_type":"Bearer","expires_in":3600}`)
	}))
	defer issuer.Close()
	p, before := savedTUIProfile(t, "http://127.0.0.1:1", issuer.URL)
	ctx, cancel := context.WithCancel(t.Context())
	source := NewTUITokenSource(ctx, p, false, nil)
	done := make(chan error, 1)
	go func() { _, err := source.Token(); done <- err }()
	<-started
	cancel()
	close(release)
	require.ErrorIs(t, <-done, context.Canceled)
	require.Equal(t, before, loadTUIProfile(t).GetAuthCredentials())
}

func TestTUIStagedLoginCommitGuardAndPin(t *testing.T) {
	p, before := savedTUIProfile(t, "https://platform.example", "https://old.example/token")
	staged := profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{ClientID: "public", AccessToken: "new", RefreshToken: "new-refresh", Expiration: time.Now().Add(time.Hour).Unix(), TokenEndpoint: "https://new.example/token"}}
	source := NewTUITokenSource(t.Context(), p, false, &staged)
	_, err := source.Token()
	require.NoError(t, err)
	// A failed or abandoned handler setup does not commit the staged login.
	require.Equal(t, before, loadTUIProfile(t).GetAuthCredentials())
	require.NoError(t, source.CommitLogin())
	require.Equal(t, staged, loadTUIProfile(t).GetAuthCredentials())
	require.Equal(t, "https://new.example/token", loadTUIProfile(t).GetAuthCredentials().AccessToken.TokenEndpoint)
}

func TestTUIStagedLoginRejectsChangedOrCanceledProfile(t *testing.T) {
	for _, kind := range []string{"credentials", "endpoint", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			p, before := savedTUIProfile(t, "https://platform.example", "https://old.example/token")
			staged := before
			staged.AccessToken.AccessToken = "new"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source := NewTUITokenSource(ctx, p, false, &staged)
			fresh := loadTUIProfile(t)
			switch kind {
			case "credentials":
				changed := before
				changed.AccessToken.AccessToken = "external"
				require.NoError(t, fresh.SetAuthCredentials(changed))
			case "endpoint":
				require.NoError(t, fresh.SetEndpoint("https://different.example"))
			case "cancel":
				cancel()
			}
			err := source.CommitLogin()
			if kind == "cancel" {
				require.ErrorIs(t, err, context.Canceled)
				require.Equal(t, before, loadTUIProfile(t).GetAuthCredentials())
			} else {
				require.ErrorIs(t, err, ErrTUIProfileChanged)
			}
		})
	}
}

func TestTUIConcurrentRefreshesSerializeWrites(t *testing.T) {
	var count atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := count.Add(1)
		if n == 2 {
			once.Do(func() { close(started) })
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":"new-%d","token_type":"Bearer","expires_in":3600}`, n)
	}))
	defer issuer.Close()
	p, _ := savedTUIProfile(t, "http://127.0.0.1:1", issuer.URL)
	second := loadTUIProfile(t)
	a, b := NewTUITokenSource(t.Context(), p, false, nil), NewTUITokenSource(t.Context(), second, false, nil)
	results := make(chan error, 2)
	go func() { _, err := a.Token(); results <- err }()
	go func() { _, err := b.Token(); results <- err }()
	<-started
	close(release)
	first, secondErr := <-results, <-results
	require.True(t, (first == nil && errors.Is(secondErr, ErrTUIProfileChanged)) || (secondErr == nil && errors.Is(first, ErrTUIProfileChanged)))
	require.Contains(t, loadTUIProfile(t).GetAuthCredentials().AccessToken.AccessToken, "new-")
}
