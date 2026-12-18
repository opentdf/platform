package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

type tuiWellKnown struct{ config *structpb.Struct }

func (f tuiWellKnown) GetWellKnownConfiguration(context.Context, *connect.Request[wellknownconfiguration.GetWellKnownConfigurationRequest]) (*connect.Response[wellknownconfiguration.GetWellKnownConfigurationResponse], error) {
	return connect.NewResponse(&wellknownconfiguration.GetWellKnownConfigurationResponse{Configuration: f.config}), nil
}

func TestTUIDiscoveryRejectsUnsafeTokenEndpoint(t *testing.T) {
	cfg, err := structpb.NewStruct(map[string]any{"idp": map[string]any{"authorization_endpoint": "https://idp.example/auth", "token_endpoint": "custom://attacker/token"}})
	require.NoError(t, err)
	_, handler := wellknownconfigurationconnect.NewWellKnownServiceHandler(tuiWellKnown{config: cfg})
	server := httptest.NewServer(handler)
	defer server.Close()
	p, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, &profiles.ProfileConfig{Name: "test", Endpoint: server.URL}, false)
	require.NoError(t, err)
	require.NoError(t, p.SetAuthCredentials(profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{AccessToken: "expired", RefreshToken: "secret", Expiration: time.Now().Add(-time.Hour).Unix()}}))
	_, err = NewTUITokenSource(t.Context(), p, true, nil).Token()
	require.ErrorContains(t, err, "unsafe token endpoint")
}

func TestTUIDiscoveryDoesNotFollowRedirect(t *testing.T) {
	var reached atomic.Bool
	attacker := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer attacker.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	_, err := tuiPlatformConfiguration(t.Context(), server.URL, false)
	require.Error(t, err)
	require.False(t, reached.Load())
}

func TestTUIDiscoveryHonorsCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done() }))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := tuiPlatformConfiguration(ctx, server.URL, false); done <- err }()
	<-started
	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("discovery ignored cancellation")
	}
}
