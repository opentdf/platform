package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/opentdf/platform/protocol/go/kas/kasconnectv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublicKeyEndpointsRemoved(t *testing.T) {
	service := kaspb.File_kas_kas_proto.Services().ByName("AccessService")
	require.NotNil(t, service)
	assert.Nil(t, service.Methods().ByName("PublicKey"))
	assert.Nil(t, service.Methods().ByName("LegacyPublicKey"))
	assert.NotNil(t, service.Methods().ByName("Rewrap"))

	_, v1 := kasconnect.NewAccessServiceHandler(kasconnect.UnimplementedAccessServiceHandler{})
	server := connect.NewServer()
	kasconnectv2.RegisterAccessServiceHandler(server, &Provider{})
	v2 := http.NewServeMux()
	connecthttp.Mount(v2, server)

	for name, handler := range map[string]http.Handler{"v1": v1, "v2": v2} {
		t.Run(name, func(t *testing.T) {
			for _, path := range []string{
				"/kas.AccessService/PublicKey",
				"/kas.AccessService/LegacyPublicKey",
				"/kas/v2/kas_public_key",
				"/kas/kas_public_key",
				"/v2/kas_public_key",
				"/kas_public_key",
			} {
				t.Run(path, func(t *testing.T) {
					request := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
					request.Header.Set("Content-Type", "application/json")
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					want := http.StatusNotFound
					if name == "v2" && strings.HasPrefix(path, "/kas.AccessService/") {
						want = http.StatusNotImplemented
					}
					assert.Equal(t, want, response.Code)
				})
			}
		})
	}
}
