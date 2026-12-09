package sdk_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	entityresolutionv2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/sdk"
	"github.com/stretchr/testify/require"
)

func TestEntityResolutionV2Connection(t *testing.T) {
	for _, customERS := range []bool{false, true} {
		name := "platform connection"
		if customERS {
			name = "custom ERS connection"
		}
		t.Run(name, func(t *testing.T) {
			requests := make(chan string, 1)
			server := func(name string) *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests <- name + r.URL.Path
					w.Header().Set("Content-Type", "application/proto")
				}))
			}
			platform := server("platform")
			defer platform.Close()
			ers := server("ers")
			defer ers.Close()

			opts := []sdk.Option{
				sdk.WithPlatformConfiguration(sdk.PlatformConfiguration{}),
				sdk.WithCustomCoreConnection(&sdk.ConnectRPCConnection{Endpoint: platform.URL, Client: platform.Client()}),
			}
			want := "platform"
			if customERS {
				opts = append(opts, sdk.WithCustomEntityResolutionConnection(&sdk.ConnectRPCConnection{Endpoint: ers.URL, Client: ers.Client()}))
				want = "ers"
			}

			client, err := sdk.New(platform.URL, opts...)
			require.NoError(t, err)
			response, err := client.EntityResolutionV2.ResolveEntities(t.Context(), &entityresolutionv2.ResolveEntitiesRequest{})
			require.NoError(t, err)
			require.NotNil(t, response)
			require.Equal(t, want+"/entityresolution.v2.EntityResolutionService/ResolveEntities", <-requests)
		})
	}
}
