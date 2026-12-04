package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/service/internal/auth"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Exercise the external server options and RPC router, not just the interceptor,
// so accidentally wiring the unary-only interceptor back in is a regression.
func TestExternalStreamingRequiresAuthentication(t *testing.T) {
	const procedure = "/tagging.pdp.v2.TaggingPDPService/TagStream"
	for _, protocol := range []string{"connect", "grpc", "grpcweb"} {
		t.Run(protocol, func(t *testing.T) {
			log := logger.CreateTestLogger()
			rpc, err := newConnectRPC(Config{Auth: auth.Config{Enabled: true}}, &auth.Authentication{}, log)
			require.NoError(t, err)
			var called atomic.Bool
			rpc.Mux.Handle(procedure, connect.NewClientStreamHandler[emptypb.Empty, emptypb.Empty](procedure,
				func(context.Context, *connect.ClientStream[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
					called.Store(true)
					return connect.NewResponse(&emptypb.Empty{}), nil
				}, rpc.Interceptors...))
			fallback := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("RPC was routed to HTTP fallback") })
			server := httptest.NewUnstartedServer(routeConnectRPCRequests(rpc.Mux, fallback))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			var options []connect.ClientOption
			switch protocol {
			case "connect":
			case "grpc":
				options = append(options, connect.WithGRPC())
			case "grpcweb":
				options = append(options, connect.WithGRPCWeb())
			}
			client := connect.NewClient[emptypb.Empty, emptypb.Empty](server.Client(), server.URL+procedure, options...)
			stream := client.CallClientStream(t.Context())
			// The server can reject the call before Send finishes; CloseAndReceive
			// reports the actual RPC authentication status in either case.
			_ = stream.Send(&emptypb.Empty{})
			_, err = stream.CloseAndReceive()
			require.Error(t, err)
			require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
			require.False(t, called.Load())
		})
	}
}
