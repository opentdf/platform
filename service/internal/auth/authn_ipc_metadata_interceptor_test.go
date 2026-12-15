package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/opentdf/platform/service/internal/authcontext"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/service/logger"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func TestIPCMetadataClientInterceptor(t *testing.T) {
	testLogger := logger.CreateTestLogger()
	mockClientID := "test-client-id"
	mockAccessToken := "test-access-token"
	mockToken := jwt.New()
	var mockJWK jwk.Key

	tests := []struct {
		name            string
		setupContext    func(ctx context.Context) context.Context
		isClient        bool
		expectedHeaders map[string]string
	}{
		{
			name: "transfers clientID and access token from incoming metadata to headers",
			setupContext: func(ctx context.Context) context.Context {
				md := metadata.New(map[string]string{
					ctxAuth.ClientIDKey: mockClientID,
				})
				ctx = authcontext.ContextWithAuthNInfo(ctx, mockJWK, mockToken, mockAccessToken)
				return metadata.NewIncomingContext(ctx, md)
			},
			isClient: true,
			expectedHeaders: map[string]string{
				canonicalIPCHeaderClientID:    mockClientID,
				canonicalIPCHeaderAccessToken: mockAccessToken,
			},
		},
		{
			name: "does not add headers when no metadata present",
			setupContext: func(ctx context.Context) context.Context {
				return ctx
			},
			isClient:        true,
			expectedHeaders: map[string]string{},
		},
		{
			name: "does not process server requests",
			setupContext: func(ctx context.Context) context.Context {
				md := metadata.New(map[string]string{ctxAuth.ClientIDKey: mockClientID})
				return metadata.NewIncomingContext(ctx, md)
			},
			isClient:        false,
			expectedHeaders: map[string]string{},
		},
		{
			name: "handles multiple metadata values",
			setupContext: func(ctx context.Context) context.Context {
				md := metadata.New(map[string]string{
					ctxAuth.ClientIDKey: mockClientID,
					"custom-key":        "custom-value",
				})
				ctx = authcontext.ContextWithAuthNInfo(ctx, mockJWK, mockToken, mockAccessToken)
				return metadata.NewIncomingContext(ctx, md)
			},
			isClient: true,
			expectedHeaders: map[string]string{
				canonicalIPCHeaderClientID:    mockClientID,
				canonicalIPCHeaderAccessToken: mockAccessToken,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var auth *Authentication
			interceptor := auth.IPCMetadataClientInterceptor(testLogger)

			// Create a mock request
			ctx := tt.setupContext(t.Context())
			req := connect.NewRequest(&kas.PublicKeyRequest{})

			// Mock the spec to control IsClient
			var called bool
			mockNext := func(_ context.Context, r connect.AnyRequest) (connect.AnyResponse, error) {
				called = true

				// Verify headers were added correctly
				if len(tt.expectedHeaders) > 0 {
					for key, expectedValue := range tt.expectedHeaders {
						actualValue := r.Header().Get(key)
						assert.Equal(t, expectedValue, actualValue, "header %s should match", key)
					}
				} else {
					// Verify no headers were added
					assert.Empty(t, r.Header())
				}

				return connect.NewResponse(&kas.PublicKeyResponse{}), nil
			}

			// Create a wrapper to control IsClient behavior
			wrappedReq := &mockAnyRequest{
				Request:  req,
				isClient: tt.isClient,
			}

			interceptorFunc := interceptor(mockNext)
			_, err := interceptorFunc(ctx, wrappedReq)

			require.NoError(t, err)
			assert.True(t, called, "next handler should have been called")
		})
	}
}

func TestIPCMetadataClientInterceptor_Integration(t *testing.T) {
	testLogger := logger.CreateTestLogger()

	t.Run("clientID and accessToken propagated through interceptor chain", func(t *testing.T) {
		clientID := "integration-test-client"
		accessToken := "integration-test-token"
		ctx := t.Context()
		var mockJWK jwk.Key
		mockToken := jwt.New()

		md := metadata.New(map[string]string{
			ctxAuth.ClientIDKey: clientID,
		})
		ctx = authcontext.ContextWithAuthNInfo(ctx, mockJWK, mockToken, accessToken)

		ctx = metadata.NewIncomingContext(ctx, md)

		var auth *Authentication
		interceptor := auth.IPCMetadataClientInterceptor(testLogger)

		req := connect.NewRequest(&kas.PublicKeyRequest{})

		var receivedClientID, receivedAccessToken string
		mockNext := func(_ context.Context, r connect.AnyRequest) (connect.AnyResponse, error) {
			receivedClientID = r.Header().Get(canonicalIPCHeaderClientID)
			receivedAccessToken = r.Header().Get(canonicalIPCHeaderAccessToken)
			return connect.NewResponse(&kas.PublicKeyResponse{}), nil
		}

		wrappedReq := &mockAnyRequest{
			Request:  req,
			isClient: true,
		}

		interceptorFunc := interceptor(mockNext)
		_, err := interceptorFunc(ctx, wrappedReq)

		require.NoError(t, err)
		assert.Equal(t, clientID, receivedClientID)
		assert.Equal(t, accessToken, receivedAccessToken)
	})
}

// mockAnyRequest implements connect.AnyRequest for testing
type mockAnyRequest struct {
	*connect.Request[kas.PublicKeyRequest]
	isClient bool
}

func (m *mockAnyRequest) Spec() connect.Spec {
	return connect.Spec{
		IsClient: m.isClient,
	}
}

func (m *mockAnyRequest) Peer() connect.Peer {
	return connect.Peer{}
}

func (m *mockAnyRequest) Any() any {
	return m.Msg
}

func TestIPCUnaryServerInterceptor(t *testing.T) {
	testLogger := logger.CreateTestLogger()
	validJWT, err := jwt.NewBuilder().Subject("ipc-user").Build()
	require.NoError(t, err)
	validRawToken, err := jwt.Sign(validJWT, jwt.WithInsecureNoSignature())
	require.NoError(t, err)

	// Create a minimal authentication instance
	auth := &Authentication{
		logger:          testLogger,
		ipcReauthRoutes: []string{},
	}

	tests := []struct {
		name                   string
		setupRequest           func() connect.AnyRequest
		expectedIncomingMDKeys []string
	}{
		{
			name: "transfers clientID and access token from headers to incoming metadata",
			setupRequest: func() connect.AnyRequest {
				req := connect.NewRequest(&kas.PublicKeyRequest{})
				req.Header().Set(canonicalIPCHeaderClientID, "test-client-from-header")
				req.Header().Set(canonicalIPCHeaderAccessToken, string(validRawToken))
				return &mockAnyRequest{
					Request:  req,
					isClient: false,
				}
			},
			expectedIncomingMDKeys: []string{ctxAuth.ClientIDKey, ctxAuth.AccessTokenKey},
		},
		{
			name: "does not add metadata when no headers present",
			setupRequest: func() connect.AnyRequest {
				req := connect.NewRequest(&kas.PublicKeyRequest{})
				return &mockAnyRequest{
					Request:  req,
					isClient: false,
				}
			},
			expectedIncomingMDKeys: []string{},
		},
		{
			name: "merges with existing incoming metadata",
			setupRequest: func() connect.AnyRequest {
				req := connect.NewRequest(&kas.PublicKeyRequest{})
				req.Header().Set(canonicalIPCHeaderClientID, "merged-client-id")
				req.Header().Set(canonicalIPCHeaderAccessToken, string(validRawToken))
				return &mockAnyRequest{
					Request:  req,
					isClient: false,
				}
			},
			expectedIncomingMDKeys: []string{ctxAuth.ClientIDKey, ctxAuth.AccessTokenKey},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			interceptor := auth.IPCUnaryServerInterceptor()

			ctx := t.Context()
			req := tt.setupRequest()

			mockNext := func(postInterceptorCtx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
				// Verify incoming metadata inside the next function
				require.NotNil(t, postInterceptorCtx)
				md, ok := metadata.FromIncomingContext(postInterceptorCtx)
				if len(tt.expectedIncomingMDKeys) > 0 {
					assert.True(t, ok, "should have incoming metadata")
					for _, key := range tt.expectedIncomingMDKeys {
						assert.NotEmpty(t, md.Get(key), "metadata key %s should exist", key)
					}
					retrievedJWT := authcontext.GetAccessTokenFromContext(postInterceptorCtx, testLogger)
					require.NotNil(t, retrievedJWT)
					subject, _ := retrievedJWT.Subject()
					assert.Equal(t, "ipc-user", subject)
					assert.Equal(t, string(validRawToken), ctxAuth.GetRawAccessTokenFromContext(postInterceptorCtx, testLogger))
				} else {
					assert.Zero(t, md.Len())
					assert.Nil(t, authcontext.GetAccessTokenFromContext(postInterceptorCtx, testLogger))
				}
				return connect.NewResponse(&kas.PublicKeyResponse{}), nil
			}

			interceptorFunc := interceptor(mockNext)
			_, err := interceptorFunc(ctx, req)

			require.NoError(t, err)
		})
	}
}

func TestIPCUnaryServerInterceptor_Integration(t *testing.T) {
	testLogger := logger.CreateTestLogger()
	mockJWT, err := jwt.NewBuilder().Subject("integration-user").Build()
	require.NoError(t, err)
	rawToken, err := jwt.Sign(mockJWT, jwt.WithInsecureNoSignature())
	require.NoError(t, err)

	auth := &Authentication{
		logger:          testLogger,
		ipcReauthRoutes: []string{},
	}

	t.Run("clientID and access token from headers available in context metadata and auth context", func(t *testing.T) {
		clientID := "integration-client-id"

		req := connect.NewRequest(&kas.PublicKeyRequest{})
		req.Header().Set(canonicalIPCHeaderClientID, clientID)
		req.Header().Set(canonicalIPCHeaderAccessToken, string(rawToken))

		wrappedReq := &mockAnyRequest{
			Request:  req,
			isClient: false,
		}

		interceptor := auth.IPCUnaryServerInterceptor()

		ctx := t.Context()

		var receivedClientID, receivedAccessToken, receivedSubject string
		mockNext := func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
			md, ok := metadata.FromIncomingContext(ctx)
			require.True(t, ok)
			clientIDs := md.Get(ctxAuth.ClientIDKey)
			if len(clientIDs) > 0 {
				receivedClientID = clientIDs[0]
			}
			accessTokens := md.Get(ctxAuth.AccessTokenKey)
			if len(accessTokens) > 0 {
				receivedAccessToken = accessTokens[0]
			}
			retrievedJWT := authcontext.GetAccessTokenFromContext(ctx, testLogger)
			require.NotNil(t, retrievedJWT)
			receivedSubject, _ = retrievedJWT.Subject()
			return connect.NewResponse(&kas.PublicKeyResponse{}), nil
		}

		interceptorFunc := interceptor(mockNext)
		_, err := interceptorFunc(ctx, wrappedReq)

		require.NoError(t, err)
		assert.Equal(t, clientID, receivedClientID)
		assert.Equal(t, string(rawToken), receivedAccessToken)
		assert.Equal(t, "integration-user", receivedSubject)
	})

	t.Run("invalid access token header fails rehydration", func(t *testing.T) {
		req := connect.NewRequest(&kas.PublicKeyRequest{})
		req.Header().Set(canonicalIPCHeaderAccessToken, "not-a-jwt")

		wrappedReq := &mockAnyRequest{
			Request:  req,
			isClient: false,
		}

		interceptor := auth.IPCUnaryServerInterceptor()
		interceptorFunc := interceptor(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) {
			t.Fatal("next handler should not be called on invalid token")
			return nil, errors.New("unreachable")
		})

		_, err := interceptorFunc(t.Context(), wrappedReq)
		require.Error(t, err)

		var connectErr *connect.Error
		require.ErrorAs(t, err, &connectErr)
		assert.Equal(t, connect.CodeUnauthenticated, connectErr.Code())
	})
}

func TestRehydrateIPCAuthContextPreservesExistingJWK(t *testing.T) {
	testLogger := logger.CreateTestLogger()
	mockJWT, err := jwt.NewBuilder().Subject("rehydrated-user").Build()
	require.NoError(t, err)
	rawToken, err := jwt.Sign(mockJWT, jwt.WithInsecureNoSignature())
	require.NoError(t, err)
	mockJWK, err := jwk.Import([]byte("existing-jwk"))
	require.NoError(t, err)

	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(ctxAuth.AccessTokenKey, string(rawToken)))
	ctx = authcontext.ContextWithAuthNInfo(ctx, mockJWK, nil, "")

	auth := Authentication{logger: testLogger}
	rehydratedCtx, err := auth.rehydrateIPCAuthContext(ctx, "")
	require.NoError(t, err)
	require.Same(t, mockJWK, authcontext.GetJWKFromContext(rehydratedCtx, testLogger))

	retrievedJWT := authcontext.GetAccessTokenFromContext(rehydratedCtx, testLogger)
	require.NotNil(t, retrievedJWT)
	subject, _ := retrievedJWT.Subject()
	assert.Equal(t, "rehydrated-user", subject)
	assert.Equal(t, string(rawToken), ctxAuth.GetRawAccessTokenFromContext(rehydratedCtx, testLogger))
}

func TestIPCTokenHandoffIsSingleUseAndBoundToRawToken(t *testing.T) {
	handoff := &ipcTokenHandoff{}
	parsed := jwt.New()
	handoff.pending.Store("1", ipcAccessToken{raw: "first", parsed: parsed})
	assert.Nil(t, handoff.take("1", "different"))
	assert.Nil(t, handoff.take("1", "first"), "a mismatched reference must not be reusable")

	handoff.pending.Store("2", ipcAccessToken{raw: "second", parsed: parsed})
	assert.Same(t, parsed, handoff.take("2", "second"))
	assert.Nil(t, handoff.take("2", "second"))
}
