package auth

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/sdk/httputil"
	"github.com/opentdf/platform/sdk/internal/signing"
)

const (
	JTILength = 14
)

type TokenAddingInterceptor struct {
	tokenSource AccessTokenSource
	httpClient  *http.Client
}

// Deprecated: NewTokenAddingInterceptor is deprecated, use NewTokenAddingInterceptorWithClient instead. A http client
// can be constructed using httputil.SafeHTTPClientWithTLSConfig, but should be reused as much as possible.
func NewTokenAddingInterceptor(t AccessTokenSource, c *tls.Config) TokenAddingInterceptor {
	return NewTokenAddingInterceptorWithClient(t, httputil.SafeHTTPClientWithTLSConfig(c))
}

func NewTokenAddingInterceptorWithClient(t AccessTokenSource, c *http.Client) TokenAddingInterceptor {
	if c == nil {
		c = httputil.SafeHTTPClient()
	}
	return TokenAddingInterceptor{
		tokenSource: t,
		httpClient:  c,
	}
}

func (i TokenAddingInterceptor) AddCredentialsConnect() connect.UnaryInterceptorFunc {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(
			ctx context.Context,
			req connect.AnyRequest,
		) (connect.AnyResponse, error) {
			credential := AccessTokenCredential{Type: TokenTypeDPoP}
			var err error
			if credentialSource, ok := i.tokenSource.(AccessTokenCredentialSource); ok {
				credential, err = credentialSource.AccessTokenCredential(ctx, i.httpClient)
			} else {
				credential.Token, err = i.tokenSource.AccessToken(ctx, i.httpClient)
			}
			if err != nil {
				slog.ErrorContext(ctx, "error getting access token", slog.Any("error", err))
				return nil, connect.NewError(connect.CodeUnauthenticated, err)
			}

			if credential.Type != TokenTypeDPoP {
				req.Header().Set("Authorization", fmt.Sprintf("Bearer %s", credential.Token))
				return next(ctx, req)
			}

			// Add Authorization header
			req.Header().Set("Authorization", fmt.Sprintf("DPoP %s", credential.Token))

			// Add DPoP header if possible
			slog.DebugContext(
				ctx, "preparing dpop for connect request",
				slog.String("procedure", req.Spec().Procedure),
				slog.String("dpop_htm", http.MethodPost),
				slog.Any("stream_type", req.Spec().StreamType),
			)
			dpopTok, err := i.GetDPoPToken(req.Spec().Procedure, http.MethodPost, string(credential.Token))
			if err == nil {
				req.Header().Set("DPoP", dpopTok)
			} else {
				// since we don't have a setting about whether DPoP is in use on the client and this request _could_ succeed if
				// they are talking to a server where DPoP is not required we will just let this through. this method is extremely
				// unlikely to fail so hopefully this isn't confusing
				slog.ErrorContext(ctx, "error getting DPoP token for outgoing request. Request will not have DPoP token", slog.Any("error", err))
			}

			// Proceed with the RPC
			return next(ctx, req)
		}
	})
}

func (i TokenAddingInterceptor) GetDPoPToken(path, method, accessToken string) (string, error) {
	if source, ok := i.tokenSource.(interface {
		DPoPProof(string, string, string, string) (string, error)
	}); ok {
		return source.DPoPProof(method, path, accessToken, "")
	}
	tok, err := i.tokenSource.MakeToken(func(key jwk.Key) ([]byte, error) {
		resolved, err := signing.FromLegacy(key)
		if err != nil {
			return nil, err
		}
		proof, err := resolved.DPoPProof(method, path, accessToken, "")
		return []byte(proof), err
	})
	if err != nil {
		return "", fmt.Errorf("error creating DPoP token in interceptor: %w", err)
	}
	return string(tok), nil
}
