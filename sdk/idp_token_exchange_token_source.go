package sdk

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	legacy "github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/sdk/auth"
	"github.com/opentdf/platform/sdk/auth/oauth"
	"github.com/opentdf/platform/sdk/internal/signing"
)

type IDPTokenExchangeTokenSource struct {
	IDPAccessTokenSource
	oauth.TokenExchangeInfo
	logger *slog.Logger
}

func NewIDPTokenExchangeTokenSource(logger *slog.Logger, exchangeInfo oauth.TokenExchangeInfo, credentials oauth.ClientCredentials, idpTokenEndpoint string, scopes []string, key *ocrypto.RsaKeyPair) (*IDPTokenExchangeTokenSource, error) {
	idpSource, err := NewIDPAccessTokenSource(credentials, idpTokenEndpoint, scopes, key)
	if err != nil {
		return nil, err
	}

	exchangeSource := IDPTokenExchangeTokenSource{
		logger:               logger,
		IDPAccessTokenSource: *idpSource,
		TokenExchangeInfo:    exchangeInfo,
	}

	return &exchangeSource, nil
}

func (i *IDPTokenExchangeTokenSource) AccessToken(ctx context.Context, client *http.Client) (auth.AccessToken, error) {
	credential, err := i.AccessTokenCredential(ctx, client)
	return credential.Token, err
}

// AccessTokenCredential returns the cached exchanged token and its DPoP status atomically.
func (i *IDPTokenExchangeTokenSource) AccessTokenCredential(ctx context.Context, client *http.Client) (auth.AccessTokenCredential, error) {
	i.tokenMutex.Lock()
	defer i.tokenMutex.Unlock()

	if i.token == nil || i.token.ShouldRenew() {
		tok, err := oauth.DoTokenExchangeWithSigner(ctx, client, i.idpTokenEndpoint.String(), i.scopes, i.credentials, i.TokenExchangeInfo, i.dpopKey.Signer, i.dpopKey.Algorithm.String())
		if err != nil {
			return auth.AccessTokenCredential{}, err
		}

		tok.ExpirationBuffer = i.tokenExpirationBuffer
		i.token = tok
	}

	return auth.AccessTokenCredential{
		Token: auth.AccessToken(i.token.AccessToken),
		Type:  auth.TokenTypeFromOAuthTokenType(i.token.TokenType),
	}, nil
}

func (i *IDPTokenExchangeTokenSource) MakeToken(keyMaker func(legacy.Key) ([]byte, error)) ([]byte, error) {
	return i.IDPAccessTokenSource.MakeToken(keyMaker)
}

// newIDPTokenExchangeTokenSourceFromJWK creates an IDPTokenExchangeTokenSource using a pre-built JWK key.
func newIDPTokenExchangeTokenSourceFromJWK(
	logger *slog.Logger,
	exchangeInfo oauth.TokenExchangeInfo,
	credentials oauth.ClientCredentials,
	idpTokenEndpoint string,
	scopes []string,
	key *signing.Key,
	buffer time.Duration,
) (*IDPTokenExchangeTokenSource, error) {
	idpSource, err := newIDPAccessTokenSourceFromJWK(credentials, idpTokenEndpoint, scopes, key, buffer)
	if err != nil {
		return nil, err
	}
	return &IDPTokenExchangeTokenSource{
		logger:               logger,
		IDPAccessTokenSource: *idpSource,
		TokenExchangeInfo:    exchangeInfo,
	}, nil
}
