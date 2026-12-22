package sdk

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	legacy "github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/sdk/auth"
	"github.com/opentdf/platform/sdk/auth/oauth"
	"github.com/opentdf/platform/sdk/internal/signing"
)

const (
	dpopKeySize = 2048
)

func getNewDPoPKey(dpopKeyPair *ocrypto.RsaKeyPair) (string, *signing.Key, *ocrypto.AsymDecryption, error) { //nolint:ireturn // this is only internal
	dpopPrivateKeyPEM, err := dpopKeyPair.PrivateKeyInPemFormat()
	if err != nil {
		return "", nil, nil, fmt.Errorf("error getting dpop of key: %w", err)
	}
	dpopPublicKeyPEM, err := dpopKeyPair.PublicKeyInPemFormat()
	if err != nil {
		return "", nil, nil, fmt.Errorf("error getting dpop public key: %w", err)
	}

	dpopKey, err := jwk.ParseKey([]byte(dpopPrivateKeyPEM), jwk.WithPEM(true))
	if err != nil {
		return "", nil, nil, fmt.Errorf("error creating JWK: %w", err)
	}
	err = dpopKey.Set("alg", jwa.RS256())
	if err != nil {
		return "", nil, nil, fmt.Errorf("error setting the key algorithm: %w", err)
	}

	decryptor, err := ocrypto.FromPrivatePEM(dpopPrivateKeyPEM)
	if err != nil {
		return "", nil, nil, fmt.Errorf("error creating asymmetric decryptor: %w", err)
	}
	asymDecryption, ok := decryptor.(ocrypto.AsymDecryption)
	if !ok {
		return "", nil, nil, fmt.Errorf("DPoP key is not an RSA private key: %T", decryptor)
	}

	resolved, err := signing.FromJWK(dpopKey)
	if err != nil {
		return "", nil, nil, err
	}
	return dpopPublicKeyPEM, resolved, &asymDecryption, nil
}

// IDPAccessTokenSource credentials that allow us to connect to an IDP and obtain an access token that is bound
// to a DPoP key
type IDPAccessTokenSource struct {
	credentials           oauth.ClientCredentials
	idpTokenEndpoint      url.URL
	token                 *oauth.Token
	scopes                []string
	dpopKey               *signing.Key
	asymDecryption        ocrypto.AsymDecryption
	dpopPEM               string
	tokenMutex            *sync.Mutex
	tokenExpirationBuffer time.Duration
}

func NewIDPAccessTokenSource(
	credentials oauth.ClientCredentials,
	idpTokenEndpoint string,
	scopes []string,
	key *ocrypto.RsaKeyPair,
) (*IDPAccessTokenSource, error) {
	endpoint, err := url.Parse(idpTokenEndpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid url [%s]: %w", idpTokenEndpoint, err)
	}

	dpopPublicKeyPEM, dpopKey, asymDecryption, err := getNewDPoPKey(key)
	if err != nil {
		return nil, err
	}

	tokenSource := IDPAccessTokenSource{
		// logger:           log,
		credentials:           credentials,
		idpTokenEndpoint:      *endpoint,
		token:                 nil,
		scopes:                scopes,
		asymDecryption:        *asymDecryption,
		dpopKey:               dpopKey,
		dpopPEM:               dpopPublicKeyPEM,
		tokenMutex:            &sync.Mutex{},
		tokenExpirationBuffer: defaultTokenExpirationBuffer,
	}

	return &tokenSource, nil
}

// AccessToken use a pointer receiver so that the token state is shared
func (t *IDPAccessTokenSource) AccessToken(ctx context.Context, client *http.Client) (auth.AccessToken, error) {
	credential, err := t.AccessTokenCredential(ctx, client)
	return credential.Token, err
}

// AccessTokenCredential returns the cached access token and its DPoP status atomically.
func (t *IDPAccessTokenSource) AccessTokenCredential(_ context.Context, client *http.Client) (auth.AccessTokenCredential, error) {
	t.tokenMutex.Lock()
	defer t.tokenMutex.Unlock()

	if t.token == nil || t.token.ShouldRenew() {
		tok, err := oauth.GetAccessTokenWithSigner(client, t.idpTokenEndpoint.String(), t.scopes, t.credentials, t.dpopKey.Signer, t.dpopKey.Algorithm.String())
		if err != nil {
			return auth.AccessTokenCredential{}, fmt.Errorf("error getting access token: %w", err)
		}
		tok.ExpirationBuffer = t.tokenExpirationBuffer
		t.token = tok
	}

	return auth.AccessTokenCredential{
		Token: auth.AccessToken(t.token.AccessToken),
		Type:  auth.TokenTypeFromOAuthTokenType(t.token.TokenType),
	}, nil
}

func (t *IDPAccessTokenSource) MakeToken(tokenMaker func(legacy.Key) ([]byte, error)) ([]byte, error) {
	key, err := t.dpopKey.LegacyKey()
	if err != nil {
		return nil, err
	}
	return tokenMaker(key)
}

// newIDPAccessTokenSourceFromJWK creates an IDPAccessTokenSource using a pre-built JWK key.
func newIDPAccessTokenSourceFromJWK(
	credentials oauth.ClientCredentials,
	idpTokenEndpoint string,
	scopes []string,
	key *signing.Key,
	buffer time.Duration,
) (*IDPAccessTokenSource, error) {
	endpoint, err := url.Parse(idpTokenEndpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid url [%s]: %w", idpTokenEndpoint, err)
	}
	return &IDPAccessTokenSource{
		credentials:           credentials,
		idpTokenEndpoint:      *endpoint,
		scopes:                scopes,
		dpopKey:               key,
		tokenMutex:            &sync.Mutex{},
		tokenExpirationBuffer: buffer,
	}, nil
}

// DPoPProof signs a request proof using the key bound to this token source.
func (t *IDPAccessTokenSource) DPoPProof(method, target, token, nonce string) (string, error) {
	return t.dpopKey.DPoPProof(method, target, token, nonce)
}

// SignRequest signs a KAS request using the key bound to this token source.
func (t *IDPAccessTokenSource) SignRequest(body []byte) ([]byte, error) {
	return t.dpopKey.SignRequest(body)
}
