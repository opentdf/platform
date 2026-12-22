package oauth

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	legacy "github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/opentdf/platform/sdk/httputil"
	"github.com/opentdf/platform/sdk/internal/signing"
)

const defaultTokenExpirationBuffer = 10 * time.Second

const defaultSubjectTokenType = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // OAuth token type URN, not a credential

type CertExchangeInfo struct {
	HTTPClient *http.Client
	Audience   []string
}

type ClientCredentials struct {
	ClientAuth interface{} // the supported types for this are a JWK (implying jwt-bearer auth) or a string (implying client secret auth)
	ClientID   string
}

type TokenExchangeInfo struct {
	SubjectToken string
	// SubjectTokenType declares the type of SubjectToken per RFC 8693 §2.1.
	// Defaults to urn:ietf:params:oauth:token-type:access_token when empty.
	SubjectTokenType string
	Audience         []string
}

type Token struct {
	AccessToken      string        `json:"access_token"`
	TokenType        string        `json:"token_type"`
	ExpiresIn        int64         `json:"expires_in,omitempty"`
	Scope            string        `json:"scope,omitempty"`
	ExpirationBuffer time.Duration `json:"-"`
	received         time.Time
}

// Expired reports whether the token's lifetime has elapsed.
// Use `ShouldRenew()` to determine if the expiration may happen
// before `ExpirationBuffer` units of time from now.
func (t Token) Expired() bool {
	if t.ExpiresIn == 0 {
		return false
	}
	expirationTime := t.received.Add(time.Second * time.Duration(t.ExpiresIn))
	return !time.Now().Before(expirationTime)
}

// ShouldRenew reports whether the token expires within its ExpirationBuffer.
// Tokens without an expires_in value are treated as non-expiring.
func (t Token) ShouldRenew() bool {
	if t.ExpiresIn == 0 {
		return false
	}

	expirationTime := t.received.Add(time.Second * time.Duration(t.ExpiresIn))

	return !time.Now().Before(expirationTime.Add(-t.ExpirationBuffer))
}

func getAccessTokenRequest(tokenEndpoint, dpopNonce string, scopes []string, clientCredentials ClientCredentials, privateJWK *signing.Key) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, tokenEndpoint, nil) //nolint: noctx // TODO(#455): AccessToken methods should take contexts
	if err != nil {
		return nil, err
	}
	dpop, err := getDPoPAssertion(privateJWK, http.MethodPost, tokenEndpoint, dpopNonce)
	if err != nil {
		return nil, err
	}
	req.Header.Set("DPoP", dpop)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	formData := url.Values{}
	formData.Set("grant_type", "client_credentials")
	if len(scopes) > 0 {
		formData.Set("scope", strings.Join(scopes, " "))
	}

	err = setClientAuth(clientCredentials, &formData, req, tokenEndpoint)
	if err != nil {
		return nil, err
	}

	req.Body = io.NopCloser(strings.NewReader(formData.Encode()))

	return req, nil
}

func setClientAuth(cc ClientCredentials, formData *url.Values, req *http.Request, tokenEndpoint string) error {
	switch ca := cc.ClientAuth.(type) {
	case string:
		req.SetBasicAuth(cc.ClientID, ca)
	case legacy.Key, signingCredentials:
		signedToken, err := signClientAssertion(cc.ClientID, tokenEndpoint, ca)
		if err != nil {
			return fmt.Errorf("error building signed auth token to authenticate with IDP: %w", err)
		}
		formData.Set("client_id", cc.ClientID)
		formData.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		formData.Set("client_assertion", string(signedToken))
	default:
		return fmt.Errorf("unsupported type for ClientAuth: %T", ca)
	}

	return nil
}

// GetAccessToken this misses the flow where the Authorization server can tell us the next nonce to use.
// missing this flow costs us a bit in efficiency (a round trip per access token) but this is
// still correct because
func getAccessToken(client *http.Client, tokenEndpoint string, scopes []string, clientCredentials ClientCredentials, dpopPrivateKey *signing.Key) (*Token, error) {
	req, err := getAccessTokenRequest(tokenEndpoint, "", scopes, clientCredentials, dpopPrivateKey)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = httputil.SafeHTTPClient()
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error making request to IdP with dpop nonce: %w", err)
	}

	defer resp.Body.Close()

	if nonceHeader := resp.Header.Get("DPoP-Nonce"); nonceHeader != "" && resp.StatusCode == http.StatusBadRequest {
		nonceReq, err := getAccessTokenRequest(tokenEndpoint, nonceHeader, scopes, clientCredentials, dpopPrivateKey)
		if err != nil {
			return nil, err
		}
		nonceResp, err := client.Do(nonceReq)
		if err != nil {
			return nil, fmt.Errorf("error making request to IdP with dpop nonce: %w", err)
		}

		defer nonceResp.Body.Close()

		return processResponse(nonceResp)
	}

	return processResponse(resp)
}

func processResponse(resp *http.Response) (*Token, error) {
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("error reading bytes from response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("got status %d when making request to IdP: %s", resp.StatusCode, string(respBytes))
	}

	var token *Token
	if err := json.Unmarshal(respBytes, &token); err != nil {
		return nil, fmt.Errorf("error unmarshaling token from response: %w", err)
	}

	token.received = time.Now().Round(0)
	token.ExpirationBuffer = defaultTokenExpirationBuffer

	return token, nil
}

func getDPoPAssertion(key *signing.Key, method, endpoint, nonce string) (string, error) {
	return key.DPoPProof(method, endpoint, "", nonce)
}

func doTokenExchange(ctx context.Context, client *http.Client, tokenEndpoint string, scopes []string, clientCredentials ClientCredentials, tokenExchange TokenExchangeInfo, key *signing.Key) (*Token, error) {
	req, err := getTokenExchangeRequest(ctx, tokenEndpoint, "", scopes, clientCredentials, tokenExchange, key)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = httputil.SafeHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error making request to IdP for token exchange: %w", err)
	}
	defer resp.Body.Close()

	if nonceHeader := resp.Header.Get("DPoP-Nonce"); nonceHeader != "" && resp.StatusCode == http.StatusBadRequest {
		nonceReq, err := getTokenExchangeRequest(ctx, tokenEndpoint, nonceHeader, scopes, clientCredentials, tokenExchange, key)
		if err != nil {
			return nil, err
		}
		nonceResp, err := client.Do(nonceReq)
		if err != nil {
			return nil, fmt.Errorf("error making request to IdP with dpop nonce: %w", err)
		}

		defer nonceResp.Body.Close()

		return processResponse(nonceResp)
	}

	return processResponse(resp)
}

func getTokenExchangeRequest(ctx context.Context, tokenEndpoint, dpopNonce string, scopes []string, clientCredentials ClientCredentials, tokenExchange TokenExchangeInfo, privateJWK *signing.Key) (*http.Request, error) {
	if tokenExchange.SubjectToken == "" {
		return nil, errors.New("subject_token is required for token exchange")
	}
	subjectTokenType := tokenExchange.SubjectTokenType
	if subjectTokenType == "" {
		subjectTokenType = defaultSubjectTokenType
	}
	data := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {tokenExchange.SubjectToken},
		"subject_token_type":   {subjectTokenType},
		"requested_token_type": {defaultSubjectTokenType},
	}

	for _, a := range tokenExchange.Audience {
		data.Add("audience", a)
	}

	if len(scopes) > 0 {
		data.Set("scope", strings.Join(scopes, " "))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("error getting HTTP request: %w", err)
	}
	dpop, err := getDPoPAssertion(privateJWK, http.MethodPost, tokenEndpoint, dpopNonce)
	if err != nil {
		return nil, err
	}
	req.Header.Set("DPoP", dpop)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	err = setClientAuth(clientCredentials, &data, req, tokenEndpoint)
	if err != nil {
		return nil, err
	}

	req.Body = io.NopCloser(strings.NewReader(data.Encode()))

	return req, nil
}

func doCertExchange(ctx context.Context, tokenEndpoint string, exchangeInfo CertExchangeInfo, clientCredentials ClientCredentials, key *signing.Key) (*Token, error) {
	req, err := getCertExchangeRequest(ctx, tokenEndpoint, clientCredentials, exchangeInfo, key)
	if err != nil {
		return nil, err
	}

	client := exchangeInfo.HTTPClient
	if client == nil {
		client = httputil.SafeHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error making request to IdP for certificate exchange: %w", err)
	}
	defer resp.Body.Close()

	return processResponse(resp)
}

func getCertExchangeRequest(ctx context.Context, tokenEndpoint string, clientCredentials ClientCredentials, exchangeInfo CertExchangeInfo, key *signing.Key) (*http.Request, error) {
	data := url.Values{"grant_type": {"password"}, "username": {""}, "password": {""}}

	for _, a := range exchangeInfo.Audience {
		data.Add("audience", a)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, nil)
	if err != nil {
		return nil, err
	}

	dpop, err := getDPoPAssertion(key, http.MethodPost, tokenEndpoint, "")
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", dpop)
	if err = setClientAuth(clientCredentials, &data, req, tokenEndpoint); err != nil {
		return nil, err
	}

	req.Body = io.NopCloser(strings.NewReader(data.Encode()))

	return req, nil
}

// NewClientSecretCredentials configures OAuth client-secret authentication.
func NewClientSecretCredentials(clientID, secret string) ClientCredentials {
	return ClientCredentials{ClientID: clientID, ClientAuth: secret}
}

type signingCredentials struct {
	key   *signing.Key
	keyID string
}

// NewSigningCredentials configures private_key_jwt using a standard Go signer.
// keyID identifies the public key registered with the identity provider.
func NewSigningCredentials(clientID string, signer crypto.Signer, algorithm, keyID string) (ClientCredentials, error) {
	key, err := signing.New(signer, algorithm)
	if err != nil {
		return ClientCredentials{}, err
	}
	return ClientCredentials{ClientID: clientID, ClientAuth: signingCredentials{key, keyID}}, nil
}

func signClientAssertion(clientID, endpoint string, credentials any) ([]byte, error) {
	const assertionLifetime = 5 * time.Minute
	now := time.Now()
	tok, err := jwt.NewBuilder().Issuer(clientID).Subject(clientID).Audience([]string{endpoint}).IssuedAt(now).Expiration(now.Add(assertionLifetime)).JwtID(uuid.NewString()).Build()
	if err != nil {
		return nil, err
	}
	headers := jws.NewHeaders()
	switch c := credentials.(type) {
	case signingCredentials:
		if c.keyID != "" {
			if err := headers.Set(jws.KeyIDKey, c.keyID); err != nil {
				return nil, err
			}
		}
		return c.key.Sign(tok, headers)
	case legacy.Key:
		// Client authentication historically accepts all jwx key types, including
		// symmetric client_secret_jwt keys. Preserve that contract independently of
		// the asymmetric DPoP signer restrictions.
		data, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		key, err := jwk.ParseKey(data)
		if err != nil {
			return nil, err
		}
		alg, ok := key.Algorithm()
		if !ok {
			alg = jwa.RS256()
		}
		if kid, hasID := key.KeyID(); hasID && kid != "" {
			if err := headers.Set(jws.KeyIDKey, kid); err != nil {
				return nil, err
			}
		}
		return jwt.Sign(tok, jwt.WithKey(alg, key, jws.WithProtectedHeaders(headers)))
	default:
		return nil, fmt.Errorf("unsupported client signing credentials %T", credentials)
	}
}

// GetAccessToken retains the jwx v2 key contract. New callers can use GetAccessTokenWithSigner.
func GetAccessToken(client *http.Client, endpoint string, scopes []string, credentials ClientCredentials, key legacy.Key) (*Token, error) {
	k, err := signing.FromLegacy(key)
	if err != nil {
		return nil, err
	}
	return getAccessToken(client, endpoint, scopes, credentials, k)
}

// GetAccessTokenWithSigner acquires a token bound to signer without a JOSE library type.
func GetAccessTokenWithSigner(client *http.Client, endpoint string, scopes []string, credentials ClientCredentials, signer crypto.Signer, algorithm string) (*Token, error) {
	k, err := signing.New(signer, algorithm)
	if err != nil {
		return nil, err
	}
	return getAccessToken(client, endpoint, scopes, credentials, k)
}

// DoTokenExchange retains the jwx v2 key contract.
func DoTokenExchange(ctx context.Context, client *http.Client, endpoint string, scopes []string, credentials ClientCredentials, exchange TokenExchangeInfo, key legacy.Key) (*Token, error) {
	k, err := signing.FromLegacy(key)
	if err != nil {
		return nil, err
	}
	return doTokenExchange(ctx, client, endpoint, scopes, credentials, exchange, k)
}

// DoTokenExchangeWithSigner exchanges a token using a standard Go signer.
func DoTokenExchangeWithSigner(ctx context.Context, client *http.Client, endpoint string, scopes []string, credentials ClientCredentials, exchange TokenExchangeInfo, signer crypto.Signer, algorithm string) (*Token, error) {
	k, err := signing.New(signer, algorithm)
	if err != nil {
		return nil, err
	}
	return doTokenExchange(ctx, client, endpoint, scopes, credentials, exchange, k)
}

// DoCertExchange retains the jwx v2 key contract.
func DoCertExchange(ctx context.Context, endpoint string, exchange CertExchangeInfo, credentials ClientCredentials, key legacy.Key) (*Token, error) {
	k, err := signing.FromLegacy(key)
	if err != nil {
		return nil, err
	}
	return doCertExchange(ctx, endpoint, exchange, credentials, k)
}

// DoCertExchangeWithSigner exchanges a certificate using a standard Go signer.
func DoCertExchangeWithSigner(ctx context.Context, endpoint string, exchange CertExchangeInfo, credentials ClientCredentials, signer crypto.Signer, algorithm string) (*Token, error) {
	k, err := signing.New(signer, algorithm)
	if err != nil {
		return nil, err
	}
	return doCertExchange(ctx, endpoint, exchange, credentials, k)
}
