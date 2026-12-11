package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/sdk/httputil"
)

const defaultTokenExpirationBuffer = 10 * time.Second

const defaultSubjectTokenType = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // OAuth token type URN, not a credential

type CertExchangeInfo struct {
	HTTPClient *http.Client
	Audience   []string
}

// ClientAuthMethod selects how client_id and client_secret are sent to the
// OAuth2 token endpoint. Defaults to ClientAuthMethodBasic (client_secret_basic).
type ClientAuthMethod string

const (
	// ClientAuthMethodBasic sends client credentials via HTTP Basic Auth (RFC 6749 §2.3.1).
	ClientAuthMethodBasic ClientAuthMethod = "client_secret_basic"
	// ClientAuthMethodPost sends client_id and client_secret in the form body (RFC 6749 §2.3.1).
	ClientAuthMethodPost ClientAuthMethod = "client_secret_post"
)

// ErrUnsupportedClientAuthMethod is returned when a ClientAuthMethod value is not recognized.
var ErrUnsupportedClientAuthMethod = errors.New("unsupported client auth method")

type ClientCredentials struct {
	ClientAuth interface{}      // the supported types for this are a JWK (implying jwt-bearer auth) or a string (implying client secret auth)
	ClientID   string           // OAuth2 client identifier
	AuthMethod ClientAuthMethod // optional; defaults to ClientAuthMethodBasic when ClientAuth is a string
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

func getAccessTokenRequest(tokenEndpoint, dpopNonce string, scopes []string, clientCredentials ClientCredentials, privateJWK *jwk.Key) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, tokenEndpoint, nil) //nolint: noctx // TODO(#455): AccessToken methods should take contexts
	if err != nil {
		return nil, err
	}
	if privateJWK != nil && *privateJWK != nil {
		dpop, err := getDPoPAssertion(*privateJWK, http.MethodPost, tokenEndpoint, dpopNonce)
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", dpop)
	}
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
		switch cc.AuthMethod {
		case "", ClientAuthMethodBasic:
			req.SetBasicAuth(cc.ClientID, ca)
		case ClientAuthMethodPost:
			formData.Set("client_id", cc.ClientID)
			formData.Set("client_secret", ca)
		default:
			return fmt.Errorf("%w: %q", ErrUnsupportedClientAuthMethod, cc.AuthMethod)
		}
	case jwk.Key:
		signedToken, err := getSignedToken(cc.ClientID, tokenEndpoint, ca)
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

func getSignedToken(clientID, tokenEndpoint string, key jwk.Key) ([]byte, error) {
	const tokenExpiration = 5 * time.Minute

	now := time.Now()
	tok, err := jwt.NewBuilder().
		Issuer(clientID).
		Subject(clientID).
		Audience([]string{tokenEndpoint}).
		IssuedAt(now).
		Expiration(now.Add(tokenExpiration)).
		JwtID(uuid.NewString()).
		Build()
	if err != nil {
		slog.Error("failed to build assertion payload", slog.Any("error", err))
		return nil, err
	}
	headers := jws.NewHeaders()

	if key.KeyID() != "" {
		err = headers.Set("kid", key.KeyID())
		if err != nil {
			return nil, fmt.Errorf("jws field invalid [kid]: %w", err)
		}
	}

	alg := key.Algorithm()
	if alg == nil {
		slog.Warn("using RS256 as the IDP key algorithm wasn't specified. To use another algorithm set the algorithm on the key")
		alg = jwa.RS256
	}

	return jwt.Sign(tok, jwt.WithKey(alg, key, jws.WithProtectedHeaders(headers)))
}

// GetAccessToken this misses the flow where the Authorization server can tell us the next nonce to use.
// missing this flow costs us a bit in efficiency (a round trip per access token) but this is
// still correct because
func GetAccessToken(client *http.Client, tokenEndpoint string, scopes []string, clientCredentials ClientCredentials, dpopPrivateKey jwk.Key) (*Token, error) {
	req, err := getAccessTokenRequest(tokenEndpoint, "", scopes, clientCredentials, &dpopPrivateKey)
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

	if nonceHeader := resp.Header.Get("DPoP-Nonce"); dpopPrivateKey != nil && nonceHeader != "" && resp.StatusCode == http.StatusBadRequest {
		nonceReq, err := getAccessTokenRequest(tokenEndpoint, nonceHeader, scopes, clientCredentials, &dpopPrivateKey)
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

func getDPoPAssertion(dpopJWK jwk.Key, method string, endpoint string, nonce string) (string, error) {
	publicKey, err := jwk.PublicKeyOf(dpopJWK)
	const expirationTime = 5 * time.Minute

	if err != nil {
		panic(err)
	}

	slog.Debug(
		"building dpop assertion",
		slog.String("htm", method),
		slog.String("htu", endpoint),
		slog.Bool("with_nonce", nonce != ""),
	)
	tokenBuilder := jwt.NewBuilder().
		Claim("jti", uuid.NewString()).
		Claim("htm", method).
		Claim("htu", endpoint).
		Claim("iat", time.Now().Unix()).
		Claim("exp", time.Now().Add(expirationTime).Unix())

	if nonce != "" {
		tokenBuilder.Claim("nonce", nonce)
	}

	token, err := tokenBuilder.Build()
	if err != nil {
		return "", err
	}

	// Protected headers
	headers := jws.NewHeaders()
	err = headers.Set("jwk", publicKey)
	if err != nil {
		return "", fmt.Errorf("jws field invalid [jwk]: %w", err)
	}

	err = headers.Set("typ", "dpop+jwt")
	if err != nil {
		return "", fmt.Errorf("jws field invalid [typ]: %w", err)
	}

	var alg jwa.SignatureAlgorithm
	if err := alg.Accept(dpopJWK.Algorithm()); err != nil {
		return "", fmt.Errorf("error reading signature algorithm from JWK %s: %w", dpopJWK.Algorithm(), err)
	}

	opts := jwt.WithKey(alg, dpopJWK, jws.WithProtectedHeaders(headers))

	proof, err := jwt.Sign(token, opts)
	if err != nil {
		return "", fmt.Errorf("error signing DPoP JWT: %w", err)
	}

	return string(proof), nil
}

func DoTokenExchange(ctx context.Context, client *http.Client, tokenEndpoint string, scopes []string, clientCredentials ClientCredentials, tokenExchange TokenExchangeInfo, key jwk.Key) (*Token, error) {
	req, err := getTokenExchangeRequest(ctx, tokenEndpoint, "", scopes, clientCredentials, tokenExchange, &key)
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

	if nonceHeader := resp.Header.Get("DPoP-Nonce"); key != nil && nonceHeader != "" && resp.StatusCode == http.StatusBadRequest {
		nonceReq, err := getTokenExchangeRequest(ctx, tokenEndpoint, nonceHeader, scopes, clientCredentials, tokenExchange, &key)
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

func getTokenExchangeRequest(ctx context.Context, tokenEndpoint, dpopNonce string, scopes []string, clientCredentials ClientCredentials, tokenExchange TokenExchangeInfo, privateJWK *jwk.Key) (*http.Request, error) {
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
	if privateJWK != nil && *privateJWK != nil {
		dpop, err := getDPoPAssertion(*privateJWK, http.MethodPost, tokenEndpoint, dpopNonce)
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", dpop)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	err = setClientAuth(clientCredentials, &data, req, tokenEndpoint)
	if err != nil {
		return nil, err
	}

	req.Body = io.NopCloser(strings.NewReader(data.Encode()))

	return req, nil
}

func DoCertExchange(ctx context.Context, tokenEndpoint string, exchangeInfo CertExchangeInfo, clientCredentials ClientCredentials, key jwk.Key) (*Token, error) {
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

func getCertExchangeRequest(ctx context.Context, tokenEndpoint string, clientCredentials ClientCredentials, exchangeInfo CertExchangeInfo, key jwk.Key) (*http.Request, error) {
	data := url.Values{"grant_type": {"password"}, "username": {""}, "password": {""}}

	for _, a := range exchangeInfo.Audience {
		data.Add("audience", a)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if key != nil {
		dpop, err := getDPoPAssertion(key, http.MethodPost, tokenEndpoint, "")
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", dpop)
	}
	if err = setClientAuth(clientCredentials, &data, req, tokenEndpoint); err != nil {
		return nil, err
	}

	req.Body = io.NopCloser(strings.NewReader(data.Encode()))

	return req, nil
}
