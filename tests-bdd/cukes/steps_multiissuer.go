package cukes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"text/template"
	"time"

	"connectrpc.com/connect"
	"github.com/cucumber/godog"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/namespaces/namespacesconnect"
)

//nolint:gosec // scenario object keys and fixed test claim values, not credentials
const (
	tokenIssuersKey      = "multi_issuer_token_issuers"
	issuedAccessTokenKey = "multi_issuer_access_token"
	issuedTokenLifetime  = 5 * time.Minute
	issuedTokenClientID  = "bdd-offline-client"
	issuedTokenSubject   = "bdd-offline-subject"
	bearerRequestTimeout = 30 * time.Second
)

// tokenIssuer is a test-only token issuer backed by an in-process EC P-256 key.
// Trusted issuers are written into the platform config as pinned-JWKS issuers;
// untrusted issuers only exist on the test side so tokens can be minted with
// an issuer or key the platform does not know about.
type tokenIssuer struct {
	issuer       string
	trusted      bool
	allowedRoles []string
	privateKey   jwk.Key
	publicJWKS   jwk.Set
}

type MultiIssuerStepDefinitions struct {
	PlatformSteps *LocalPlatformStepDefinitions
}

func newTokenIssuer(issuer string, trusted bool, allowedRoles []string) (*tokenIssuer, error) {
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	privateKey, err := jwk.FromRaw(raw)
	if err != nil {
		return nil, fmt.Errorf("wrap signing key: %w", err)
	}
	kid := "bdd-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := privateKey.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, err
	}
	if err := privateKey.Set(jwk.AlgorithmKey, jwa.ES256); err != nil {
		return nil, err
	}
	publicKey, err := jwk.PublicKeyOf(privateKey)
	if err != nil {
		return nil, fmt.Errorf("derive public key: %w", err)
	}
	if err := publicKey.Set(jwk.KeyUsageKey, jwk.ForSignature); err != nil {
		return nil, err
	}
	set := jwk.NewSet()
	if err := set.AddKey(publicKey); err != nil {
		return nil, err
	}
	return &tokenIssuer{
		issuer:       issuer,
		trusted:      trusted,
		allowedRoles: allowedRoles,
		privateKey:   privateKey,
		publicJWKS:   set,
	}, nil
}

// platformConfig renders the server.auth.issuers entry for a trusted issuer.
// Audiences are intentionally left unset so the entry inherits
// server.auth.audience.
func (t *tokenIssuer) platformConfig() (map[string]any, error) {
	jwksJSON, err := json.Marshal(t.publicJWKS)
	if err != nil {
		return nil, fmt.Errorf("marshal pinned JWKS: %w", err)
	}
	allowedRoles := t.allowedRoles
	if allowedRoles == nil {
		allowedRoles = []string{}
	}
	return map[string]any{
		"issuer": t.issuer,
		"jwks": map[string]any{
			"pinned_keys_json": string(jwksJSON),
		},
		"allowed_algs": []string{jwa.ES256.String()},
		"authorization": map[string]any{
			"allowed_roles": allowedRoles,
			"trust_subject": false,
		},
	}, nil
}

// mintAccessToken creates a signed access token claiming iss, carrying the
// given realm roles, signed with signer's private key.
func mintAccessToken(iss, audience string, roles []string, signer *tokenIssuer) (string, error) {
	now := time.Now()
	if roles == nil {
		roles = []string{}
	}
	tok, err := jwt.NewBuilder().
		Issuer(iss).
		Audience([]string{audience}).
		Subject(issuedTokenSubject).
		IssuedAt(now).
		NotBefore(now).
		Expiration(now.Add(issuedTokenLifetime)).
		Claim("azp", issuedTokenClientID).
		Claim("realm_access", map[string]any{"roles": roles}).
		Build()
	if err != nil {
		return "", fmt.Errorf("build access token: %w", err)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, signer.privateKey))
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}
	return string(signed), nil
}

func getTokenIssuers(sc *PlatformScenarioContext) map[string]*tokenIssuer {
	obj := sc.GetObject(tokenIssuersKey)
	if issuers, ok := obj.(map[string]*tokenIssuer); ok {
		return issuers
	}
	issuers := map[string]*tokenIssuer{}
	sc.RecordObject(tokenIssuersKey, issuers)
	return issuers
}

func getTokenIssuer(sc *PlatformScenarioContext, issuer string) (*tokenIssuer, error) {
	t, ok := getTokenIssuers(sc)[issuer]
	if !ok {
		return nil, fmt.Errorf("unknown token issuer %q; declare it with a 'token issuer' step first", issuer)
	}
	return t, nil
}

func (s *MultiIssuerStepDefinitions) addTokenIssuer(ctx context.Context, issuer string, trusted bool, roles string) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	issuers := getTokenIssuers(scenarioContext)
	if _, exists := issuers[issuer]; exists {
		return ctx, fmt.Errorf("token issuer %q already declared", issuer)
	}
	t, err := newTokenIssuer(issuer, trusted, splitAndTrim(roles, ","))
	if err != nil {
		return ctx, err
	}
	issuers[issuer] = t
	return ctx, nil
}

func (s *MultiIssuerStepDefinitions) aTrustedTokenIssuer(ctx context.Context, issuer, roles string) (context.Context, error) {
	return s.addTokenIssuer(ctx, issuer, true, roles)
}

func (s *MultiIssuerStepDefinitions) anUntrustedTokenIssuer(ctx context.Context, issuer string) (context.Context, error) {
	return s.addTokenIssuer(ctx, issuer, false, "")
}

// trustedIssuerConfigs returns the server.auth.issuers entries for all trusted
// issuers declared in the scenario.
func trustedIssuerConfigs(sc *PlatformScenarioContext) ([]map[string]any, error) {
	var configs []map[string]any
	for _, t := range getTokenIssuers(sc) {
		if !t.trusted {
			continue
		}
		cfg, err := t.platformConfig()
		if err != nil {
			return nil, err
		}
		configs = append(configs, cfg)
	}
	return configs, nil
}

func (s *MultiIssuerStepDefinitions) anEmptyLocalPlatformTrustingTheTokenIssuers(ctx context.Context) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	configs, err := trustedIssuerConfigs(scenarioContext)
	if err != nil {
		return ctx, err
	}
	if len(configs) == 0 {
		return ctx, errors.New("no trusted token issuers declared; use 'a trusted token issuer' step first")
	}
	kt := template.Must(template.New("kc").Parse(keycloakBaseTemplate))
	return s.PlatformSteps.commonLocalPlatform(ctx, &platformStartOptions{
		kcProvisionPath: kt,
		authIssuers:     configs,
	})
}

// platformAudience matches server.auth.audience rendered by the platform templates.
func platformAudience(sc *PlatformScenarioContext) (string, error) {
	localPlatformGlue, ok := (*sc.TestSuiteContext.PlatformGlue).(*LocalDevPlatformGlue)
	if !ok {
		return "", errors.New("failed to load local platform glue")
	}
	hostPort := net.JoinHostPort(localPlatformGlue.Options.Hostname, strconv.Itoa(sc.ScenarioOptions.PlatformPort))
	return "http://" + hostPort, nil
}

func (s *MultiIssuerStepDefinitions) anAccessTokenSignedBy(ctx context.Context, issuer, roles, signerIssuer string) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	signer, err := getTokenIssuer(scenarioContext, signerIssuer)
	if err != nil {
		return ctx, err
	}
	audience, err := platformAudience(scenarioContext)
	if err != nil {
		return ctx, err
	}
	token, err := mintAccessToken(issuer, audience, splitAndTrim(roles, ","), signer)
	if err != nil {
		return ctx, err
	}
	scenarioContext.RecordObject(issuedAccessTokenKey, token)
	return ctx, nil
}

func (s *MultiIssuerStepDefinitions) anAccessToken(ctx context.Context, issuer, roles string) (context.Context, error) {
	return s.anAccessTokenSignedBy(ctx, issuer, roles, issuer)
}

func bearerNamespaceClient(sc *PlatformScenarioContext) (namespacesconnect.NamespaceServiceClient, string, error) {
	token, ok := sc.GetObject(issuedAccessTokenKey).(string)
	if !ok || token == "" {
		return nil, "", errors.New("no access token minted; use an 'access token from issuer' step first")
	}
	client := namespacesconnect.NewNamespaceServiceClient(
		&http.Client{Timeout: bearerRequestTimeout},
		sc.ScenarioOptions.PlatformEndpoint,
	)
	return client, "Bearer " + token, nil
}

func (s *MultiIssuerStepDefinitions) iListNamespacesWithTheAccessToken(ctx context.Context) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	scenarioContext.ClearError()
	client, authorization, err := bearerNamespaceClient(scenarioContext)
	if err != nil {
		return ctx, err
	}
	req := connect.NewRequest(&namespaces.ListNamespacesRequest{})
	req.Header().Set("Authorization", authorization)
	_, err = client.ListNamespaces(ctx, req)
	scenarioContext.SetError(err)
	return ctx, nil
}

func (s *MultiIssuerStepDefinitions) iCreateANamespaceWithTheAccessToken(ctx context.Context, name string) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	scenarioContext.ClearError()
	client, authorization, err := bearerNamespaceClient(scenarioContext)
	if err != nil {
		return ctx, err
	}
	req := connect.NewRequest(&namespaces.CreateNamespaceRequest{Name: name})
	req.Header().Set("Authorization", authorization)
	_, err = client.CreateNamespace(ctx, req)
	scenarioContext.SetError(err)
	return ctx, nil
}

func (s *MultiIssuerStepDefinitions) theResponseShouldBeUnauthenticated(ctx context.Context) (context.Context, error) {
	err := GetPlatformScenarioContext(ctx).GetError()
	if err == nil {
		return ctx, errors.New("expected unauthenticated error, got nil")
	}
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		return ctx, fmt.Errorf("expected unauthenticated error, got %v: %w", connect.CodeOf(err), err)
	}
	return ctx, nil
}

func RegisterMultiIssuerStepDefinitions(ctx *godog.ScenarioContext, x *PlatformTestSuiteContext) {
	steps := &MultiIssuerStepDefinitions{
		PlatformSteps: &LocalPlatformStepDefinitions{PlatformCukesContext: x},
	}
	ctx.Step(`^a trusted token issuer "([^"]*)" allowing roles "([^"]*)"$`, steps.aTrustedTokenIssuer)
	ctx.Step(`^an untrusted token issuer "([^"]*)"$`, steps.anUntrustedTokenIssuer)
	ctx.Step(`^an empty local platform trusting the declared token issuers$`, steps.anEmptyLocalPlatformTrustingTheTokenIssuers)
	ctx.Step(`^an access token from issuer "([^"]*)" with roles "([^"]*)"$`, steps.anAccessToken)
	ctx.Step(`^an access token from issuer "([^"]*)" with roles "([^"]*)" signed with the key of issuer "([^"]*)"$`, steps.anAccessTokenSignedBy)
	ctx.Step(`^I list namespaces with the access token$`, steps.iListNamespacesWithTheAccessToken)
	ctx.Step(`^I create a namespace with name "([^"]*)" with the access token$`, steps.iCreateANamespaceWithTheAccessToken)
	ctx.Step(`^the response should be unauthenticated$`, steps.theResponseShouldBeUnauthenticated)
}

// injectAuthIssuers sets server.auth.issuers on a parsed platform config.
func injectAuthIssuers(configMap map[interface{}]interface{}, issuers []map[string]any) error {
	server, ok := configMap["server"].(map[interface{}]interface{})
	if !ok {
		return errors.New("server section not found in platform config")
	}
	auth, ok := server["auth"].(map[interface{}]interface{})
	if !ok {
		return errors.New("server.auth section not found in platform config")
	}
	auth["issuers"] = issuers
	return nil
}
