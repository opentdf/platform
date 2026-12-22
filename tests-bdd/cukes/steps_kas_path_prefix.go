package cukes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/cucumber/godog"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	otdf "github.com/opentdf/platform/sdk"
)

const kasGatewayObjectKey = "kasPathPrefixGateway"

// kasGateway is a reverse proxy that serves the platform only under a path
// prefix, like a path-routed API gateway. Requests outside the prefix get 404.
type kasGateway struct {
	server *httptest.Server
	prefix string

	mu    sync.Mutex
	paths []string
}

// kasURL is the KAS URL recorded in TDFs encrypted through the gateway.
func (g *kasGateway) kasURL() string {
	return g.server.URL + g.prefix + "/kas"
}

func (g *kasGateway) recordedPaths() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.paths)
}

func newKASGateway(platformEndpoint, prefix string) (*kasGateway, error) {
	target, err := url.Parse(platformEndpoint)
	if err != nil {
		return nil, fmt.Errorf("parse platform endpoint: %w", err)
	}
	g := &kasGateway{prefix: prefix}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, prefix)
			pr.Out.URL.RawPath = ""
		},
	}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.paths = append(g.paths, r.URL.Path)
		g.mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	return g, nil
}

type KASPathPrefixStepDefinitions struct{}

func getKASGateway(ctx context.Context) (*kasGateway, error) {
	g, ok := GetPlatformScenarioContext(ctx).GetObject(kasGatewayObjectKey).(*kasGateway)
	if !ok || g == nil {
		return nil, errors.New("no KAS gateway; did you run `a KAS gateway serving the platform under path prefix ...`?")
	}
	return g, nil
}

func (s *KASPathPrefixStepDefinitions) aKASGatewayUnderPathPrefix(ctx context.Context, prefix string) (context.Context, error) {
	if !strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, "/") {
		return ctx, fmt.Errorf("path prefix %q must start and must not end with /", prefix)
	}
	scenarioContext := GetPlatformScenarioContext(ctx)
	g, err := newKASGateway(scenarioContext.ScenarioOptions.PlatformEndpoint, prefix)
	if err != nil {
		return ctx, err
	}
	scenarioContext.RegisterShutdownHook(func() error {
		g.server.Close()
		return nil
	})
	scenarioContext.RecordObject(kasGatewayObjectKey, g)
	return ctx, nil
}

func (s *KASPathPrefixStepDefinitions) userTokenWithPathPrefixPreservation(ctx context.Context, username, ref string) (context.Context, error) {
	return userSDKStoredAs(ctx, username, ref, otdf.WithKASPathPrefixPreservation())
}

// encryptThroughGateway encrypts with an admin SDK that honours KAS path
// prefixes, so the KAS public key is fetched through the gateway prefix and
// the gateway KAS URL is recorded in the TDF.
func (s *KASPathPrefixStepDefinitions) encryptThroughGateway(ctx context.Context, plaintext, attributeFQNs, ref string) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	g, err := getKASGateway(ctx)
	if err != nil {
		return ctx, err
	}
	adminSDK, err := otdf.New(
		scenarioContext.ScenarioOptions.PlatformEndpoint,
		otdf.WithInsecureSkipVerifyConn(),
		otdf.WithClientCredentials(clientID, platformClientSecret, nil),
		otdf.WithKASPathPrefixPreservation(),
	)
	if err != nil {
		return ctx, fmt.Errorf("build admin SDK: %w", err)
	}
	defer adminSDK.Close()

	var tdfBuf bytes.Buffer
	_, err = adminSDK.CreateTDFContext(
		ctx,
		&tdfBuf,
		strings.NewReader(plaintext),
		otdf.WithAutoconfigure(false),
		otdf.WithKasInformation(otdf.KASInfo{URL: g.kasURL(), Default: true}),
		otdf.WithDataAttributes(splitAndTrim(attributeFQNs, ",")...),
	)
	if err != nil {
		return ctx, fmt.Errorf("encrypt through gateway: %w", err)
	}
	scenarioContext.RecordObject(ref, tdfBuf.Bytes())
	return ctx, nil
}

// decryptThroughGateway decrypts with the stored user SDK, allowing only the
// gateway KAS URL.
func (s *KASPathPrefixStepDefinitions) decryptThroughGateway(ctx context.Context, tokenRef, tdfRef, plainRef string) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	g, err := getKASGateway(ctx)
	if err != nil {
		return ctx, err
	}
	userSDK, ok := scenarioContext.GetObject(tokenRef).(*otdf.SDK)
	if !ok || userSDK == nil {
		return ctx, fmt.Errorf("no user SDK stored under %q", tokenRef)
	}
	tdfBytes, ok := scenarioContext.GetObject(tdfRef).([]byte)
	if !ok {
		return ctx, fmt.Errorf("no TDF bytes stored under %q", tdfRef)
	}

	reader, err := userSDK.LoadTDF(bytes.NewReader(tdfBytes), otdf.WithKasAllowlist([]string{g.kasURL()}))
	if err != nil {
		scenarioContext.RecordObject(plainRef, &decryptResult{err: err})
		return ctx, nil //nolint:nilerr // error is captured on decryptResult for the assertion step
	}
	var plainBuf bytes.Buffer
	if _, err := io.Copy(&plainBuf, reader); err != nil {
		scenarioContext.RecordObject(plainRef, &decryptResult{err: err, denied: errors.Is(err, otdf.ErrRewrapForbidden)})
		return ctx, nil
	}
	scenarioContext.RecordObject(plainRef, &decryptResult{plaintext: plainBuf.Bytes()})
	return ctx, nil
}

func (s *KASPathPrefixStepDefinitions) decryptionShouldFailWithoutAccessDecision(ctx context.Context, plainRef string) (context.Context, error) {
	result, err := getDecryptResult(ctx, plainRef)
	if err != nil {
		return ctx, err
	}
	if result.err == nil {
		return ctx, fmt.Errorf("decryption %q unexpectedly succeeded", plainRef)
	}
	if result.denied {
		return ctx, fmt.Errorf("decryption %q was denied by KAS, expected it not to reach KAS: %w", plainRef, result.err)
	}
	return ctx, nil
}

func (s *KASPathPrefixStepDefinitions) gatewayReceivedPrefixedKASRequests(ctx context.Context) (context.Context, error) {
	g, err := getKASGateway(ctx)
	if err != nil {
		return ctx, err
	}
	paths := g.recordedPaths()
	for _, procedure := range []string{kasconnect.AccessServicePublicKeyProcedure, kasconnect.AccessServiceRewrapProcedure} {
		if !slices.Contains(paths, g.prefix+procedure) {
			return ctx, fmt.Errorf("gateway did not receive %s; got %v", g.prefix+procedure, paths)
		}
	}
	return ctx, nil
}

func (s *KASPathPrefixStepDefinitions) gatewayReceivedUnprefixedRewrap(ctx context.Context) (context.Context, error) {
	g, err := getKASGateway(ctx)
	if err != nil {
		return ctx, err
	}
	paths := g.recordedPaths()
	if !slices.Contains(paths, kasconnect.AccessServiceRewrapProcedure) {
		return ctx, fmt.Errorf("gateway did not receive an unprefixed rewrap request; got %v", paths)
	}
	if slices.Contains(paths, g.prefix+kasconnect.AccessServiceRewrapProcedure) {
		return ctx, fmt.Errorf("gateway unexpectedly received a prefixed rewrap request; got %v", paths)
	}
	return ctx, nil
}

func RegisterKASPathPrefixStepDefinitions(ctx *godog.ScenarioContext) {
	stepDefs := KASPathPrefixStepDefinitions{}
	ctx.Step(`^a KAS gateway serving the platform under path prefix "([^"]*)"$`, stepDefs.aKASGatewayUnderPathPrefix)
	ctx.Step(`^a user token for "([^"]*)" with KAS path prefix preservation stored as "([^"]*)"$`, stepDefs.userTokenWithPathPrefixPreservation)
	ctx.Step(`^I encrypt plaintext "([^"]*)" with attributes "([^"]*)" through the KAS gateway stored as "([^"]*)"$`, stepDefs.encryptThroughGateway)
	ctx.Step(`^using token "([^"]*)", decrypt "([^"]*)" through the KAS gateway stored as "([^"]*)"$`, stepDefs.decryptThroughGateway)
	ctx.Step(`^the decryption stored as "([^"]*)" should fail without an access decision$`, stepDefs.decryptionShouldFailWithoutAccessDecision)
	ctx.Step(`^the KAS gateway should have received KAS requests under its path prefix$`, stepDefs.gatewayReceivedPrefixedKASRequests)
	ctx.Step(`^the KAS gateway should have received a rewrap request outside its path prefix$`, stepDefs.gatewayReceivedUnprefixedRewrap)
}
