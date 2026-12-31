package cukes

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"text/template"

	"github.com/cucumber/godog"
	"github.com/opentdf/platform/protocol/go/entity"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v2"
)

const ersEntityChainsKey = "ers_entity_chains_response"

// aLocalPlatformWithERSChainTransformers starts a platform with the template's
// default ERS section (keycloak mode) plus the given chain_transformers YAML list.
func (s *ERSStepDefinitions) aLocalPlatformWithERSChainTransformers(ctx context.Context, doc *godog.DocString) (context.Context, error) {
	var transformers []interface{}
	if err := yaml.Unmarshal([]byte(doc.Content), &transformers); err != nil {
		return ctx, fmt.Errorf("failed to parse chain transformers YAML: %w", err)
	}
	if len(transformers) == 0 {
		return ctx, errors.New("chain transformers YAML must be a non-empty list")
	}
	kt := template.Must(template.New("kc").Parse(keycloakBaseTemplate))
	return s.PlatformSteps.commonLocalPlatform(ctx, &platformStartOptions{
		kcProvisionPath: kt,
		ersConfig:       &ERSInlineConfig{ChainTransformers: transformers},
	})
}

// anUnsignedAccessTokenWithClaims stores an unsigned JWT built from JSON claims.
// ERS reads entity tokens without verifying them, so this is enough to drive
// CreateEntityChainsFromTokens and token-based decisions with arbitrary act claims.
func (s *ERSStepDefinitions) anUnsignedAccessTokenWithClaims(ctx context.Context, ref string, doc *godog.DocString) (context.Context, error) {
	var claims map[string]interface{}
	if err := json.Unmarshal([]byte(doc.Content), &claims); err != nil {
		return ctx, fmt.Errorf("failed to parse token claims JSON: %w", err)
	}
	header, err := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	if err != nil {
		return ctx, err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return ctx, err
	}
	token := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
	GetPlatformScenarioContext(ctx).RecordObject(ref, token)
	return ctx, nil
}

func (s *ERSStepDefinitions) iCreateEntityChainsFromToken(ctx context.Context, tokenRef string) (context.Context, error) {
	scenarioContext := GetPlatformScenarioContext(ctx)
	rawToken, ok := scenarioContext.GetObject(tokenRef).(string)
	if !ok || rawToken == "" {
		return ctx, fmt.Errorf("no raw token stored under %q", tokenRef)
	}
	resp, err := scenarioContext.SDK.EntityResolutionV2.CreateEntityChainsFromTokens(ctx, &entityresolutionV2.CreateEntityChainsFromTokensRequest{
		Tokens: []*entity.Token{{EphemeralId: tokenRef, Jwt: rawToken}},
	})
	scenarioContext.SetError(err)
	scenarioContext.RecordObject(ersEntityChainsKey, resp)
	return ctx, nil
}

func entityChainFromScenario(scenarioContext *PlatformScenarioContext) (*entity.EntityChain, error) {
	resp, ok := scenarioContext.GetObject(ersEntityChainsKey).(*entityresolutionV2.CreateEntityChainsFromTokensResponse)
	if !ok || resp == nil {
		return nil, errors.New("no entity chains response recorded; use 'I create entity chains from token' first")
	}
	if len(resp.GetEntityChains()) != 1 {
		return nil, fmt.Errorf("expected exactly 1 entity chain, got %d", len(resp.GetEntityChains()))
	}
	return resp.GetEntityChains()[0], nil
}

func (s *ERSStepDefinitions) theEntityChainShouldContainEntities(ctx context.Context, count int) (context.Context, error) {
	chain, err := entityChainFromScenario(GetPlatformScenarioContext(ctx))
	if err != nil {
		return ctx, err
	}
	if got := len(chain.GetEntities()); got != count {
		return ctx, fmt.Errorf("expected %d entities in the entity chain, got %d", count, got)
	}
	return ctx, nil
}

func (s *ERSStepDefinitions) entityInTheChainShouldBeAClaimsEntity(ctx context.Context, position int, category, claim, value string) (context.Context, error) {
	chain, err := entityChainFromScenario(GetPlatformScenarioContext(ctx))
	if err != nil {
		return ctx, err
	}
	entities := chain.GetEntities()
	if position < 1 || position > len(entities) {
		return ctx, fmt.Errorf("entity %d is out of range for a chain of %d entities", position, len(entities))
	}
	ent := entities[position-1]
	wantCategory := "CATEGORY_" + strings.ToUpper(category)
	if got := ent.GetCategory().String(); got != wantCategory {
		return ctx, fmt.Errorf("entity %d has category %s, expected %s", position, got, wantCategory)
	}
	if ent.GetClaims() == nil {
		return ctx, fmt.Errorf("entity %d is not a claims entity", position)
	}
	var claims structpb.Struct
	if err := ent.GetClaims().UnmarshalTo(&claims); err != nil {
		return ctx, fmt.Errorf("entity %d claims could not be unpacked: %w", position, err)
	}
	got, ok := claims.AsMap()[claim]
	if !ok {
		return ctx, fmt.Errorf("entity %d has no %q claim", position, claim)
	}
	if fmt.Sprint(got) != value {
		return ctx, fmt.Errorf("entity %d claim %q is %v, expected %s", position, claim, got, value)
	}
	return ctx, nil
}

func (s *ERSStepDefinitions) theEntityChainShouldNotContainClaimsEntities(ctx context.Context) (context.Context, error) {
	chain, err := entityChainFromScenario(GetPlatformScenarioContext(ctx))
	if err != nil {
		return ctx, err
	}
	for idx, ent := range chain.GetEntities() {
		if ent.GetClaims() != nil {
			return ctx, fmt.Errorf("entity %d is a claims entity (ephemeral id %q)", idx+1, ent.GetEphemeralId())
		}
	}
	return ctx, nil
}

// iTryADecisionRequestForToken sends a token decision request and records any
// error for "the response should be unsuccessful" instead of failing the step.
func (s *ERSStepDefinitions) iTryADecisionRequestForToken(ctx context.Context, tokenRef, action, resource string) (context.Context, error) {
	authzSteps := &AuthorizationServiceStepDefinitions{}
	ctx, err := authzSteps.iSendADecisionRequestForTokenForActionOnResource(ctx, tokenRef, action, resource)
	GetPlatformScenarioContext(ctx).SetError(err)
	return ctx, nil
}

func registerERSDelegationSteps(ctx *godog.ScenarioContext, steps *ERSStepDefinitions) {
	ctx.Step(`^a local platform with ERS chain transformers:$`, steps.aLocalPlatformWithERSChainTransformers)
	ctx.Step(`^an unsigned access token stored as "([^"]*)" with claims:$`, steps.anUnsignedAccessTokenWithClaims)
	ctx.Step(`^I create entity chains from token "([^"]*)"$`, steps.iCreateEntityChainsFromToken)
	ctx.Step(`^the entity chain should contain (\d+) entities$`, steps.theEntityChainShouldContainEntities)
	ctx.Step(`^entity (\d+) in the entity chain should be a "([^"]*)" claims entity with "([^"]*)" equal to "([^"]*)"$`, steps.entityInTheChainShouldBeAClaimsEntity)
	ctx.Step(`^the entity chain should not contain claims entities$`, steps.theEntityChainShouldNotContainClaimsEntities)
	ctx.Step(`^I try a decision request for token "([^"]*)" for "([^"]*)" action on resource "([^"]*)"$`, steps.iTryADecisionRequestForToken)
}
