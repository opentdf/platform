package authorization

import (
	"context"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/opentdf/platform/protocol/go/authorization"
	"github.com/opentdf/platform/protocol/go/entity"
	ers "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	attr "github.com/opentdf/platform/protocol/go/policy/attributes"
	otdf "github.com/opentdf/platform/sdk"
	claims "github.com/opentdf/platform/service/entityresolution/claims/v2"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestEntityAdaptersPreserveVariantsAndChain(t *testing.T) {
	props, err := structpb.NewStruct(map[string]interface{}{"role": "analyst"})
	require.NoError(t, err)
	claimsAny, err := anypb.New(props)
	require.NoError(t, err)
	inputs := []*authorization.Entity{
		{Id: "email", Category: authorization.Entity_CATEGORY_ENVIRONMENT, EntityType: &authorization.Entity_EmailAddress{EmailAddress: "x@example.com"}},
		{Id: "user", Category: authorization.Entity_CATEGORY_SUBJECT, EntityType: &authorization.Entity_UserName{UserName: "alice"}},
		{Id: "claims", Category: authorization.Entity_CATEGORY_UNSPECIFIED, EntityType: &authorization.Entity_Claims{Claims: claimsAny}},
		{Id: "client", Category: authorization.Entity_CATEGORY_SUBJECT, EntityType: &authorization.Entity_ClientId{ClientId: "client-1"}},
	}
	expected := []*entity.Entity{
		{EphemeralId: "email", Category: entity.Entity_CATEGORY_ENVIRONMENT, EntityType: &entity.Entity_EmailAddress{EmailAddress: "x@example.com"}},
		{EphemeralId: "user", Category: entity.Entity_CATEGORY_SUBJECT, EntityType: &entity.Entity_UserName{UserName: "alice"}},
		{EphemeralId: "claims", Category: entity.Entity_CATEGORY_UNSPECIFIED, EntityType: &entity.Entity_Claims{Claims: claimsAny}},
		{EphemeralId: "client", Category: entity.Entity_CATEGORY_SUBJECT, EntityType: &entity.Entity_ClientId{ClientId: "client-1"}},
	}
	var converted []*entity.Entity
	for i, input := range inputs {
		item, err := entityFromAuthorization(input)
		require.NoError(t, err)
		assert.True(t, proto.Equal(expected[i], item))
		converted = append(converted, item)
	}
	chain, err := authorizationChainFromEntity(&entity.EntityChain{EphemeralId: "chain", Entities: converted})
	require.NoError(t, err)
	assert.Equal(t, "chain", chain.GetId())
	require.Len(t, chain.GetEntities(), len(inputs))
	for i, item := range chain.GetEntities() {
		assert.True(t, proto.Equal(inputs[i], item))
	}
}

func TestEntityAdaptersRejectUnrepresentableInput(t *testing.T) {
	for name, input := range map[string]*authorization.Entity{
		"nil":              nil,
		"missing type":     {Id: "missing"},
		"uuid":             {EntityType: &authorization.Entity_Uuid{Uuid: "uuid"}},
		"remote claims":    {EntityType: &authorization.Entity_RemoteClaimsUrl{RemoteClaimsUrl: "https://example.com"}},
		"custom":           {EntityType: &authorization.Entity_Custom{Custom: &authorization.EntityCustom{}}},
		"unknown category": {Category: 99, EntityType: &authorization.Entity_UserName{UserName: "alice"}},
	} {
		t.Run(name, func(t *testing.T) { _, err := entityFromAuthorization(input); require.Error(t, err) })
	}
	_, err := authorizationChainFromEntity(&entity.EntityChain{Entities: []*entity.Entity{{Category: 99, EntityType: &entity.Entity_UserName{UserName: "alice"}}}})
	require.Error(t, err)
	_, err = authorizationChainFromEntity(&entity.EntityChain{Entities: []*entity.Entity{{}}})
	require.Error(t, err)
}

func TestLegacyEntityPropertiesLeaveCustomERSDataUntouched(t *testing.T) {
	input := &authorization.Entity{Id: "e1", EntityType: &authorization.Entity_UserName{UserName: "alice"}}
	converted, err := entityFromAuthorization(input)
	require.NoError(t, err)
	custom, err := structpb.NewStruct(map[string]interface{}{"ephemeralId": "e1", "userName": "alice", "department": "security"})
	require.NoError(t, err)
	response := &ers.ResolveEntitiesResponse{EntityRepresentations: []*ers.EntityRepresentation{{OriginalId: "e1", AdditionalProps: []*structpb.Struct{custom}}}}
	adapted, err := legacyEntityProperties(response, []*authorization.Entity{input}, []*entity.Entity{converted})
	require.NoError(t, err)
	assert.True(t, proto.Equal(response, adapted))
}

type adapterERS struct {
	createRequest  *ers.CreateEntityChainsFromTokensRequest
	resolveRequest *ers.ResolveEntitiesRequest
	chains         []*entity.EntityChain
	nilResponse    bool
}

func (c *adapterERS) CreateEntityChainsFromTokens(_ context.Context, req *ers.CreateEntityChainsFromTokensRequest) (*ers.CreateEntityChainsFromTokensResponse, error) {
	c.createRequest = req
	if c.nilResponse {
		return nil, nil //nolint:nilnil // Simulate a malformed successful ERS response.
	}
	return &ers.CreateEntityChainsFromTokensResponse{EntityChains: c.chains}, nil
}

func (c *adapterERS) ResolveEntities(ctx context.Context, req *ers.ResolveEntitiesRequest) (*ers.ResolveEntitiesResponse, error) {
	c.resolveRequest = req
	response, err := claims.EntityResolution(ctx, req, logger.CreateTestLogger(), true)
	return &response, err
}

func TestV1TokenResolutionAndV2ClaimsRegoCompatibility(t *testing.T) {
	resetTargetedLookupMocks(t)
	getAttributesByValueFqnsResponse = attr.GetAttributeValuesByFqnsResponse{}
	props, err := structpb.NewStruct(map[string]interface{}{
		"role":                "analyst",
		"direct_entitlements": []interface{}{map[string]interface{}{"attribute_value_fqn": "https://example.com/attr/a/value/b", "actions": []interface{}{"read"}}},
	})
	require.NoError(t, err)
	claimsAny, err := anypb.New(props)
	require.NoError(t, err)
	client := &adapterERS{chains: []*entity.EntityChain{{EphemeralId: "token-1", Entities: []*entity.Entity{
		{EphemeralId: "subject", Category: entity.Entity_CATEGORY_SUBJECT, EntityType: &entity.Entity_Claims{Claims: claimsAny}},
		{EphemeralId: "env", Category: entity.Entity_CATEGORY_ENVIRONMENT, EntityType: &entity.Entity_ClientId{ClientId: "app"}},
	}}}}
	// This custom v1 policy observes claims but must not see v2 direct entitlements.
	prepared, err := rego.New(rego.SetRegoVersion(ast.RegoV0), rego.Query("data.example.p"), rego.Module("test.rego", `package example
		p = {"subject": [], "env": []} {
		  parsed := json.unmarshal(input.ers_response)
		  parsed.entityRepresentations[0].additionalProps[0].role == "analyst"
		  not parsed.entityRepresentations[0].directEntitlements
		  parsed.entityRepresentations[1].additionalProps[0].id == "env"
		  not parsed.entityRepresentations[1].additionalProps[0].ephemeralId
		}`)).PrepareForEval(t.Context())
	require.NoError(t, err)
	as := &AuthorizationService{logger: logger.CreateTestLogger(), sdk: &otdf.SDK{EntityResolutionV2: client, SubjectMapping: &mySubjectMappingClient{}, Attributes: &myAttributesClient{}}, eval: prepared, Tracer: noop.NewTracerProvider().Tracer("")}
	resp, err := as.GetDecisionsByToken(audit.ContextWithActorID(t.Context(), "tester"), &authorization.GetDecisionsByTokenRequest{DecisionRequests: []*authorization.TokenDecisionRequest{{
		Tokens: []*authorization.Token{{Id: "token-1", Jwt: "jwt-value"}}, ResourceAttributes: []*authorization.ResourceAttribute{{}},
	}}})
	require.NoError(t, err)
	require.Len(t, resp.GetDecisionResponses(), 1)
	assert.Equal(t, "token-1", resp.GetDecisionResponses()[0].GetEntityChainId())
	require.Len(t, client.createRequest.GetTokens(), 1)
	assert.Equal(t, "token-1", client.createRequest.GetTokens()[0].GetEphemeralId())
	assert.Equal(t, "jwt-value", client.createRequest.GetTokens()[0].GetJwt())
	require.Len(t, client.resolveRequest.GetEntities(), 2)
	assert.Equal(t, "subject", client.resolveRequest.GetEntities()[0].GetEphemeralId())
	assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, client.resolveRequest.GetEntities()[0].GetCategory())
	assert.Equal(t, "env", client.resolveRequest.GetEntities()[1].GetEphemeralId())
	assert.Equal(t, entity.Entity_CATEGORY_ENVIRONMENT, client.resolveRequest.GetEntities()[1].GetCategory())
	inputChain, err := authorizationChainFromEntity(client.chains[0])
	require.NoError(t, err)
	entitlements, err := as.GetEntitlements(t.Context(), &authorization.GetEntitlementsRequest{Entities: inputChain.GetEntities()})
	require.NoError(t, err)
	require.Len(t, entitlements.GetEntitlements(), 2)
	require.NotNil(t, entitlements.GetEntitlements()[0])
	require.NotNil(t, entitlements.GetEntitlements()[1])
	assert.Equal(t, "subject", entitlements.GetEntitlements()[0].GetEntityId())
	assert.Equal(t, "env", entitlements.GetEntitlements()[1].GetEntityId())
}

func TestV1EmptyRequestsAndUnsupportedEntity(t *testing.T) {
	as := &AuthorizationService{logger: logger.CreateTestLogger(), sdk: &otdf.SDK{}, Tracer: noop.NewTracerProvider().Tracer("")}
	resp, err := as.GetEntitlements(t.Context(), &authorization.GetEntitlementsRequest{Entities: []*authorization.Entity{}})
	require.NoError(t, err)
	assert.Empty(t, resp.GetEntitlements())
	_, err = as.GetEntitlements(t.Context(), &authorization.GetEntitlementsRequest{})
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	_, err = as.GetEntitlements(t.Context(), &authorization.GetEntitlementsRequest{Entities: []*authorization.Entity{{EntityType: &authorization.Entity_Uuid{Uuid: "id"}}}})
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	decisions, err := as.GetDecisionsByToken(t.Context(), &authorization.GetDecisionsByTokenRequest{DecisionRequests: []*authorization.TokenDecisionRequest{{ResourceAttributes: []*authorization.ResourceAttribute{{}}}}})
	require.NoError(t, err)
	assert.Empty(t, decisions.GetDecisionResponses())
}

func TestV1DecisionDeniesIncompleteEntitlementResult(t *testing.T) {
	resetTargetedLookupMocks(t)
	fqn := "https://example.com/attr/classification/value/secret"
	getAttributesByValueFqnsResponse = attr.GetAttributeValuesByFqnsResponse{FqnAttributeValues: map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue{
		fqn: {Attribute: &policy.Attribute{Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF}, Value: &policy.Value{Fqn: fqn}},
	}}
	resolveEntitiesResp = ers.ResolveEntitiesResponse{EntityRepresentations: []*ers.EntityRepresentation{{OriginalId: "subject"}}}
	prepared, err := rego.New(rego.SetRegoVersion(ast.RegoV0), rego.Query("data.example.p"), rego.Module("test.rego", `package example
		p = {"other": []} { true }`)).PrepareForEval(t.Context())
	require.NoError(t, err)
	as := &AuthorizationService{logger: logger.CreateTestLogger(), sdk: &otdf.SDK{EntityResolutionV2: &myERSClient{}, Attributes: &myAttributesClient{}, SubjectMapping: &mySubjectMappingClient{}}, eval: prepared, Tracer: noop.NewTracerProvider().Tracer("")}
	resp, err := as.GetDecisions(audit.ContextWithActorID(t.Context(), "tester"), &authorization.GetDecisionsRequest{DecisionRequests: []*authorization.DecisionRequest{{
		EntityChains:       []*authorization.EntityChain{{Id: "chain", Entities: []*authorization.Entity{{Id: "subject", EntityType: &authorization.Entity_UserName{UserName: "alice"}, Category: authorization.Entity_CATEGORY_SUBJECT}}}},
		ResourceAttributes: []*authorization.ResourceAttribute{{AttributeValueFqns: []string{fqn}}},
	}}})
	require.NoError(t, err)
	require.Len(t, resp.GetDecisionResponses(), 1)
	assert.Equal(t, authorization.DecisionResponse_DECISION_DENY, resp.GetDecisionResponses()[0].GetDecision())
}

func TestV1TokenChainResponseValidation(t *testing.T) {
	tests := []struct {
		name        string
		tokenIDs    []string
		chains      []*entity.EntityChain
		nilResponse bool
		valid       bool
	}{
		{name: "nil response", tokenIDs: []string{"one"}, nilResponse: true},
		{name: "missing chain", tokenIDs: []string{"one", "two"}, chains: []*entity.EntityChain{{EphemeralId: "one"}}},
		{name: "extra chain", tokenIDs: []string{"one"}, chains: []*entity.EntityChain{{EphemeralId: "one"}, {EphemeralId: "two"}}},
		{name: "reordered", tokenIDs: []string{"one", "two"}, chains: []*entity.EntityChain{{EphemeralId: "two"}, {EphemeralId: "one"}}},
		{name: "wrong ID", tokenIDs: []string{"one"}, chains: []*entity.EntityChain{{EphemeralId: "other"}}},
		{name: "nil chain", tokenIDs: []string{""}, chains: []*entity.EntityChain{nil}},
		{name: "matching order", tokenIDs: []string{"one", "two"}, chains: []*entity.EntityChain{{EphemeralId: "one"}, {EphemeralId: "two"}}, valid: true},
		{name: "empty and duplicate IDs", tokenIDs: []string{"", "same", "same"}, chains: []*entity.EntityChain{{}, {EphemeralId: "same"}, {EphemeralId: "same"}}, valid: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &adapterERS{chains: tc.chains, nilResponse: tc.nilResponse}
			as := &AuthorizationService{logger: logger.CreateTestLogger(), sdk: &otdf.SDK{EntityResolutionV2: client}, Tracer: noop.NewTracerProvider().Tracer("")}
			var tokens []*authorization.Token
			for _, id := range tc.tokenIDs {
				tokens = append(tokens, &authorization.Token{Id: id, Jwt: "jwt"})
			}
			resp, err := as.GetDecisionsByToken(audit.ContextWithActorID(t.Context(), "tester"), &authorization.GetDecisionsByTokenRequest{DecisionRequests: []*authorization.TokenDecisionRequest{{Tokens: tokens, ResourceAttributes: []*authorization.ResourceAttribute{{}}}}})
			if !tc.valid {
				require.Equal(t, connect.CodeInternal, connect.CodeOf(err))
				assert.Nil(t, resp)
				return
			}
			require.NoError(t, err)
			require.Len(t, resp.GetDecisionResponses(), len(tc.tokenIDs))
			for i, decision := range resp.GetDecisionResponses() {
				assert.Equal(t, tc.tokenIDs[i], decision.GetEntityChainId())
				// A well-formed chain with no entities is a normal deny, not an RPC error.
				assert.Equal(t, authorization.DecisionResponse_DECISION_DENY, decision.GetDecision())
			}
		})
	}
}

func TestV1TokenDecisionRequiresSubjectForProtectedResource(t *testing.T) {
	resetTargetedLookupMocks(t)
	fqn := "https://example.com/attr/classification/value/secret"
	getAttributesByValueFqnsResponse = attr.GetAttributeValuesByFqnsResponse{FqnAttributeValues: map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue{
		fqn: {Attribute: &policy.Attribute{Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF}, Value: &policy.Value{Fqn: fqn}},
	}}
	prepared, err := rego.New(rego.SetRegoVersion(ast.RegoV0), rego.Query("data.example.p"), rego.Module("test.rego", `package example
		p = {"person": ["https://example.com/attr/classification/value/secret"], "app": ["https://example.com/attr/classification/value/secret"]} { true }`)).PrepareForEval(t.Context())
	require.NoError(t, err)
	tests := []struct {
		name      string
		entities  []*entity.Entity
		protected bool
		want      authorization.DecisionResponse_Decision
	}{
		{name: "environment only", entities: []*entity.Entity{{EphemeralId: "app", Category: entity.Entity_CATEGORY_ENVIRONMENT, EntityType: &entity.Entity_ClientId{ClientId: "app"}}}, protected: true, want: authorization.DecisionResponse_DECISION_DENY},
		{name: "subject", entities: []*entity.Entity{{EphemeralId: "person", Category: entity.Entity_CATEGORY_SUBJECT, EntityType: &entity.Entity_UserName{UserName: "alice"}}}, protected: true, want: authorization.DecisionResponse_DECISION_PERMIT},
		{name: "unspecified is subject", entities: []*entity.Entity{{EphemeralId: "person", EntityType: &entity.Entity_UserName{UserName: "alice"}}}, protected: true, want: authorization.DecisionResponse_DECISION_PERMIT},
		{name: "environment only unprotected", entities: []*entity.Entity{{EphemeralId: "app", Category: entity.Entity_CATEGORY_ENVIRONMENT, EntityType: &entity.Entity_ClientId{ClientId: "app"}}}, want: authorization.DecisionResponse_DECISION_PERMIT},
		{name: "empty chain", protected: true, want: authorization.DecisionResponse_DECISION_DENY},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := &adapterERS{chains: []*entity.EntityChain{{EphemeralId: "token", Entities: tc.entities}}}
			as := &AuthorizationService{logger: logger.CreateTestLogger(), sdk: &otdf.SDK{EntityResolutionV2: client, Attributes: &myAttributesClient{}, SubjectMapping: &mySubjectMappingClient{}}, eval: prepared, Tracer: noop.NewTracerProvider().Tracer("")}
			resource := &authorization.ResourceAttribute{}
			if tc.protected {
				resource.AttributeValueFqns = []string{fqn}
			}
			resp, err := as.GetDecisionsByToken(audit.ContextWithActorID(t.Context(), "tester"), &authorization.GetDecisionsByTokenRequest{DecisionRequests: []*authorization.TokenDecisionRequest{{Tokens: []*authorization.Token{{Id: "token", Jwt: "jwt"}}, ResourceAttributes: []*authorization.ResourceAttribute{resource}}}})
			require.NoError(t, err)
			require.Len(t, resp.GetDecisionResponses(), 1)
			assert.Equal(t, tc.want, resp.GetDecisionResponses()[0].GetDecision())
		})
	}
}
