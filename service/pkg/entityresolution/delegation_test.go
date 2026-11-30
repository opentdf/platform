package entityresolution_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"connectrpc.com/connect/v2"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	otdfSDK "github.com/opentdf/platform/sdk"
	claimsERSV2 "github.com/opentdf/platform/service/entityresolution/claims/v2"
	"github.com/opentdf/platform/service/internal/access/v2"
	"github.com/opentdf/platform/service/logger"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
)

func makeUnsignedJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	headerBytes, err := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	require.NoError(t, err)
	payloadBytes, err := json.Marshal(payload)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes) + "."
}

func makeClaimsEntity(t *testing.T, ephemeralID string, claims map[string]any, category entity.Entity_Category) *entity.Entity {
	t.Helper()
	s, err := structpb.NewStruct(claims)
	require.NoError(t, err)
	a, err := anypb.New(s)
	require.NoError(t, err)
	return &entity.Entity{
		EphemeralId: ephemeralID,
		EntityType:  &entity.Entity_Claims{Claims: a},
		Category:    category,
	}
}

func unpackClaimsMap(t *testing.T, ent *entity.Entity) map[string]any {
	t.Helper()
	require.NotNil(t, ent.GetClaims())
	var s structpb.Struct
	require.NoError(t, ent.GetClaims().UnmarshalTo(&s))
	return s.AsMap()
}

type inMemoryPolicyStore struct {
	attributes      []*policy.Attribute
	subjectMappings []*policy.SubjectMapping
}

func (s *inMemoryPolicyStore) ListAllAttributes(_ context.Context) ([]*policy.Attribute, error) {
	return s.attributes, nil
}

func (s *inMemoryPolicyStore) ListAllSubjectMappings(_ context.Context) ([]*policy.SubjectMapping, error) {
	return s.subjectMappings, nil
}

func (s *inMemoryPolicyStore) ListAllDynamicValueMappings(_ context.Context) ([]*policy.DynamicValueMapping, error) {
	return nil, nil
}

func (s *inMemoryPolicyStore) ListAllRegisteredResources(_ context.Context) ([]*policy.RegisteredResource, error) {
	return nil, nil
}

func (s *inMemoryPolicyStore) ListAllObligations(_ context.Context) ([]*policy.Obligation, error) {
	return nil, nil
}

func (s *inMemoryPolicyStore) IsEnabled() bool              { return true }
func (s *inMemoryPolicyStore) IsReady(context.Context) bool { return true }

type ersHandlerAsClient struct {
	handler pkgers.Provider
}

func (c ersHandlerAsClient) ResolveEntities(ctx context.Context, req *ersV2.ResolveEntitiesRequest) (*ersV2.ResolveEntitiesResponse, error) {
	return c.handler.ResolveEntities(ctx, req)
}

func (c ersHandlerAsClient) CreateEntityChainsFromTokens(ctx context.Context, req *ersV2.CreateEntityChainsFromTokensRequest) (*ersV2.CreateEntityChainsFromTokensResponse, error) {
	return c.handler.CreateEntityChainsFromTokens(ctx, req)
}

func TestDelegationTransformerDirectTokenIsNoOp(t *testing.T) {
	tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{})
	require.NoError(t, err)
	assert.Equal(t, pkgers.DelegationTransformerName, tf.Name())

	directJWT := makeUnsignedJWT(t, map[string]any{
		"sub":   "sarah.chen",
		"email": "sarah.chen@corp.example",
	})
	original := &entity.EntityChain{
		EphemeralId: "tok-0",
		Entities: []*entity.Entity{
			makeClaimsEntity(t, "tok-0-sub", map[string]any{"sub": "sarah.chen"}, entity.Entity_CATEGORY_SUBJECT),
		},
	}

	got, err := tf.Transform(t.Context(), directJWT, original)
	require.NoError(t, err)
	assert.Same(t, original, got, "direct token without act claim must return the original chain untouched")
	require.Len(t, got.GetEntities(), 1)
	assert.Equal(t, "tok-0-sub", got.GetEntities()[0].GetEphemeralId())
}

func TestDelegationTransformerModeBOBOSubjectAndEnvironment(t *testing.T) {
	oboJWT := makeUnsignedJWT(t, map[string]any{
		"sub": "sarah.chen",
		"act": map[string]any{
			"sub":       "tdfbot-npe",
			"spiffe_id": "spiffe://corp.example/ns/agents/sa/tdfbot",
		},
	})
	baseChain := &entity.EntityChain{
		EphemeralId: "tok-0",
		Entities: []*entity.Entity{
			makeClaimsEntity(t, "tok-0-sub", map[string]any{"sub": "sarah.chen"}, entity.Entity_CATEGORY_SUBJECT),
		},
	}

	t.Run("ActorCategory=SUBJECT emits two CATEGORY_SUBJECT entities", func(t *testing.T) {
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{
			ActorCategory: pkgers.ActorCategorySubject,
		})
		require.NoError(t, err)

		got, err := tf.Transform(t.Context(), oboJWT, baseChain)
		require.NoError(t, err)
		assert.Equal(t, "tok-0", got.GetEphemeralId())
		require.Len(t, got.GetEntities(), 2)

		human := got.GetEntities()[0]
		assert.Equal(t, "tok-0-sub", human.GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, human.GetCategory())

		actor := got.GetEntities()[1]
		assert.Equal(t, "tok-0-act-1", actor.GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, actor.GetCategory())

		actorClaims := unpackClaimsMap(t, actor)
		assert.Equal(t, "tdfbot-npe", actorClaims["sub"])
		assert.Equal(t, "spiffe://corp.example/ns/agents/sa/tdfbot", actorClaims["spiffe_id"])
		assert.Equal(t, float64(1), actorClaims["delegation_depth"])
	})

	t.Run("ActorCategory=ENVIRONMENT emits actor as CATEGORY_ENVIRONMENT", func(t *testing.T) {
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{
			ActorCategory: pkgers.ActorCategoryEnvironment,
		})
		require.NoError(t, err)

		got, err := tf.Transform(t.Context(), oboJWT, baseChain)
		require.NoError(t, err)
		require.Len(t, got.GetEntities(), 2)

		assert.Equal(t, "tok-0-sub", got.GetEntities()[0].GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, got.GetEntities()[0].GetCategory())

		actor := got.GetEntities()[1]
		assert.Equal(t, "tok-0-act-1", actor.GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_ENVIRONMENT, actor.GetCategory())

		actorClaims := unpackClaimsMap(t, actor)
		assert.Equal(t, "tdfbot-npe", actorClaims["sub"])
		assert.Equal(t, float64(1), actorClaims["delegation_depth"])
	})
}

func TestDelegationTransformerRealV2PDPANDSemantics(t *testing.T) {
	const (
		attrDefFQN = "https://example.com/attr/clearance"
		secretFQN  = "https://example.com/attr/clearance/value/secret"
	)

	// Policy grants "read" on clearance=secret to subjects whose .sub is in ["sarah.chen", "tdfbot-npe"].
	// "untrusted-npe" is NOT entitled.
	store := &inMemoryPolicyStore{
		attributes: []*policy.Attribute{
			{
				Id:   "attr-clearance",
				Fqn:  attrDefFQN,
				Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
				Values: []*policy.Value{
					{Id: "val-secret", Value: "secret", Fqn: secretFQN},
				},
			},
		},
		subjectMappings: []*policy.SubjectMapping{
			{
				Id: "sm-secret-subjects",
				AttributeValue: &policy.Value{
					Id:    "val-secret",
					Value: "secret",
					Fqn:   secretFQN,
				},
				Actions: []*policy.Action{
					{Name: "read"},
				},
				SubjectConditionSet: &policy.SubjectConditionSet{
					SubjectSets: []*policy.SubjectSet{
						{
							ConditionGroups: []*policy.ConditionGroup{
								{
									BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
									Conditions: []*policy.Condition{
										{
											SubjectExternalSelectorValue: ".sub",
											Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
											SubjectExternalValues:        []string{"sarah.chen", "tdfbot-npe"},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	buildPDP := func(t *testing.T, actorCategory string) *access.JustInTimePDP {
		t.Helper()
		baseERS, _ := claimsERSV2.RegisterClaimsERS(nil, logger.CreateTestLogger())
		baseERS.Tracer = noop.NewTracerProvider().Tracer("test")
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{
			ActorCategory: actorCategory,
		})
		require.NoError(t, err)
		wrappedERS := pkgers.WrapWithChainTransformers(baseERS, tf)

		pdp, err := access.NewJustInTimePDP(
			t.Context(),
			logger.CreateTestLogger(),
			&otdfSDK.SDK{EntityResolutionV2: ersHandlerAsClient{handler: wrappedERS}},
			store,
			true,
			false,
			false,
		)
		require.NoError(t, err)
		return pdp
	}

	resource := []*authzV2.Resource{
		{
			EphemeralId: "res-1",
			Resource: &authzV2.Resource_AttributeValues_{
				AttributeValues: &authzV2.Resource_AttributeValues{
					Fqns: []string{secretFQN},
				},
			},
		},
	}
	readAction := &policy.Action{Name: "read"}

	t.Run("SUBJECT actor: human entitled AND actor entitled -> Permit", func(t *testing.T) {
		pdp := buildPDP(t, pkgers.ActorCategorySubject)
		oboJWT := makeUnsignedJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{
				"sub":       "tdfbot-npe",
				"spiffe_id": "spiffe://corp.example/ns/agents/sa/tdfbot",
			},
		})

		decision, err := pdp.GetDecision(
			t.Context(),
			&authzV2.EntityIdentifier{
				Identifier: &authzV2.EntityIdentifier_Token{
					Token: &entity.Token{EphemeralId: "tok-0", Jwt: oboJWT},
				},
			},
			readAction,
			resource,
			nil,
			nil,
		)
		require.NoError(t, err)
		assert.True(t, decision.AllPermitted)
	})

	t.Run("SUBJECT actor: human entitled AND actor NOT entitled -> Deny", func(t *testing.T) {
		pdp := buildPDP(t, pkgers.ActorCategorySubject)
		oboJWT := makeUnsignedJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{
				"sub":       "untrusted-npe",
				"spiffe_id": "spiffe://corp.example/ns/agents/sa/untrusted",
			},
		})

		decision, err := pdp.GetDecision(
			t.Context(),
			&authzV2.EntityIdentifier{
				Identifier: &authzV2.EntityIdentifier_Token{
					Token: &entity.Token{EphemeralId: "tok-0", Jwt: oboJWT},
				},
			},
			readAction,
			resource,
			nil,
			nil,
		)
		require.NoError(t, err)
		assert.False(t, decision.AllPermitted)
	})

	t.Run("SUBJECT actor: human NOT entitled AND actor entitled -> Deny", func(t *testing.T) {
		pdp := buildPDP(t, pkgers.ActorCategorySubject)
		oboJWT := makeUnsignedJWT(t, map[string]any{
			"sub": "bob.untrusted",
			"act": map[string]any{
				"sub": "tdfbot-npe",
			},
		})

		decision, err := pdp.GetDecision(
			t.Context(),
			&authzV2.EntityIdentifier{
				Identifier: &authzV2.EntityIdentifier_Token{
					Token: &entity.Token{EphemeralId: "tok-0", Jwt: oboJWT},
				},
			},
			readAction,
			resource,
			nil,
			nil,
		)
		require.NoError(t, err)
		assert.False(t, decision.AllPermitted)
	})

	t.Run("ENVIRONMENT actor: audit-only posture skips actor entitlement check -> Permit", func(t *testing.T) {
		pdp := buildPDP(t, pkgers.ActorCategoryEnvironment)
		oboJWT := makeUnsignedJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{
				"sub": "untrusted-npe",
			},
		})

		decision, err := pdp.GetDecision(
			t.Context(),
			&authzV2.EntityIdentifier{
				Identifier: &authzV2.EntityIdentifier_Token{
					Token: &entity.Token{EphemeralId: "tok-0", Jwt: oboJWT},
				},
			},
			readAction,
			resource,
			nil,
			nil,
		)
		require.NoError(t, err)
		assert.True(t, decision.AllPermitted)
	})
}

func TestDelegationTransformerNestedActDepthLimit(t *testing.T) {
	nestedJWT := makeUnsignedJWT(t, map[string]any{
		"sub": "sarah.chen",
		"act": map[string]any{
			"sub":       "tdfbot-npe",
			"spiffe_id": "spiffe://corp.example/ns/agents/sa/tdfbot",
			"act": map[string]any{
				"sub":       "gateway-npe",
				"spiffe_id": "spiffe://corp.example/ns/gateway/sa/gw",
			},
		},
	})
	baseChain := &entity.EntityChain{
		EphemeralId: "tok-0",
		Entities: []*entity.Entity{
			makeClaimsEntity(t, "tok-0-sub", map[string]any{"sub": "sarah.chen"}, entity.Entity_CATEGORY_SUBJECT),
		},
	}

	t.Run("default MaxDepth=1 fails closed on nested act.act", func(t *testing.T) {
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{})
		require.NoError(t, err)

		_, err = tf.Transform(t.Context(), nestedJWT, baseChain)
		require.ErrorIs(t, err, pkgers.ErrDelegationDepthExceeded)

		// Through WrapWithChainTransformers, returns CodePermissionDenied with cause preserved.
		wrapped := pkgers.WrapWithChainTransformers(&stubERSProvider{}, tf)
		_, err = wrapped.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
			Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: nestedJWT}},
		})
		require.Error(t, err)
		assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
		assert.ErrorIs(t, err, pkgers.ErrDelegationDepthExceeded)
	})

	t.Run("MaxDepth=2 emits both actors in order without leaking nested act", func(t *testing.T) {
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{MaxDepth: 2})
		require.NoError(t, err)

		got, err := tf.Transform(t.Context(), nestedJWT, baseChain)
		require.NoError(t, err)
		require.Len(t, got.GetEntities(), 3)

		assert.Equal(t, "tok-0-sub", got.GetEntities()[0].GetEphemeralId())

		act1 := got.GetEntities()[1]
		assert.Equal(t, "tok-0-act-1", act1.GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, act1.GetCategory())
		act1Claims := unpackClaimsMap(t, act1)
		assert.Equal(t, "tdfbot-npe", act1Claims["sub"])
		assert.Equal(t, float64(1), act1Claims["delegation_depth"])
		assert.NotContains(t, act1Claims, "act")

		act2 := got.GetEntities()[2]
		assert.Equal(t, "tok-0-act-2", act2.GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, act2.GetCategory())
		act2Claims := unpackClaimsMap(t, act2)
		assert.Equal(t, "gateway-npe", act2Claims["sub"])
		assert.Equal(t, float64(2), act2Claims["delegation_depth"])
	})
}

func TestDelegationTransformerRequireMayAct(t *testing.T) {
	tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{
		MaxDepth:      2,
		RequireMayAct: true,
	})
	require.NoError(t, err)

	baseChain := &entity.EntityChain{
		EphemeralId: "tok-0",
		Entities: []*entity.Entity{
			makeClaimsEntity(t, "tok-0-sub", map[string]any{"sub": "sarah.chen"}, entity.Entity_CATEGORY_SUBJECT),
		},
	}

	t.Run("missing may_act fails closed", func(t *testing.T) {
		raw := makeUnsignedJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{"sub": "tdfbot-npe"},
		})
		_, err := tf.Transform(t.Context(), raw, baseChain)
		require.ErrorIs(t, err, pkgers.ErrDelegationMayActRequired)
	})

	t.Run("mismatched may_act fails closed", func(t *testing.T) {
		raw := makeUnsignedJWT(t, map[string]any{
			"sub":     "sarah.chen",
			"may_act": map[string]any{"sub": "other-npe"},
			"act":     map[string]any{"sub": "tdfbot-npe"},
		})
		_, err := tf.Transform(t.Context(), raw, baseChain)
		require.ErrorIs(t, err, pkgers.ErrDelegationMayActRequired)
	})

	t.Run("empty may_act fails closed", func(t *testing.T) {
		raw := makeUnsignedJWT(t, map[string]any{
			"sub":     "sarah.chen",
			"may_act": map[string]any{},
			"act":     map[string]any{"sub": "tdfbot-npe"},
		})
		_, err := tf.Transform(t.Context(), raw, baseChain)
		require.ErrorIs(t, err, pkgers.ErrDelegationMayActRequired)
	})

	t.Run("matching may_act succeeds", func(t *testing.T) {
		raw := makeUnsignedJWT(t, map[string]any{
			"sub":     "sarah.chen",
			"may_act": map[string]any{"sub": "tdfbot-npe"},
			"act": map[string]any{
				"sub":       "tdfbot-npe",
				"spiffe_id": "spiffe://corp.example/ns/agents/sa/tdfbot",
			},
		})
		got, err := tf.Transform(t.Context(), raw, baseChain)
		require.NoError(t, err)
		require.Len(t, got.GetEntities(), 2)
		assert.Equal(t, "tok-0-act-1", got.GetEntities()[1].GetEphemeralId())
	})

	t.Run("nested act requires nested may_act", func(t *testing.T) {
		rawMissingNested := makeUnsignedJWT(t, map[string]any{
			"sub":     "sarah.chen",
			"may_act": map[string]any{"sub": "tdfbot-npe"},
			"act": map[string]any{
				"sub": "tdfbot-npe",
				"act": map[string]any{"sub": "gateway-npe"},
			},
		})
		_, err := tf.Transform(t.Context(), rawMissingNested, baseChain)
		require.ErrorIs(t, err, pkgers.ErrDelegationMayActRequired)

		rawWithNested := makeUnsignedJWT(t, map[string]any{
			"sub": "sarah.chen",
			"may_act": map[string]any{
				"sub":     "tdfbot-npe",
				"may_act": map[string]any{"sub": "gateway-npe"},
			},
			"act": map[string]any{
				"sub": "tdfbot-npe",
				"act": map[string]any{"sub": "gateway-npe"},
			},
		})
		got, err := tf.Transform(t.Context(), rawWithNested, baseChain)
		require.NoError(t, err)
		require.Len(t, got.GetEntities(), 3)
	})
}

func TestDelegationTransformerConfigAndMalformedInputs(t *testing.T) {
	t.Run("invalid configs fail", func(t *testing.T) {
		_, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{MaxDepth: -1})
		require.ErrorIs(t, err, pkgers.ErrDelegationInvalidConfig)

		_, err = pkgers.NewDelegationTransformer(pkgers.DelegationConfig{ActorCategory: "BOGUS"})
		require.ErrorIs(t, err, pkgers.ErrDelegationInvalidConfig)
	})

	t.Run("map config decoding works", func(t *testing.T) {
		tf, err := pkgers.NewDelegationTransformerFromConfig(map[string]any{
			"max_depth":         2,
			"actor_category":    "environment",
			"actor_claims_from": "custom_act",
			"require_may_act":   false,
		})
		require.NoError(t, err)

		raw := makeUnsignedJWT(t, map[string]any{
			"sub":        "sarah.chen",
			"custom_act": map[string]any{"sub": "custom-bot"},
		})
		got, err := tf.Transform(t.Context(), raw, &entity.EntityChain{EphemeralId: "tok-9"})
		require.NoError(t, err)
		require.Len(t, got.GetEntities(), 1)
		assert.Equal(t, "tok-9-act-1", got.GetEntities()[0].GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_ENVIRONMENT, got.GetEntities()[0].GetCategory())
	})

	t.Run("malformed JWT and act claims fail closed", func(t *testing.T) {
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{})
		require.NoError(t, err)
		chain := &entity.EntityChain{EphemeralId: "tok-0"}

		_, err = tf.Transform(t.Context(), "not-a-jwt", chain)
		require.ErrorIs(t, err, pkgers.ErrDelegationInvalidActClaim)

		stringActJWT := makeUnsignedJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": "tdfbot-npe",
		})
		_, err = tf.Transform(t.Context(), stringActJWT, chain)
		require.ErrorIs(t, err, pkgers.ErrDelegationInvalidActClaim)

		emptyActJWT := makeUnsignedJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{},
		})
		_, err = tf.Transform(t.Context(), emptyActJWT, chain)
		require.ErrorIs(t, err, pkgers.ErrDelegationInvalidActClaim)
	})
}
