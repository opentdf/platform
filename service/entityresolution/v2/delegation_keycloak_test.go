package entityresolution

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	otdfSDK "github.com/opentdf/platform/sdk"
	keycloak "github.com/opentdf/platform/service/entityresolution/keycloak/v2"
	access "github.com/opentdf/platform/service/internal/access/v2"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/config"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

const (
	kcTestAttrFQN  = "https://example.com/attr/clearance"
	kcTestValueFQN = "https://example.com/attr/clearance/value/secret"
)

// newMockKeycloak serves the token endpoint and the exact-username user search for alice.
func newMockKeycloak(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/tdf/protocol/openid-connect/token":
			_, _ = io.WriteString(w, `{"access_token":"dummy","token_type":"Bearer","expires_in":3600}`)
		case "/admin/realms/tdf/users":
			if r.URL.Query().Get("username") == "alice" {
				_, _ = io.WriteString(w, `[{"id":"alice-id","username":"alice"}]`)
				return
			}
			_, _ = io.WriteString(w, `[]`)
		default:
			t.Errorf("unexpected keycloak request: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

type kcTestPolicyStore struct{}

func (kcTestPolicyStore) ListAllAttributes(context.Context) ([]*policy.Attribute, error) {
	return []*policy.Attribute{{
		Id:     "attr-clearance",
		Fqn:    kcTestAttrFQN,
		Rule:   policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values: []*policy.Value{{Id: "val-secret", Value: "secret", Fqn: kcTestValueFQN}},
	}}, nil
}

// ListAllSubjectMappings entitles the keycloak user by .username and the actor by .sub.
func (kcTestPolicyStore) ListAllSubjectMappings(context.Context) ([]*policy.SubjectMapping, error) {
	mapping := func(id, selector, value string) *policy.SubjectMapping {
		return &policy.SubjectMapping{
			Id:             id,
			AttributeValue: &policy.Value{Id: "val-secret", Value: "secret", Fqn: kcTestValueFQN},
			Actions:        []*policy.Action{{Name: "read"}},
			SubjectConditionSet: &policy.SubjectConditionSet{
				SubjectSets: []*policy.SubjectSet{{
					ConditionGroups: []*policy.ConditionGroup{{
						BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
						Conditions: []*policy.Condition{{
							SubjectExternalSelectorValue: selector,
							Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
							SubjectExternalValues:        []string{value},
						}},
					}},
				}},
			},
		}
	}
	return []*policy.SubjectMapping{
		mapping("sm-user", ".username", "alice"),
		mapping("sm-actor", ".sub", "npe-client"),
	}, nil
}

func (kcTestPolicyStore) ListAllDynamicValueMappings(context.Context) ([]*policy.DynamicValueMapping, error) {
	return nil, nil
}

func (kcTestPolicyStore) ListAllRegisteredResources(context.Context) ([]*policy.RegisteredResource, error) {
	return nil, nil
}

func (kcTestPolicyStore) ListAllObligations(context.Context) ([]*policy.Obligation, error) {
	return nil, nil
}
func (kcTestPolicyStore) IsEnabled() bool              { return true }
func (kcTestPolicyStore) IsReady(context.Context) bool { return true }

type handlerAsERSClient struct {
	handler pkgers.Provider
}

func (c handlerAsERSClient) ResolveEntities(ctx context.Context, req *ersV2.ResolveEntitiesRequest) (*ersV2.ResolveEntitiesResponse, error) {
	return c.handler.ResolveEntities(ctx, req)
}

func (c handlerAsERSClient) CreateEntityChainsFromTokens(ctx context.Context, req *ersV2.CreateEntityChainsFromTokensRequest) (*ersV2.CreateEntityChainsFromTokensResponse, error) {
	return c.handler.CreateEntityChainsFromTokens(ctx, req)
}

// TestDelegationInKeycloakMode covers the default keycloak ERS mode, where the
// subject is a UserName entity resolved by keycloak and the delegation actor is an
// Entity_Claims entity that keycloak cannot resolve on its own.
func TestDelegationInKeycloakMode(t *testing.T) {
	server := newMockKeycloak(t)

	buildHandler := func(t *testing.T, transformers []map[string]any) pkgers.Provider {
		t.Helper()
		cfg := config.ServiceConfig{
			"url":          server.URL,
			"realm":        "tdf",
			"clientid":     "ers",
			"clientsecret": "secret",
		}
		if transformers != nil {
			cfg["chain_transformers"] = transformers
		}
		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config: cfg,
			Logger: logger.CreateTestLogger(),
			Tracer: noop.NewTracerProvider().Tracer("test"),
		})
		require.NoError(t, err)
		return handler
	}
	delegation := []map[string]any{{"name": pkgers.DelegationTransformerName}}

	decide := func(t *testing.T, handler pkgers.Provider, claims map[string]any) (*access.Decision, error) {
		t.Helper()
		pdp, err := access.NewJustInTimePDP(
			t.Context(),
			logger.CreateTestLogger(),
			&otdfSDK.SDK{EntityResolutionV2: handlerAsERSClient{handler: handler}},
			kcTestPolicyStore{},
			true,
			false,
			false,
		)
		require.NoError(t, err)
		return pdp.GetDecision(
			t.Context(),
			&authzV2.EntityIdentifier{Identifier: &authzV2.EntityIdentifier_Token{
				Token: &entity.Token{EphemeralId: "tok-0", Jwt: makeTestJWT(t, claims)},
			}},
			&policy.Action{Name: "read"},
			[]*authzV2.Resource{{
				EphemeralId: "res-1",
				Resource: &authzV2.Resource_AttributeValues_{
					AttributeValues: &authzV2.Resource_AttributeValues{Fqns: []string{kcTestValueFQN}},
				},
			}},
			nil,
			nil,
		)
	}

	delegatedClaims := func(actor string) map[string]any {
		return map[string]any{
			"azp":                "opentdf",
			"preferred_username": "alice",
			"act":                map[string]any{"sub": actor},
		}
	}

	t.Run("actor chain is emitted after the keycloak entities", func(t *testing.T) {
		handler := buildHandler(t, delegation)
		resp, err := handler.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
			Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: makeTestJWT(t, delegatedClaims("npe-client"))}},
		})
		require.NoError(t, err)
		require.Len(t, resp.GetEntityChains(), 1)
		entities := resp.GetEntityChains()[0].GetEntities()
		require.Len(t, entities, 3)
		assert.Equal(t, "opentdf", entities[0].GetClientId())
		assert.Equal(t, entity.Entity_CATEGORY_ENVIRONMENT, entities[0].GetCategory())
		assert.Equal(t, "alice", entities[1].GetUserName())
		assert.NotNil(t, entities[2].GetClaims())
		assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, entities[2].GetCategory())
	})

	t.Run("entitled user and entitled actor permit", func(t *testing.T) {
		decision, err := decide(t, buildHandler(t, delegation), delegatedClaims("npe-client"))
		require.NoError(t, err)
		assert.True(t, decision.AllPermitted)
	})

	t.Run("entitled user and unentitled actor deny", func(t *testing.T) {
		decision, err := decide(t, buildHandler(t, delegation), delegatedClaims("rogue-npe"))
		require.NoError(t, err)
		assert.False(t, decision.AllPermitted)
	})

	t.Run("without claims passthrough keycloak cannot resolve the actor", func(t *testing.T) {
		kcSVC, _ := keycloak.RegisterKeycloakERS(config.ServiceConfig{
			"url":          server.URL,
			"realm":        "tdf",
			"clientid":     "ers",
			"clientsecret": "secret",
		}, logger.CreateTestLogger(), nil)
		kcSVC.Tracer = noop.NewTracerProvider().Tracer("test")
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{})
		require.NoError(t, err)

		_, err = decide(t, pkgers.WrapWithChainTransformers(kcSVC, tf), delegatedClaims("npe-client"))
		require.Error(t, err)
	})

	t.Run("delegation off ignores act", func(t *testing.T) {
		decision, err := decide(t, buildHandler(t, nil), delegatedClaims("rogue-npe"))
		require.NoError(t, err)
		assert.True(t, decision.AllPermitted, "without the transformer only the user is evaluated")
	})
}
