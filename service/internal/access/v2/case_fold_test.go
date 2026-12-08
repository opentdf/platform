package access

import (
	"testing"

	authz "github.com/opentdf/platform/protocol/go/authorization/v2"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	attrs "github.com/opentdf/platform/protocol/go/policy/attributes"
	otdfSDK "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/subjectmappingbuiltin"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestPolicyDecisionPoint_SubjectConditionCaseFolding(t *testing.T) {
	const ns = "example.com"
	defFQN := createAttrFQN(ns, "clearance")
	secretFQN := createAttrValueFQN(ns, "clearance", "secret")
	topSecretFQN := createAttrValueFQN(ns, "clearance", "top_secret")
	publicFQN := createAttrValueFQN(ns, "clearance", "public")
	namespace := &policy.Namespace{Name: ns, Fqn: "https://" + ns}

	attr := &policy.Attribute{
		Fqn:       defFQN,
		Rule:      policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		Namespace: namespace,
		Values: []*policy.Value{
			{Fqn: secretFQN, Value: "secret"},
			{Fqn: topSecretFQN, Value: "top_secret"},
			{Fqn: publicFQN, Value: "public"},
		},
	}

	makeSM := func(valFQN, valName, selector string, op policy.SubjectMappingOperatorEnum, condVals ...string) *policy.SubjectMapping {
		return &policy.SubjectMapping{
			AttributeValue: &policy.Value{Fqn: valFQN, Value: valName},
			Actions:        []*policy.Action{{Name: "read"}},
			Namespace:      namespace,
			SubjectConditionSet: &policy.SubjectConditionSet{
				SubjectSets: []*policy.SubjectSet{
					{
						ConditionGroups: []*policy.ConditionGroup{
							{
								BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
								Conditions: []*policy.Condition{
									{
										SubjectExternalSelectorValue: selector,
										Operator:                     op,
										SubjectExternalValues:        condVals,
									},
								},
							},
						},
					},
				},
			},
		}
	}

	subjectMappings := []*policy.SubjectMapping{
		makeSM(secretFQN, "secret", ".clearance", policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN, "secret"),
		makeSM(topSecretFQN, "top_secret", ".roles[]", policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS, "top_secret"),
		makeSM(publicFQN, "public", ".status", policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN, "suspended"),
	}

	exactPDP, err := NewPolicyDecisionPoint(
		t.Context(),
		logger.CreateTestLogger(),
		[]*policy.Attribute{attr},
		subjectMappings,
		nil,
		false,
		false,
	)
	require.NoError(t, err)

	foldPDP, err := NewPolicyDecisionPoint(
		t.Context(),
		logger.CreateTestLogger(),
		[]*policy.Attribute{attr},
		subjectMappings,
		nil,
		false,
		false,
		WithSubjectConditionCaseMode(subjectmappingbuiltin.CaseFoldASCII),
	)
	require.NoError(t, err)

	makeEntity := func(id string, props map[string]any) *entityresolutionV2.EntityRepresentation {
		s, sErr := structpb.NewStruct(props)
		require.NoError(t, sErr)
		return &entityresolutionV2.EntityRepresentation{
			OriginalId:      id,
			AdditionalProps: []*structpb.Struct{s},
		}
	}

	tests := []struct {
		name        string
		entity      *entityresolutionV2.EntityRepresentation
		resourceFQN string
		wantExact   bool
		wantFold    bool
	}{
		{
			name:        "IN uppercase federated claim SECRET vs secret",
			entity:      makeEntity("user-secret", map[string]any{"clearance": "SECRET"}),
			resourceFQN: secretFQN,
			wantExact:   false,
			wantFold:    true,
		},
		{
			name:        "IN_CONTAINS mixed-case federated claim Top_Secret vs top_secret",
			entity:      makeEntity("user-ts", map[string]any{"roles": []any{"ROLE_Top_Secret_READER"}}),
			resourceFQN: topSecretFQN,
			wantExact:   false,
			wantFold:    true,
		},
		{
			name:        "NOT_IN uppercase excluded claim SUSPENDED vs suspended denied under fold",
			entity:      makeEntity("user-suspended", map[string]any{"status": "SUSPENDED"}),
			resourceFQN: publicFQN,
			wantExact:   true,
			wantFold:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := []*authz.Resource{createAttributeValueResource("r1", tc.resourceFQN)}

			decExact, _, err := exactPDP.GetDecision(t.Context(), tc.entity, &policy.Action{Name: "read"}, res)
			require.NoError(t, err)
			assert.Equal(t, tc.wantExact, decExact.AllPermitted, "exact mode decision mismatch")

			decFold, _, err := foldPDP.GetDecision(t.Context(), tc.entity, &policy.Action{Name: "read"}, res)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFold, decFold.AllPermitted, "fold mode decision mismatch")
		})
	}

	t.Run("GetEntitlements respects subjectConditionCaseFold", func(t *testing.T) {
		entity := makeEntity("user-ent", map[string]any{
			"clearance": "SECRET",
			"status":    "SUSPENDED",
		})

		entExact, err := exactPDP.GetEntitlements(t.Context(), []*entityresolutionV2.EntityRepresentation{entity}, nil, false)
		require.NoError(t, err)
		require.Len(t, entExact, 1)
		assert.NotContains(t, entExact[0].GetActionsPerAttributeValueFqn(), secretFQN)
		assert.Contains(t, entExact[0].GetActionsPerAttributeValueFqn(), publicFQN)

		entFold, err := foldPDP.GetEntitlements(t.Context(), []*entityresolutionV2.EntityRepresentation{entity}, nil, false)
		require.NoError(t, err)
		require.Len(t, entFold, 1)
		assert.Contains(t, entFold[0].GetActionsPerAttributeValueFqn(), secretFQN)
		assert.NotContains(t, entFold[0].GetActionsPerAttributeValueFqn(), publicFQN)
	})
}

func TestJustInTimePDP_SubjectConditionCaseFolding(t *testing.T) {
	definitionFQN := "https://example.com/attr/clearance"
	valueFQN := definitionFQN + "/value/secret"

	buildJITPDP := func(mode subjectmappingbuiltin.CaseMode, cached bool) *JustInTimePDP {
		sm := &policy.SubjectMapping{
			Id:             "sm-1",
			AttributeValue: &policy.Value{Fqn: valueFQN, Value: "secret"},
			Actions:        []*policy.Action{{Name: "read"}},
			SubjectConditionSet: &policy.SubjectConditionSet{
				SubjectSets: []*policy.SubjectSet{{
					ConditionGroups: []*policy.ConditionGroup{{
						BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
						Conditions: []*policy.Condition{{
							SubjectExternalSelectorValue: ".clearance",
							Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
							SubjectExternalValues:        []string{"secret"},
						}},
					}},
				}},
			},
		}

		attrClient := &fakeAttributesClient{
			respFunc: func(_ *attrs.GetEntitleableAttributesByFqnsRequest) (*attrs.GetEntitleableAttributesByFqnsResponse, error) {
				return &attrs.GetEntitleableAttributesByFqnsResponse{
					Definitions: map[string]*attrs.GetEntitleableAttributesByFqnsResponse_EntitleableDefinition{
						definitionFQN: {Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF},
					},
					FqnEntitleableAttributes: map[string]*attrs.GetEntitleableAttributesByFqnsResponse_EntitleableAttribute{
						valueFQN: {
							DefinitionFqn: definitionFQN,
							Value: &attrs.GetEntitleableAttributesByFqnsResponse_EntitleableValue{
								Fqn:             valueFQN,
								ValueId:         "val-1",
								SubjectMappings: []*policy.SubjectMapping{sm},
							},
						},
					},
				}, nil
			},
		}

		props, err := structpb.NewStruct(map[string]any{"clearance": "SECRET"})
		require.NoError(t, err)
		ers := &recordingERSV2Client{
			resolveResponse: &entityresolutionV2.ResolveEntitiesResponse{
				EntityRepresentations: []*entityresolutionV2.EntityRepresentation{{
					OriginalId:      "federated-user",
					AdditionalProps: []*structpb.Struct{props},
				}},
			},
		}

		var store EntitlementPolicyStore
		if cached {
			store = &decisionPolicyStore{
				enabled: true,
				ready:   true,
				attributes: []*policy.Attribute{{
					Fqn:    definitionFQN,
					Rule:   policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
					Values: []*policy.Value{{Fqn: valueFQN, Value: "secret"}},
				}},
				subjectMappings: []*policy.SubjectMapping{sm},
			}
		}

		pdp, err := NewJustInTimePDP(
			t.Context(),
			logger.CreateTestLogger(),
			&otdfSDK.SDK{
				Attributes:          attrClient,
				EntityResolutionV2:  ers,
				RegisteredResources: emptyRegisteredResourcesClient{},
				Obligations:         emptyObligationsClient{},
			},
			store,
			cached, // allowDirectEntitlements=true triggers buildFullPolicyPDP when cached
			false,
			false,
			WithSubjectConditionCaseMode(mode),
		)
		require.NoError(t, err)
		return pdp
	}

	for _, mode := range []struct {
		name   string
		cached bool
	}{
		{name: "uncached targeted path", cached: false},
		{name: "cached full policy path", cached: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			exactDecision, err := buildJITPDP(subjectmappingbuiltin.CaseExact, mode.cached).GetDecision(
				t.Context(),
				entityChainIdentifier(),
				&policy.Action{Name: "read"},
				attrValueResource(valueFQN),
				nil,
				nil,
			)
			require.NoError(t, err)
			assert.False(t, exactDecision.AllPermitted, "exact mode should deny uppercase SECRET against secret")

			foldDecision, err := buildJITPDP(subjectmappingbuiltin.CaseFoldASCII, mode.cached).GetDecision(
				t.Context(),
				entityChainIdentifier(),
				&policy.Action{Name: "read"},
				attrValueResource(valueFQN),
				nil,
				nil,
			)
			require.NoError(t, err)
			assert.True(t, foldDecision.AllPermitted, "fold mode should permit uppercase SECRET against secret")
		})
	}
}
