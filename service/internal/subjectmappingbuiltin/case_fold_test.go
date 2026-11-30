package subjectmappingbuiltin_test

import (
	"log/slog"
	"testing"

	"github.com/opentdf/platform/lib/flattening"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/service/internal/subjectmappingbuiltin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

func flattenProps(t *testing.T, props map[string]any) flattening.Flattened {
	t.Helper()
	f, err := flattening.Flatten(props)
	require.NoError(t, err)
	return f
}

func TestEvaluateCondition_CaseFolding(t *testing.T) {
	tests := []struct {
		name      string
		operator  policy.SubjectMappingOperatorEnum
		selector  string
		condVals  []string
		props     map[string]any
		wantExact bool
		wantFold  bool
	}{
		{
			name:      "IN uppercase claim vs lowercase condition",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:  ".clearance",
			condVals:  []string{"secret"},
			props:     map[string]any{"clearance": "SECRET"},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN mixed-case claim vs lowercase condition",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:  ".clearance",
			condVals:  []string{"top_secret"},
			props:     map[string]any{"clearance": "Top_Secret"},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN lowercase claim vs uppercase condition (both sides folded)",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:  ".clearance",
			condVals:  []string{"TOP_SECRET"},
			props:     map[string]any{"clearance": "top_secret"},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN unicode simple fold Greek sigma",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:  ".tag",
			condVals:  []string{"Σ"},
			props:     map[string]any{"tag": "ς"},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN unicode simple fold Kelvin sign",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:  ".unit",
			condVals:  []string{"k"},
			props:     map[string]any{"unit": "\u212a"},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN non-string claim remains non-matching under fold",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:  ".level",
			condVals:  []string{"42"},
			props:     map[string]any{"level": float64(42)},
			wantExact: false,
			wantFold:  false,
		},
		{
			name:      "IN_CONTAINS mixed-case claim contains lowercase substring",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:  ".roles[]",
			condVals:  []string{"top_secret"},
			props:     map[string]any{"roles": []any{"ROLE_Top_Secret_ANALYST"}},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN_CONTAINS lowercase claim contains uppercase substring",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:  ".roles[]",
			condVals:  []string{"SECRET"},
			props:     map[string]any{"roles": []any{"group:secret:reader"}},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN_CONTAINS unicode simple fold substring",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:  ".group",
			condVals:  []string{"σ"},
			props:     map[string]any{"group": "alpha-Σ-beta"},
			wantExact: false,
			wantFold:  true,
		},
		{
			name:      "IN_CONTAINS non-matching substring remains false under fold",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:  ".roles[]",
			condVals:  []string{"top_secret"},
			props:     map[string]any{"roles": []any{"ROLE_CONFIDENTIAL"}},
			wantExact: false,
			wantFold:  false,
		},
		{
			name:      "NOT_IN uppercase excluded claim fails under fold",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN,
			selector:  ".clearance",
			condVals:  []string{"restricted"},
			props:     map[string]any{"clearance": "RESTRICTED"},
			wantExact: true,
			wantFold:  false,
		},
		{
			name:      "NOT_IN mixed-case excluded claim fails under fold",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN,
			selector:  ".clearance",
			condVals:  []string{"Top_Secret"},
			props:     map[string]any{"clearance": "top_secret"},
			wantExact: true,
			wantFold:  false,
		},
		{
			name:      "NOT_IN non-matching claim succeeds under both exact and fold",
			operator:  policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN,
			selector:  ".clearance",
			condVals:  []string{"restricted"},
			props:     map[string]any{"clearance": "SECRET"},
			wantExact: true,
			wantFold:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cond := &policy.Condition{
				SubjectExternalSelectorValue: tc.selector,
				Operator:                     tc.operator,
				SubjectExternalValues:        tc.condVals,
			}
			entity := flattenProps(t, tc.props)

			gotDefault, err := subjectmappingbuiltin.EvaluateCondition(cond, entity)
			require.NoError(t, err)
			assert.Equal(t, tc.wantExact, gotDefault, "default (exact) mode mismatch")

			gotExact, err := subjectmappingbuiltin.EvaluateCondition(cond, entity, subjectmappingbuiltin.WithCaseFold(false))
			require.NoError(t, err)
			assert.Equal(t, tc.wantExact, gotExact, "explicit exact mode mismatch")

			gotFold, err := subjectmappingbuiltin.EvaluateCondition(cond, entity, subjectmappingbuiltin.WithCaseFold(true))
			require.NoError(t, err)
			assert.Equal(t, tc.wantFold, gotFold, "fold mode mismatch")
		})
	}
}

func TestEvaluateDynamicValueMappingsWithActions_CaseFolding(t *testing.T) {
	defFQN := "https://example.com/attr/clearance"
	valFQN := defFQN + "/value/top_secret"

	def := &policy.Attribute{
		Fqn:  defFQN,
		Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
	}
	mapping := &policy.DynamicValueMapping{
		AttributeDefinition: def,
		SubjectConditionSet: &policy.SubjectConditionSet{
			SubjectSets: []*policy.SubjectSet{
				{
					ConditionGroups: []*policy.ConditionGroup{
						{
							BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
							Conditions: []*policy.Condition{
								{
									SubjectExternalSelectorValue: ".org",
									Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
									SubjectExternalValues:        []string{"acme"},
								},
							},
						},
					},
				},
			},
		},
		ValueResolver: &policy.DynamicValueResolver{
			SubjectExternalSelectorValue: ".clearances[]",
			Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
		},
		Actions: []*policy.Action{{Name: "read"}},
	}

	byDef := subjectmappingbuiltin.DynamicValueMappingsByDefinitionFQN{defFQN: {mapping}}
	decisionable := map[string]*attributes.GetAttributeValuesByFqnsResponse_AttributeAndValue{
		valFQN: {
			Attribute: def,
			Value:     &policy.Value{Fqn: valFQN, Value: "top_secret"},
		},
	}

	props, err := structpb.NewStruct(map[string]any{
		"org":        "ACME",
		"clearances": []any{"Top_Secret"},
	})
	require.NoError(t, err)
	entity := &entityresolutionV2.EntityRepresentation{
		OriginalId:      "user-1",
		AdditionalProps: []*structpb.Struct{props},
	}

	gotExact, err := subjectmappingbuiltin.EvaluateDynamicValueMappingsWithActions(byDef, decisionable, entity, slog.Default())
	require.NoError(t, err)
	assert.Empty(t, gotExact)

	gotFold, err := subjectmappingbuiltin.EvaluateDynamicValueMappingsWithActions(
		byDef,
		decisionable,
		entity,
		slog.Default(),
		subjectmappingbuiltin.WithCaseFold(true),
	)
	require.NoError(t, err)
	require.Contains(t, gotFold, valFQN)
	require.Len(t, gotFold[valFQN], 1)
	assert.Equal(t, "read", gotFold[valFQN][0].GetName())
}
