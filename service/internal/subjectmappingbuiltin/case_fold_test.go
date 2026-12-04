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
		// wantASCII is the result under CaseFoldASCII ("fold").
		wantASCII bool
		// wantUnicode is the result under CaseFoldUnicode ("unicode_fold").
		wantUnicode bool
	}{
		{
			name:        "IN uppercase claim vs lowercase condition",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".clearance",
			condVals:    []string{"secret"},
			props:       map[string]any{"clearance": "SECRET"},
			wantExact:   false,
			wantASCII:   true,
			wantUnicode: true,
		},
		{
			name:        "IN mixed-case claim vs lowercase condition",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".clearance",
			condVals:    []string{"top_secret"},
			props:       map[string]any{"clearance": "Top_Secret"},
			wantExact:   false,
			wantASCII:   true,
			wantUnicode: true,
		},
		{
			name:        "IN lowercase claim vs uppercase condition (both sides folded)",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".clearance",
			condVals:    []string{"TOP_SECRET"},
			props:       map[string]any{"clearance": "top_secret"},
			wantExact:   false,
			wantASCII:   true,
			wantUnicode: true,
		},
		{
			name:        "IN unicode simple fold Greek sigma",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".tag",
			condVals:    []string{"Σ"},
			props:       map[string]any{"tag": "ς"},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: true,
		},
		{
			name:        "IN unicode simple fold Kelvin sign",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".unit",
			condVals:    []string{"k"},
			props:       map[string]any{"unit": "\u212a"},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: true,
		},
		{
			name:        "IN non-string claim remains non-matching under fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".level",
			condVals:    []string{"42"},
			props:       map[string]any{"level": float64(42)},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: false,
		},
		{
			name:        "IN_CONTAINS mixed-case claim contains lowercase substring",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:    ".roles[]",
			condVals:    []string{"top_secret"},
			props:       map[string]any{"roles": []any{"ROLE_Top_Secret_ANALYST"}},
			wantExact:   false,
			wantASCII:   true,
			wantUnicode: true,
		},
		{
			name:        "IN_CONTAINS lowercase claim contains uppercase substring",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:    ".roles[]",
			condVals:    []string{"SECRET"},
			props:       map[string]any{"roles": []any{"group:secret:reader"}},
			wantExact:   false,
			wantASCII:   true,
			wantUnicode: true,
		},
		{
			name:        "IN_CONTAINS unicode simple fold substring",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:    ".group",
			condVals:    []string{"σ"},
			props:       map[string]any{"group": "alpha-Σ-beta"},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: true,
		},
		{
			name:        "IN_CONTAINS non-matching substring remains false under fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:    ".roles[]",
			condVals:    []string{"top_secret"},
			props:       map[string]any{"roles": []any{"ROLE_CONFIDENTIAL"}},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: false,
		},
		{
			name:        "NOT_IN uppercase excluded claim fails under fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN,
			selector:    ".clearance",
			condVals:    []string{"restricted"},
			props:       map[string]any{"clearance": "RESTRICTED"},
			wantExact:   true,
			wantASCII:   false,
			wantUnicode: false,
		},
		{
			name:        "NOT_IN mixed-case excluded claim fails under fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN,
			selector:    ".clearance",
			condVals:    []string{"Top_Secret"},
			props:       map[string]any{"clearance": "top_secret"},
			wantExact:   true,
			wantASCII:   false,
			wantUnicode: false,
		},
		{
			name:        "IN long s claim matches only under unicode_fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".clearance",
			condVals:    []string{"secret"},
			props:       map[string]any{"clearance": "\u017fecret"},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: true,
		},
		{
			name:        "IN_CONTAINS Kelvin sign claim matches only under unicode_fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS,
			selector:    ".roles[]",
			condVals:    []string{"desk"},
			props:       map[string]any{"roles": []any{"help-des\u212a"}},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: true,
		},
		{
			name:        "IN ASCII letters fold under fold when non-ASCII bytes are identical",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".city",
			condVals:    []string{"m\u00fcnchen"},
			props:       map[string]any{"city": "M\u00fcnchen"},
			wantExact:   false,
			wantASCII:   true,
			wantUnicode: true,
		},
		{
			name:        "IN non-ASCII letters differing in case match only under unicode_fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
			selector:    ".city",
			condVals:    []string{"m\u00fcnchen"},
			props:       map[string]any{"city": "M\u00dcNCHEN"},
			wantExact:   false,
			wantASCII:   false,
			wantUnicode: true,
		},
		{
			name:        "NOT_IN non-matching claim succeeds under both exact and fold",
			operator:    policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN,
			selector:    ".clearance",
			condVals:    []string{"restricted"},
			props:       map[string]any{"clearance": "SECRET"},
			wantExact:   true,
			wantASCII:   true,
			wantUnicode: true,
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

			gotExact, err := subjectmappingbuiltin.EvaluateCondition(cond, entity, subjectmappingbuiltin.WithCaseMode(subjectmappingbuiltin.CaseExact))
			require.NoError(t, err)
			assert.Equal(t, tc.wantExact, gotExact, "explicit exact mode mismatch")

			gotASCII, err := subjectmappingbuiltin.EvaluateCondition(cond, entity, subjectmappingbuiltin.WithCaseMode(subjectmappingbuiltin.CaseFoldASCII))
			require.NoError(t, err)
			assert.Equal(t, tc.wantASCII, gotASCII, "ASCII fold mode mismatch")

			gotUnicode, err := subjectmappingbuiltin.EvaluateCondition(cond, entity, subjectmappingbuiltin.WithCaseMode(subjectmappingbuiltin.CaseFoldUnicode))
			require.NoError(t, err)
			assert.Equal(t, tc.wantUnicode, gotUnicode, "unicode fold mode mismatch")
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

	for _, mode := range []subjectmappingbuiltin.CaseMode{subjectmappingbuiltin.CaseFoldASCII, subjectmappingbuiltin.CaseFoldUnicode} {
		gotFold, err := subjectmappingbuiltin.EvaluateDynamicValueMappingsWithActions(
			byDef,
			decisionable,
			entity,
			slog.Default(),
			subjectmappingbuiltin.WithCaseMode(mode),
		)
		require.NoError(t, err)
		require.Contains(t, gotFold, valFQN)
		require.Len(t, gotFold[valFQN], 1)
		assert.Equal(t, "read", gotFold[valFQN][0].GetName())
	}
}
