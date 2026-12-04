package subjectmappingbuiltin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"
	"github.com/opentdf/platform/lib/flattening"
	"github.com/opentdf/platform/protocol/go/entityresolution"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"google.golang.org/protobuf/encoding/protojson"
)

// CaseMode selects how string claim values are compared against subject-condition values.
type CaseMode int

const (
	// CaseExact compares strings byte for byte. This is the default.
	CaseExact CaseMode = iota
	// CaseFoldASCII folds only ASCII letters (A-Z and a-z). Every other byte must match
	// exactly, so characters from other scripts never match an ASCII condition value.
	CaseFoldASCII
	// CaseFoldUnicode applies Unicode simple case folding (strings.EqualFold). It is not
	// ASCII-only: U+017F LATIN SMALL LETTER LONG S folds to "s" and U+212A KELVIN SIGN folds
	// to "k", so a claim like "\u017fecret" matches the condition value "secret". Use it only
	// when the compared claims are controlled by the identity provider, never with claims an
	// end user can set (display names, self-registered usernames or emails).
	CaseFoldUnicode
)

type evalConfig struct {
	caseMode CaseMode
}

// EvalOption configures subject-condition evaluation behavior.
type EvalOption func(*evalConfig)

// WithCaseMode sets how string claim values are compared for IN, IN_CONTAINS, and NOT_IN
// subject conditions and dynamic value resolvers. Folding applies to both sides of the
// comparison. Any mode other than CaseExact widens IN and IN_CONTAINS matching (and narrows
// NOT_IN); see CaseFoldUnicode for the cross-script risk of Unicode folding.
func WithCaseMode(mode CaseMode) EvalOption {
	return func(c *evalConfig) {
		c.caseMode = mode
	}
}

func buildEvalConfig(opts []EvalOption) evalConfig {
	var cfg evalConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func SubjectMappingBuiltin() {
	rego.RegisterBuiltin2(&rego.Function{
		Name:             "subjectmapping.resolve",
		Decl:             types.NewFunction(types.Args(types.A, types.A), types.A),
		Memoize:          true,
		Nondeterministic: true,
	}, func(_ rego.BuiltinContext, a, b *ast.Term) (*ast.Term, error) {
		slog.Debug("subject mapping plugin invoked")

		// input handling
		var attributeMappingsMap map[string]string
		attributeMappings := map[string]*attributes.GetAttributeValuesByFqnsResponse_AttributeAndValue{}
		var entityRepresentationsString string
		var entityRepresentations entityresolution.ResolveEntitiesResponse

		if err := ast.As(a.Value, &attributeMappingsMap); err != nil {
			return nil, err
		} else if err := ast.As(b.Value, &entityRepresentationsString); err != nil {
			return nil, err
		}

		entityRepresentationsBytes := []byte(entityRepresentationsString)
		err := protojson.Unmarshal(entityRepresentationsBytes, &entityRepresentations)
		if err != nil {
			return nil, err
		}

		// need to do extra conversion for pbjson within map
		for k, v := range attributeMappingsMap {
			tempAttributeMappings := attributes.GetAttributeValuesByFqnsResponse_AttributeAndValue{}
			attributeMappings[k] = &tempAttributeMappings
			err := protojson.Unmarshal([]byte(v), &tempAttributeMappings)
			if err != nil {
				slog.Debug("error with protojson unmarshal")
				return nil, err
			}
			attributeMappings[k] = &tempAttributeMappings
		}

		// do the mapping evaluation
		res, err := EvaluateSubjectMappingMultipleEntities(attributeMappings, entityRepresentations.GetEntityRepresentations())
		if err != nil {
			return nil, err
		}

		// output handling
		respBytes, err := json.Marshal(res)
		if err != nil {
			return nil, err
		}
		reader := bytes.NewReader(respBytes)
		v, err := ast.ValueFromReader(reader)
		if err != nil {
			return nil, err
		}

		return ast.NewTerm(v), nil
	},
	)
}

func EvaluateSubjectMappingMultipleEntities(attributeMappings map[string]*attributes.GetAttributeValuesByFqnsResponse_AttributeAndValue, entityRepresentations []*entityresolution.EntityRepresentation) (map[string][]string, error) {
	results := make(map[string][]string)
	for _, er := range entityRepresentations {
		entitlements, err := EvaluateSubjectMappings(attributeMappings, er)
		if err != nil {
			return nil, err
		}
		results[er.GetOriginalId()] = entitlements
	}

	return results, nil
}

func EvaluateSubjectMappings(attributeMappings map[string]*attributes.GetAttributeValuesByFqnsResponse_AttributeAndValue, entityRepresentation *entityresolution.EntityRepresentation) ([]string, error) {
	// for now just look at first entity
	// We only provide one input to ERS to resolve
	jsonEntities := entityRepresentation.GetAdditionalProps()
	entitlementsSet := make(map[string]bool)
	entitlements := []string{}
	for _, entity := range jsonEntities {
		flattenedEntity, err := flattening.Flatten(entity.AsMap())
		if err != nil {
			return nil, fmt.Errorf("failure to flatten entity in subject mapping builtin: %w", err)
		}
		for attr, mapping := range attributeMappings {
			// subject mapping results or-ed togethor
			mappingResult := false
			for _, subjectMapping := range mapping.GetValue().GetSubjectMappings() {
				subjectMappingResult := true
				for _, subjectSet := range subjectMapping.GetSubjectConditionSet().GetSubjectSets() {
					subjectSetConditionResult, err := EvaluateSubjectSet(subjectSet, flattenedEntity)
					if err != nil {
						return nil, err
					}
					// update the result for the subject mapping
					subjectMappingResult = subjectMappingResult && subjectSetConditionResult
					// if one subject condition set fails, subject mapping fails
					if !subjectSetConditionResult {
						break
					}
				}
				// update the result for the attribute mapping
				mappingResult = mappingResult || subjectMappingResult
				// if we find one subject mapping that is true then attribute should be mapped
				if mappingResult {
					break
				}
			}
			if mappingResult {
				entitlementsSet[attr] = true
			}
		}
	}
	for k := range entitlementsSet {
		entitlements = append(entitlements, k)
	}
	return entitlements, nil
}

func EvaluateSubjectSet(subjectSet *policy.SubjectSet, entity flattening.Flattened, opts ...EvalOption) (bool, error) {
	return evaluateSubjectSet(subjectSet, entity, buildEvalConfig(opts))
}

func evaluateSubjectSet(subjectSet *policy.SubjectSet, entity flattening.Flattened, cfg evalConfig) (bool, error) {
	// condition groups anded together
	subjectSetConditionResult := true
	for _, conditionGroup := range subjectSet.GetConditionGroups() {
		conditionGroupResult, err := evaluateConditionGroup(conditionGroup, entity, cfg)
		if err != nil {
			return false, err
		}
		// update the subject condition set result
		// and together with previous condition group results
		subjectSetConditionResult = subjectSetConditionResult && conditionGroupResult
		// if one condition group fails, subject condition set fails
		if !subjectSetConditionResult {
			break
		}
	}
	return subjectSetConditionResult, nil
}

func EvaluateConditionGroup(conditionGroup *policy.ConditionGroup, entity flattening.Flattened, opts ...EvalOption) (bool, error) {
	return evaluateConditionGroup(conditionGroup, entity, buildEvalConfig(opts))
}

func evaluateConditionGroup(conditionGroup *policy.ConditionGroup, entity flattening.Flattened, cfg evalConfig) (bool, error) {
	// get boolean operator for condition group
	var conditionGroupResult bool
	switch conditionGroup.GetBooleanOperator() {
	case policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND:
		conditionGroupResult = true
	case policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_OR:
		conditionGroupResult = false
	case policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_UNSPECIFIED:
		return false, errors.New("unspecified condition group boolean operator: " + conditionGroup.GetBooleanOperator().String())
	default:
		// unsupported boolean operator
		return false, errors.New("unsupported condition group boolean operator: " + conditionGroup.GetBooleanOperator().String())
	}

ConditionEval:
	for _, condition := range conditionGroup.GetConditions() {
		conditionResult, err := evaluateCondition(condition, entity, cfg)
		if err != nil {
			return false, err
		}
		switch conditionGroup.GetBooleanOperator() {
		case policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND:
			// update result for condition group
			conditionGroupResult = conditionGroupResult && conditionResult
			// if we find a false condition, whole group is false bc AND
			if !conditionGroupResult {
				break ConditionEval
			}
		case policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_OR:
			// update result for condition group
			conditionGroupResult = conditionGroupResult || conditionResult
			// if we find a true condition, whole group is true bc OR
			if conditionGroupResult {
				break ConditionEval
			}
		case policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_UNSPECIFIED:
			return false, errors.New("unspecified condition group boolean operator: " + conditionGroup.GetBooleanOperator().String())
		default:
			// unsupported boolean operator
			return false, errors.New("unsupported condition group boolean operator: " + conditionGroup.GetBooleanOperator().String())
		}
	}
	return conditionGroupResult, nil
}

func EvaluateCondition(condition *policy.Condition, entity flattening.Flattened, opts ...EvalOption) (bool, error) {
	return evaluateCondition(condition, entity, buildEvalConfig(opts))
}

func evaluateCondition(condition *policy.Condition, entity flattening.Flattened, cfg evalConfig) (bool, error) {
	mappedValues := flattening.GetFromFlattened(entity, condition.GetSubjectExternalSelectorValue())
	// slog.Debug("mapped values", "", mappedValues)
	result := false
	switch condition.GetOperator() {
	case policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN:
		// slog.Debug("the operator is IN")
		for _, possibleValue := range condition.GetSubjectExternalValues() {
			// slog.Debug("possible value", "", possibleValue)
			for _, mappedValue := range mappedValues {
				// slog.Debug("comparing values: ", "possible=", possibleValue, "mapped=", mappedValue)
				if matchConditionValue(possibleValue, mappedValue, cfg.caseMode) {
					// slog.Debug("comparison true")
					result = true
					break
				}
			}
			if result {
				break
			}
		}
	case policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN:
		notInResult := true
		for _, possibleValue := range condition.GetSubjectExternalValues() {
			for _, mappedValue := range mappedValues {
				// slog.Debug("comparing values: ", "possible=", possibleValue, "mapped=", mappedValue)
				if matchConditionValue(possibleValue, mappedValue, cfg.caseMode) {
					// slog.Debug("comparison true")
					notInResult = false
					break
				}
			}
			if !notInResult {
				break
			}
		}
		if notInResult {
			result = true
		}
	case policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN_CONTAINS:
		// slog.Debug("the operator is CONTAINS")
		for _, possibleValue := range condition.GetSubjectExternalValues() {
			// slog.Debug("possible value", "", possibleValue)
			for _, mappedValue := range mappedValues {
				mappedValueStr := fmt.Sprintf("%v", mappedValue)
				// slog.Debug("comparing values: ", "possible=", possibleValue, "mapped=", mappedValueStr)
				if matchConditionContains(mappedValueStr, possibleValue, cfg.caseMode) {
					result = true
					break
				}
			}
			if result {
				break
			}
		}
	case policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_UNSPECIFIED:
		// unspecified subject mapping operator
		return false, errors.New("unspecified subject mapping operator: " + condition.GetOperator().String())
	default:
		// unsupported subject mapping operator
		return false, errors.New("unsupported subject mapping operator: " + condition.GetOperator().String())
	}
	return result, nil
}

func matchConditionValue(possibleValue string, mappedValue any, mode CaseMode) bool {
	if mode == CaseExact {
		return possibleValue == mappedValue
	}
	mappedStr, ok := mappedValue.(string)
	if !ok {
		return false
	}
	return equalCase(possibleValue, mappedStr, mode)
}

func equalCase(a, b string, mode CaseMode) bool {
	switch mode {
	case CaseFoldASCII:
		return equalFoldASCII(a, b)
	case CaseFoldUnicode:
		return strings.EqualFold(a, b)
	case CaseExact:
	}
	return a == b
}

func matchConditionContains(haystack, needle string, mode CaseMode) bool {
	switch mode {
	case CaseFoldASCII:
		return strings.Contains(toLowerASCII(haystack), toLowerASCII(needle))
	case CaseFoldUnicode:
		return containsFold(haystack, needle)
	case CaseExact:
	}
	return strings.Contains(haystack, needle)
}

// equalFoldASCII reports whether a and b are equal when only ASCII letters are folded.
// Non-ASCII bytes must match exactly.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

// toLowerASCII lowercases ASCII letters only and leaves every other byte unchanged, so byte
// offsets and UTF-8 sequences are preserved.
func toLowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = lowerASCII(c)
	}
	return string(b)
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// containsFold reports whether substr is within s under Unicode simple case folding,
// matching strings.EqualFold semantics on every contiguous rune window of s.
func containsFold(s, substr string) bool {
	if substr == "" {
		return true
	}
	substrRunes := utf8.RuneCountInString(substr)
	start, end := 0, 0
	for range substrRunes {
		if end >= len(s) {
			return false
		}
		_, width := utf8.DecodeRuneInString(s[end:])
		end += width
	}
	for {
		if strings.EqualFold(s[start:end], substr) {
			return true
		}
		if end >= len(s) {
			return false
		}
		_, startWidth := utf8.DecodeRuneInString(s[start:])
		start += startWidth
		_, endWidth := utf8.DecodeRuneInString(s[end:])
		end += endWidth
	}
}
