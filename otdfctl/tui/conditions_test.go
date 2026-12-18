package tui

import (
	"testing"

	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestConditionLiterals(t *testing.T) {
	for _, tc := range []struct {
		clause console.Clause
		want   string
	}{
		{console.Clause{Selector: ".clientId", Operator: "IN", Values: []string{"opentdf"}}, `clientId = "opentdf"`},
		{console.Clause{Selector: ".clientId", Operator: "IN", Values: []string{`  a, "b"\  `}}, `clientId = "  a, \"b\"\\  "`},
		{console.Clause{Selector: ".groups[]", Operator: "IN", Values: []string{"admin"}}, `.groups[] IN ["admin"]`},
		{console.Clause{Selector: ".realm.roles[]", Operator: "IN", Values: []string{"a, b", "", "12345678-1234-1234-1234-123456789012"}}, `.realm.roles[] IN ["a, b", "", "12345678-1234-1234-1234-123456789012"]`},
		{console.Clause{Selector: ".role", Operator: "87", Values: []string{"x\n\x1b[2J\u202e"}}, `role 87 ["x\n\x1b[2J\u202e"]`},
	} {
		n := &console.Node{SubjectSets: [][]console.ConditionGroup{{{Operator: "AND", Clauses: []console.Clause{tc.clause}}}}, Details: []string{"not a clause"}}
		require.Equal(t, tc.want, conditionSummary(n))
		require.Equal(t, tc.want, compactCondition(n))
	}
	require.Equal(t, "Condition unavailable", conditionSummary(&console.Node{Details: []string{".clientId IN [wrong]"}}))
	require.Equal(t, "Condition unavailable", compactCondition(nil))
}

func TestConditionGroupSemantics(t *testing.T) {
	n := &console.Node{SubjectSets: [][]console.ConditionGroup{
		{
			{Operator: "OR", Clauses: []console.Clause{
				{Selector: ".a", Operator: "IN", Values: []string{"x"}},
				{Selector: ".b", Operator: "NOT_IN", Values: []string{"y"}},
			}},
			{Operator: "AND", Clauses: []console.Clause{{Selector: ".c", Operator: "IN_CONTAINS", Values: []string{"z"}}}},
		},
		{{Operator: "AND", Clauses: []console.Clause{{Selector: ".d", Operator: "IN", Values: []string{"w"}}}}},
	}}
	require.Equal(t, `ALL OF (AND):
  • ALL OF (AND):
      • ANY OF (OR):
          • a = "x"
          • b not in ["y"]
      • c contains any of ["z"]
  • d = "w"`, conditionSummary(n))
	require.Equal(t, `(((a = "x" OR b not in ["y"]) AND c contains any of ["z"]) AND d = "w")`, compactCondition(n))
	n.SubjectSets[0][0].Operator = "88"
	require.Contains(t, compactCondition(n), `Group operator (88): (a = "x"; b not in ["y"])`)
}

func TestMappingPartsPreserveScope(t *testing.T) {
	nodes := map[string]*console.Node{
		"v": {Kind: "value"}, "c": {Kind: "condition"},
		"g": {Kind: "action", Label: "global / read"},
		"s": {Kind: "action", Label: "global / read", NamespaceID: "n"},
		"u": {Kind: "action", Label: "unknown namespace / write"},
	}
	v, c, a := mappingParts(&console.Node{Links: []string{"v", "missing", "g", "s", "c", "u"}}, nodes)
	require.Same(t, nodes["v"], v)
	require.Same(t, nodes["c"], c)
	require.Equal(t, "read, global / read, unknown namespace / write", a)
}

func TestSnapshotConditionLiteralRendering(t *testing.T) {
	clause := console.NewClause(".clientId", "IN", []string{"a\nb", "a b", `a\nb`})
	n := &console.Node{SubjectSets: [][]console.ConditionGroup{{{Operator: "AND", Clauses: []console.Clause{clause}}}}}
	const want = `clientId IN ["a\nb", "a b", "a\\nb"]`
	require.Equal(t, want, conditionSummary(n))
	require.Equal(t, want, compactCondition(n))
	n.SubjectSets[0][0].Clauses[0] = console.NewClause(".clientId", "IN", []string{"a\nb"})
	require.Equal(t, `clientId = "a\nb"`, conditionSummary(n))
}
