package console

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/charmbracelet/x/ansi"
)

// SafeText rejects terminal controls, escape sequences, and invisible format
// characters even when a remote server violates the display-safe contract.
func SafeText(s string) string {
	s = ansi.Strip(s)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

// CompactCondition formats a condition as a single expression for lists and access results.
func CompactCondition(c *Node) string { return renderCondition(c, true) }

// ConditionSummary formats nested boolean groups for the inspector.
func ConditionSummary(c *Node) string { return renderCondition(c, false) }

const unavailableCondition = "Condition unavailable"

// As in subjectmappingbuiltin.EvaluateSubjectSet, groups are conjunctive;
// subject sets are also conjunctive. Only clauses have a configurable join.
func renderCondition(c *Node, compact bool) string {
	if c == nil {
		return unavailableCondition
	}
	var sets []string
	for _, set := range c.SubjectSets {
		var groups []string
		for _, group := range set {
			var clauses []string
			for _, clause := range group.Clauses {
				clauses = append(clauses, renderClause(clause))
			}
			groups = append(groups, conditionJoin(group.Operator, clauses, compact))
		}
		sets = append(sets, conditionJoin("AND", groups, compact))
	}
	return conditionJoin("AND", sets, compact)
}

func conditionJoin(op string, terms []string, compact bool) string {
	if len(terms) == 0 {
		return unavailableCondition
	}
	op = SafeText(op)
	if len(terms) == 1 && (op == "AND" || op == "OR" || op == "") {
		return terms[0]
	}
	var title string
	switch op {
	case "AND":
		title = "ALL OF (AND):"
	case "OR":
		title = "ANY OF (OR):"
	default:
		if op == "" {
			op = "UNSPECIFIED"
		}
		title = "Group operator (" + op + "):"
		if compact {
			return title + " (" + strings.Join(terms, "; ") + ")"
		}
	}
	if compact {
		return "(" + strings.Join(terms, " "+op+" ") + ")"
	}
	var block strings.Builder
	block.WriteString(title)
	for _, term := range terms {
		block.WriteString("\n  • ")
		block.WriteString(strings.ReplaceAll(term, "\n", "\n    "))
	}
	return block.String()
}

var simpleSelector = regexp.MustCompile(`^\.[a-zA-Z_][a-zA-Z0-9_]*$`)

func renderClause(c Clause) string {
	raw := ansi.Strip(c.Selector)
	selector := SafeText(raw)
	if selector != raw {
		selector = strconv.QuoteToASCII(raw)
	}
	if selector == "" {
		return unavailableCondition
	}
	if simpleSelector.MatchString(selector) {
		selector = selector[1:]
	}
	values := c.QuotedValues()
	op := SafeText(c.Operator)
	// Preserve membership for selectors that can yield a stream of values.
	if op == "IN" && len(values) == 1 && !strings.ContainsAny(selector, "[]|,") {
		return selector + " = " + values[0]
	}
	switch op {
	case "NOT_IN":
		op = "not in"
	case "IN_CONTAINS":
		op = "contains any of"
	case "":
		op = "UNSPECIFIED"
	}
	return selector + " " + op + " [" + strings.Join(values, ", ") + "]"
}
