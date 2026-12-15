package tui

import (
	"regexp"
	"strings"

	"github.com/opentdf/platform/otdfctl/tui/console"
)

func actionName(n *console.Node) string {
	name := rowName(n)
	if n != nil && n.NamespaceID == "" {
		return strings.TrimPrefix(name, "global / ")
	}
	return name
}

func mappingParts(mapping *console.Node, nodes map[string]*console.Node) (value, condition *console.Node, actions string) {
	var names []string
	if mapping != nil {
		for _, ref := range mapping.Links {
			target := nodes[ref]
			if target == nil {
				continue
			}
			switch target.Kind {
			case "value":
				value = target
			case "condition":
				condition = target
			case "action":
				names = append(names, actionName(target))
			}
		}
	}
	if len(names) == 0 {
		return value, condition, "Actions unavailable"
	}
	return value, condition, strings.Join(names, ", ")
}

func conditionSummary(c *console.Node) string { return renderCondition(c, false) }
func compactCondition(c *console.Node) string { return renderCondition(c, true) }

const unavailableCondition = "Condition unavailable"

// As in subjectmappingbuiltin.EvaluateSubjectSet, groups are conjunctive;
// subject sets are also conjunctive. Only clauses have a configurable join.
func renderCondition(c *console.Node, compact bool) string {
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
	op = safeText(op)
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

func renderClause(c console.Clause) string {
	selector := safeText(c.Selector)
	if selector == "" {
		return unavailableCondition
	}
	if simpleSelector.MatchString(selector) {
		selector = selector[1:]
	}
	values := c.QuotedValues()
	op := safeText(c.Operator)
	if op == "IN" && len(values) == 1 {
		return selector + " = " + values[0]
	}
	if op == "" {
		op = "UNSPECIFIED"
	}
	return selector + " " + op + " [" + strings.Join(values, ", ") + "]"
}
