package tui

import (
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

func conditionSummary(c *console.Node) string { return console.ConditionSummary(c) }
func compactCondition(c *console.Node) string { return console.CompactCondition(c) }
