package tui

import (
	"strings"

	"github.com/opentdf/platform/otdfctl/tui/console"
)

func keyName(n *console.Node) string {
	if n.KID != "" {
		return safeText(n.KID)
	}
	return rowName(n)
}

func inspectorName(n *console.Node) string {
	switch n.Kind {
	case "key":
		return keyName(n)
	case "action":
		return actionName(n)
	}
	return rowName(n)
}

func resourcePath(n *console.Node, parents []*console.Node) string {
	var path []string
	for _, p := range parents {
		if p.Kind == "namespace" && strings.HasPrefix(rowName(n), rowName(p)+" / ") {
			continue
		}
		path = append(path, rowName(p))
	}
	return strings.Join(append(path, inspectorName(n)), " / ")
}

func overview(n *console.Node, parents []*console.Node) []string {
	name := inspectorName(n)
	lines := []string{resourcePath(n, parents)}
	if n.FQN != "" {
		lines = append(lines, "FQN  "+safeText(n.FQN))
	}
	if n.KASURI != "" && name != safeEndpoint(n.KASURI) && (len(parents) == 0 || rowName(parents[0]) != safeEndpoint(n.KASURI)) {
		lines = append(lines, "KAS  "+safeEndpoint(n.KASURI))
	}
	var meta []string
	if rule := rowField(n, "Rule:"); rule != "" {
		meta = append(meta, "Rule  "+strings.ReplaceAll(strings.TrimPrefix(rule, "ATTRIBUTE_RULE_TYPE_ENUM_"), "_", " "))
	}
	if n.Status != "" {
		meta = append(meta, "Status  "+safeText(n.Status))
	}
	if n.Base {
		meta = append(meta, "Base key")
	}
	if len(meta) > 0 {
		lines = append(lines, strings.Join(meta, " · "))
	}
	if n.ID != "" && name != n.ID && !strings.HasSuffix(name, " / "+n.ID) {
		lines = append(lines, "ID  "+safeText(n.ID))
	}
	for _, detail := range n.Details {
		if strings.HasPrefix(detail, "Rule:") || n.Kind == "mapping" {
			continue
		}
		if n.Kind == "condition" && !strings.HasPrefix(detail, "Audit:") && !strings.HasPrefix(detail, "Used by ") {
			continue
		}
		if n.Kind == "key" {
			if alg, ok := strings.CutPrefix(detail, "Algorithm: "); ok {
				detail = "Algorithm  " + strings.ReplaceAll(treeAlgorithm(alg), "_", " ")
			}
			if mode, ok := strings.CutPrefix(detail, "Mode: "); ok {
				detail = "Mode  " + strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(mode, "KEY_MODE_"), "_", " "))
			}
		}
		lines = append(lines, plainLines(detail)...)
	}
	return lines
}

func (d *inspector) keyFallback() string {
	if len(d.snapshot.Warnings) > 0 {
		return "Key inventory incomplete"
	}
	for _, ref := range d.snapshot.Roots["key"] {
		if k := d.snapshot.Nodes[ref]; k != nil && k.Base {
			return "None — uses base key"
		}
	}
	return "None — no base key found"
}

func (d *inspector) mappingSummary(mapping *console.Node) string {
	value, condition, actions := mappingParts(mapping, d.snapshot.Nodes)
	line := "ALLOW  " + shortIDs(actions)
	if value != nil && d.selected != value {
		line = shortIDs(resourcePath(value, d.parents(value))) + "\n" + line
	}
	if condition != nil && d.selected == condition {
		return line
	}
	when := conditionSummary(condition)
	if strings.Contains(when, "\n") {
		line += "\nWHEN\n  " + strings.ReplaceAll(when, "\n", "\n  ")
	} else {
		line += "\nWHEN   " + when
	}

	return line
}
