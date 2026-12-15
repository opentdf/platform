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

func resourcePath(n *console.Node, parents []*console.Node) string {
	var path []string
	for _, p := range parents {
		if p.Kind == "namespace" && strings.HasPrefix(rowName(n), rowName(p)+" / ") {
			continue
		}
		path = append(path, rowName(p))
	}
	name := rowName(n)
	if n.Kind == "key" {
		name = keyName(n)
	}
	return strings.Join(append(path, name), " / ")
}

func overview(n *console.Node, parents []*console.Node) []string {
	name := rowName(n)
	if n.Kind == "key" {
		name = keyName(n)
	}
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

// Each group keeps its own operator. Keep set/group labels when more than
// one group exists, rather than implying an operator between separate groups.
func conditionSummary(c *console.Node) string {
	if c == nil {
		return "Condition unavailable"
	}
	var groups []string
	var title, op string
	var clauses []string
	flush := func() {
		if len(clauses) > 0 {
			text := strings.Join(clauses, "; ")
			if op != "" {
				text += " (" + op + ")"
			}
			if title != "" {
				text = title + ": " + text
			}
			groups = append(groups, text)
		}
		clauses = nil
	}
	for _, detail := range c.Details {
		line := safeText(detail)
		switch {
		case strings.HasPrefix(line, "Subject set "):
			flush()
			title, op, _ = strings.Cut(line, " (")
			op = strings.TrimPrefix(strings.TrimSuffix(op, ")"), "CONDITION_BOOLEAN_TYPE_ENUM_")
		case strings.HasPrefix(line, "Used by "), strings.HasPrefix(line, "Audit:"):
		default:
			clauses = append(clauses, line)
		}
	}
	flush()
	if len(groups) == 0 {
		return "Condition unavailable"
	}
	if len(groups) == 1 {
		return strings.TrimPrefix(groups[0], title+": ")
	}
	return strings.Join(groups, " · ")
}

func (d *inspector) mappingSummary(mapping *console.Node, qualified bool) string {
	if d.actions == nil {
		d.actions = make(map[string]int)
		for _, node := range d.snapshot.Nodes {
			if node != nil && node.Kind == "action" {
				d.actions[localActionName(rowName(node))]++
			}
		}
	}
	var value, condition *console.Node
	var actions []string
	for _, ref := range mapping.Links {
		target := d.snapshot.Nodes[ref]
		if target == nil {
			continue
		}
		switch target.Kind {
		case "value":
			value = target
		case "condition":
			condition = target
		case "action":
			name := rowName(target)
			if local := localActionName(name); target.NamespaceID == mapping.NamespaceID && d.actions[local] == 1 {
				name = local
			}
			actions = append(actions, shortIDs(name))
		}
	}
	if len(actions) == 0 {
		actions = append(actions, "Actions unavailable")
	}
	line := conditionSummary(condition) + " → " + strings.Join(actions, ", ")
	if qualified && value != nil {
		line = shortIDs(resourcePath(value, d.parents(value))) + ": " + line
	}
	return line
}
