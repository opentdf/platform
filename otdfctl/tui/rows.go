package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

func rowName(n *console.Node) string {
	if n == nil {
		return "?"
	}
	label := safeText(n.Label)
	if n.Kind == "kas" && (label == "" || strings.Contains(label, "://")) {
		if n.KASURI != "" {
			return safeEndpoint(n.KASURI)
		}
		if label != "" {
			return safeEndpoint(label)
		}
	}
	if label == "" {
		label = safeText(n.ID)
	}
	if label == "" {
		return "(unnamed)"
	}
	return label
}

// Only promote known display fields, never arbitrary details or provider configuration.
func rowField(n *console.Node, prefix string) string {
	for _, line := range n.Details {
		if value, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(safeText(value))
		}
	}
	return ""
}

func rowCount(count int, unit string) string {
	if count != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", count, unit)
}

func (m *model) rowLabel(n *console.Node) string {
	if n == nil {
		return ""
	}
	var nodes map[string]*console.Node
	if m.snapshot != nil {
		nodes = m.snapshot.Nodes
	}
	name := rowName(n)
	if n.Kind == "mapping" {
		return mappingRow(n, nodes, 0)
	}
	counts := make(map[string]int)
	for _, ref := range n.Links {
		if linked := nodes[ref]; linked != nil {
			counts[linked.Kind]++
		}
	}
	keys := rowCount(counts["key"], "key")
	var meta []string
	switch n.Kind {
	case "namespace":
		meta = append(meta, rowCount(len(n.Children), "attr"), keys)
	case "attribute":
		if rule := rowField(n, "Rule:"); rule != "" {
			name += " [" + strings.ToUpper(rule) + "]"
		}
		subjects := counts["mapping"]
		for _, ref := range n.Children {
			if child := nodes[ref]; child != nil && child.Kind == "value" {
				for _, link := range child.Links {
					if linked := nodes[link]; linked != nil && linked.Kind == "mapping" {
						subjects++
					}
				}
			}
		}
		meta = append(meta, rowCount(len(n.Children), "value"), fmt.Sprintf("%d subj", subjects), keys)
	case "value":
		meta = append(meta, fmt.Sprintf("%d subj", counts["mapping"]), keys)
	case "kas":
		meta = append(meta, rowCount(len(n.Children), "key"))
	case "key":
		if kid := safeText(n.KID); kid != "" {
			name = kid
		}
		if alg := strings.TrimPrefix(rowField(n, "Algorithm:"), "ALGORITHM_"); alg != "" {
			name += " " + alg
		}
		if n.Base {
			name += " [BASE]"
		}
		meta = append(meta, rowCount(counts["namespace"]+counts["attribute"]+counts["value"], "map"))
	case "condition", "action":
		meta = append(meta, rowCount(counts["mapping"], "mapping"))
		if n.DynamicUse {
			meta = append(meta, "dynamic use")
		}
	case "provider":
		meta = append(meta, keys)
	}
	if status := safeText(n.Status); status != "" {
		switch status {
		case "active":
			name += " ● active"
		case "rotated", "inactive":
			name += " ○ " + status
		default:
			name += " " + status
		}
	}
	if len(meta) == 0 {
		return name
	}
	return name + "  " + strings.Join(meta, " · ")
}

func mappingRow(n *console.Node, nodes map[string]*console.Node, width int) string {
	var value, condition *console.Node
	var actions []string
	for _, ref := range n.Links {
		linked := nodes[ref]
		if linked == nil {
			continue
		}
		switch linked.Kind {
		case "value":
			value = linked
		case "condition":
			condition = linked
		case "action":
			actions = append(actions, rowName(linked))
		}
	}
	path := rowName(n)
	scope := ""
	if value != nil {
		attr := nodes[value.Parent]
		var ns *console.Node
		if attr != nil {
			ns = nodes[attr.Parent]
		}
		scope = rowName(ns)
		path = scope + "/" + rowName(attr) + "/" + rowName(value)
	}
	cond := rowName(condition)
	suffix := ""
	if len(actions) > 0 {
		suffix = " [" + strings.Join(actions, ", ") + "]"
	}
	full := path + " ← " + cond + suffix
	// The drawer wraps full labels. Compact only single-line tree rows, keeping
	// the action list visible even when the condition is a qualified UUID.
	if width <= 0 || ansi.StringWidth(full) <= width {
		return full
	}
	if len(actions) > 0 {
		// Two mappings may refer to different scopes of the same action.
		// Check the whole inventory, not just the links on this mapping.
		counts := make(map[string]int)
		for _, node := range nodes {
			if node != nil && node.Kind == "action" {
				counts[localActionName(rowName(node))]++
			}
		}
		for i, action := range actions {
			if local := localActionName(action); counts[local] == 1 {
				actions[i] = local
			}
		}
		suffix = " [" + strings.Join(actions, ", ") + "]"
	}
	if scope != "" {
		cond = strings.TrimPrefix(cond, scope+" / ")
	}
	available := width - ansi.StringWidth(" ← "+suffix)
	if ansi.StringWidth(path+cond) <= available {
		return path + " ← " + cond + suffix
	}
	if available < 4 {
		return full
	}
	cond = ansi.Truncate(cond, min(9, available/2), "…")
	if scope != "" && ansi.StringWidth(path+cond) > available {
		path = strings.TrimPrefix(path, scope+"/")
	}
	path = ansi.Truncate(path, available-ansi.StringWidth(cond), "…")
	return path + " ← " + cond + suffix
}

func localActionName(label string) string {
	if _, local, ok := strings.Cut(label, " / "); ok && local != "" {
		return local
	}
	return label
}
