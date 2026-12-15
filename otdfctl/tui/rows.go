package tui

import (
	"fmt"
	"strconv"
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

type rowFields struct {
	name, rule, algorithm, mode, status, maps string
	meta                                      []string
}

func treeAlgorithm(raw string) string {
	alg := strings.TrimPrefix(raw, "ALGORITHM_")
	switch alg {
	case "EC_SECP256R1", "EC_P256":
		return "EC P-256"
	case "EC_SECP384R1", "EC_P384":
		return "EC P-384"
	case "EC_SECP521R1", "EC_P521":
		return "EC P-521"
	default:
		return alg
	}
}

func (m *model) describeRow(n *console.Node) rowFields {
	var nodes map[string]*console.Node
	if m.snapshot != nil {
		nodes = m.snapshot.Nodes
	}
	f := rowFields{name: rowName(n)}
	if n.Status == "rotated" || n.Status == "inactive" {
		f.status = n.Status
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
			f.rule = strings.ToUpper(rule)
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
			f.name = kid
		}
		f.algorithm = treeAlgorithm(rowField(n, "Algorithm:"))
		f.mode = strings.TrimPrefix(safeText(n.KeyMode), "KEY_MODE_")
		if f.mode == "" {
			f.mode = strings.TrimPrefix(rowField(n, "Mode:"), "KEY_MODE_")
		}
		assignments := counts["namespace"] + counts["attribute"] + counts["value"]
		f.maps = strconv.Itoa(assignments)
		meta = append(meta, rowCount(assignments, "map"))
	case "condition", "action":
		if n.Kind == "action" {
			f.name = actionName(n)
		}
		meta = append(meta, rowCount(counts["mapping"], "mapping"))
		if n.DynamicUse {
			meta = append(meta, "dynamic use")
		}
	case "provider":
		meta = append(meta, keys)
	}
	f.meta = meta
	return f
}

func mappingPath(value *console.Node, nodes map[string]*console.Node, width int) string {
	if value == nil {
		return "?"
	}
	path := shortIDs(rowName(value))
	attr := nodes[value.Parent]
	if attr == nil {
		return path
	}
	path = shortIDs(rowName(attr)) + "/" + path
	if ns := nodes[attr.Parent]; ns != nil {
		qualified := shortIDs(rowName(ns)) + "/" + path
		if ansi.StringWidth(qualified) <= width {
			return qualified
		}
	}
	return path
}
