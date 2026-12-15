package tui

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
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
			if n.Kind == "provider" && prefix == "Manager:" {
				return managerLabel(strings.TrimSpace(ansi.Strip(value)))
			}
			return strings.TrimSpace(safeText(value))
		}
	}
	return ""
}

var managerIdentifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
var managerHost = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Only display the origin of a recognized HTTP(S) endpoint. Parsing alone
// also accepts arbitrary schemes and punctuation in the hostname.
func managerEndpoint(value string) string {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.HasSuffix(u.Host, ":") {
		return "[redacted]"
	}
	host := u.Hostname()
	if len(host) > 253 || (!managerHost.MatchString(host) && net.ParseIP(host) == nil) {
		return "[redacted]"
	}
	if port := u.Port(); port != "" {
		if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
			return "[redacted]"
		}
	}
	return safeEndpoint(value)
}

// Manager is a string, not a closed enum. Keep ordinary names intact and
// treat URI-shaped labels like KAS endpoints, never as raw configuration.
func managerLabel(value string) string {
	if value == "opentdf.io/basic" {
		return value
	}
	if strings.Contains(value, "://") {
		return managerEndpoint(value)
	}
	if value != "" && !managerIdentifier.MatchString(value) {
		return "[redacted]"
	}
	for _, prefix := range []string{"KEY_PROVIDER_MANAGER_", "PROVIDER_MANAGER_", "MANAGER_"} {
		if name, ok := strings.CutPrefix(value, prefix); ok {
			if name == "UNSPECIFIED" {
				return ""
			}
			return strings.ReplaceAll(name, "_", " ")
		}
	}
	return value
}

func rowCount(count int, unit string) string {
	if count != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", count, unit)
}

type rowFields struct {
	name, rule, algorithm, mode, status, maps, detail string
	meta                                              []string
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
	case "action":
		f.name, f.detail = actionName(n), actionClass(n)
		f.maps = strconv.Itoa(counts["mapping"])
	case "provider":
		f.detail = rowField(n, "Manager:")
		if f.detail == "" {
			f.detail = "—"
		}
		f.maps = strconv.Itoa(counts["key"])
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

// conditionUse keeps the count and dynamic flag visible even when the path
// needs to lose its namespace. Dynamic mappings are not inventory nodes.
func (m *model) conditionUse(n *console.Node, width int) string {
	nodes := m.snapshot.Nodes
	var value *console.Node
	count := 0
	for _, ref := range n.Links {
		if mapping := nodes[ref]; mapping != nil && mapping.Kind == "mapping" {
			if count == 0 {
				value, _, _ = mappingParts(mapping, nodes)
			}
			count++
		}
	}
	if count == 0 {
		switch {
		case n.DynamicUse:
			return "Dynamic use"
		case len(m.snapshot.Warnings) > 0:
			return "Unknown"
		default:
			return "Unused"
		}
	}
	var suffix string
	if count > 1 {
		suffix = fmt.Sprintf(" +%d", count-1)
	}
	if n.DynamicUse {
		switch {
		case width-ansi.StringWidth(suffix) >= 25:
			suffix += " · dynamic use"
		case width-ansi.StringWidth(suffix) >= 15:
			suffix += " · dynamic"
		default:
			suffix += " dynamic"
		}
	}
	space := max(1, width-ansi.StringWidth(suffix))
	return ansi.Truncate(mappingPath(value, nodes, space), space, "…") + suffix
}

func conditionTag(n *console.Node) string {
	id := safeText(n.ID)
	if id == "" {
		return ""
	}
	return " #" + ansi.Truncate(id, 8, "")
}

// Compare the actual visible cells across the unfiltered inventory so that
// clipping and filtering do not make otherwise identical rows ambiguous.
func (m *model) conditionTags(c treeColumns, audit bool) map[string]string {
	first := make(map[string]string)
	tags := make(map[string]string)
	for _, ref := range m.snapshot.Roots["condition"] {
		n := m.snapshot.Nodes[ref]
		if n == nil {
			continue
		}
		if audit || (len(n.Links) == 0 && !n.DynamicUse) {
			tags[ref] = conditionTag(n)
			continue
		}
		key := c.line("   "+compactCondition(n), "", "", "", m.conditionUse(n, c.summary))
		if prev, exists := first[key]; exists {
			tags[prev], tags[ref] = conditionTag(m.snapshot.Nodes[prev]), conditionTag(n)
		} else {
			first[key] = ref
		}
	}
	// At narrow widths a clipped UUID prefix can hide a collision suffix.
	// Use the short, unfiltered condition position in both lists instead.
	if c.name+c.summary < 47 {
		for i, ref := range m.snapshot.Roots["condition"] {
			if _, show := tags[ref]; show {
				tags[ref] = " #" + strconv.Itoa(i+1)
			}
		}
		return tags
	}
	// Preserve the short ID for lookup, adding a stable ordinal only when
	// multiple IDs share the same prefix. Never use the filtered row index.
	first = make(map[string]string)
	ordinals := make(map[string]int)
	for _, ref := range m.snapshot.Roots["condition"] {
		tag := tags[ref]
		if tag == "" {
			continue
		}
		ordinals[tag]++
		if ordinals[tag] == 1 {
			first[tag] = ref
			continue
		}
		tags[first[tag]] = tag + ":1"
		tags[ref] = tag + ":" + strconv.Itoa(ordinals[tag])
	}
	return tags
}
