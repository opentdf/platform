package tui

import (
	"math"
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

// The service seeds these four names both globally and per namespace.
// Classify by name, not the deprecated Action.value oneof.
func actionClass(n *console.Node) string {
	_, name := scopedName(n)
	switch name {
	case "create", "read", "update", "delete":
		return "Standard"
	default:
		return "Custom"
	}
}

func scopedName(n *console.Node) (string, string) {
	if scope, local, ok := strings.Cut(rowName(n), " / "); ok {
		return scope, local
	}
	if n.NamespaceID != "" {
		return safeText(n.NamespaceID), rowName(n)
	}
	return "global", rowName(n)
}

var inspectorTypes = map[string]string{
	"namespace": "Namespace", "attribute": "Attribute", "value": "Value",
	"condition": "Condition Set", "mapping": "Subject Mapping", "action": "Action",
	"kas": "KAS", "key": "Key", "provider": "Key Provider",
}

func (d *inspector) field(label, value string) {
	if value != "" {
		d.text(label + ": " + shortIDs(safeText(value)))
	}
}

func (d *inspector) copyable(label, value string) {
	text := strings.TrimSpace(safeText(value))
	if text == "" {
		return
	}
	display := shortIDs(text)
	kind := label
	if strings.HasSuffix(label, "URI") {
		kind = "URI"
		display = safeEndpoint(text)
	}
	if d.mouseDisabled {
		d.field(label, display)
		return
	}
	d.rows = append(d.rows, inspectorRow{label: label + ": " + display + " [copy]", field: copyField{kind, text}})
}

// Never forward raw provider configuration, duplicated rule text or findings.
func (d *inspector) overview(n *console.Node, parents []*console.Node) {
	d.field("Type", inspectorTypes[n.Kind])
	d.copyable("ID", n.ID)
	name := inspectorName(n)
	switch n.Kind {
	case "mapping", "condition", "action":
		scope, local := scopedName(n)
		if n.Kind == "action" {
			d.field("Name", local)
			d.field("Class", actionClass(n))
		}
		if len(parents) > 0 {
			scope = rowName(parents[0])
			if scope == "global" {
				scope += " (namespace)"
			}
			d.target(parents[0], "Scope: "+scope)
		} else {
			d.field("Scope", scope)
		}
	case "attribute", "value":
		d.field("Path", resourcePath(n, parents))
		if rule := rowField(n, "Rule:"); rule != "" {
			rule = strings.TrimPrefix(rule, "ATTRIBUTE_RULE_TYPE_ENUM_")
			rule = strings.NewReplacer("anyOf", "ANY OF", "allOf", "ALL OF", "_", " ").Replace(rule)
			d.field("Rule", strings.ToUpper(rule))
		}
	case "key":
		d.field("KID", name)
		if n.KASURI != "" && (len(parents) == 0 || rowName(parents[0]) != safeEndpoint(n.KASURI)) {
			d.copyable("KAS URI", console.ResourceURL(n.KASURI))
		}
		alg := treeAlgorithm(rowField(n, "Algorithm:"))
		d.field("Algorithm", strings.ReplaceAll(alg, "_", " "))
		mode := n.KeyMode
		if mode == "" {
			mode = rowField(n, "Mode:")
		}
		d.field("Mode", strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(mode, "KEY_MODE_"), "_", " ")))
		if n.Base {
			d.field("Base key", "Yes")
		}
	default:
		if name != n.ID && (n.KASURI == "" || name != safeEndpoint(n.KASURI)) {
			d.field("Name", name)
		}
		if n.Kind == "kas" && n.KASURI != "" {
			d.copyable("URI", console.ResourceURL(n.KASURI))
		}
		if n.Kind == "provider" {
			d.field("Manager", rowField(n, "Manager:"))
			d.field("Configuration", "[redacted]")
		}
	}
	d.copyable("FQN", console.ResourceURL(n.FQN))
	d.field("Status", n.Status)
}

func (d *inspector) finding(kind string) {
	if lines := auditExplanation(kind); len(lines) > 0 {
		d.text("", accentStyle.Render("Audit Finding"))
		d.text(lines...)
	}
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
	if d.selected.Kind == "condition" || d.selected.Kind == "action" {
		path := "Value unavailable"
		if value != nil {
			// Keep the namespace even in a narrow inspector; wrap the full path.
			path = mappingPath(value, d.snapshot.Nodes, math.MaxInt)
		}
		if d.selected.Kind == "condition" {
			return "• " + path + " → " + shortIDs(actions)
		}
		line = "• " + path
	}
	when := conditionSummary(condition)
	if strings.Contains(when, "\n") {
		line += "\nWHEN\n  " + strings.ReplaceAll(when, "\n", "\n  ")
	} else {
		line += "\nWHEN   " + when
	}

	return line
}
