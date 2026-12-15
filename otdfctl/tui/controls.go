package tui

import (
	"slices"

	"github.com/opentdf/platform/otdfctl/tui/console"
)

const lostSelectionNotice = "The selected item is no longer available. Select an item first."

// Unavailable shortcuts are temporary; do not erase an existing inventory
// warning or failed-operation notice when the user navigates away.
func (m *model) operationNotice(text string) {
	if m.status != m.transientNotice {
		m.priorNotice = m.status
	}
	m.status, m.transientNotice = text, text
}

func (m *model) clearOperationNotice() {
	if m.transientNotice != "" && m.status == m.transientNotice {
		m.status = m.priorNotice
	}
	m.transientNotice, m.priorNotice = "", ""
}

func (m *model) clearLostSelection() {
	if m.selectionLost && m.status == lostSelectionNotice {
		m.status = ""
	}
	m.selectionLost = false
}

func (m *model) openTester() {
	if m.snapshot != nil && !m.loading {
		m.mode, m.status, m.decisionField = modeDecision, "", 0
	}
}

func (m *model) writeBlock() string {
	switch {
	case m.lease == nil || m.snapshot == nil || m.loading:
		return "Inventory is not ready."
	case len(m.snapshot.Warnings) != 0:
		return "Writes are disabled while inventory is incomplete."
	case m.selectionLost:
		return lostSelectionNotice
	}
	return ""
}

type createOption struct {
	kind, label string
}

func (m *model) createOptions() []createOption {
	if m.writeBlock() != "" {
		return nil
	}
	return m.optionsFor(m.selectedNode())
}

// The first option is the default. Prefer operations that the editor can
// preselect from the current row, then offer related alternatives.
func (m *model) optionsFor(n *console.Node) []createOption {
	namespace := createOption{"namespace", "Namespace"}
	attribute := createOption{"attribute", "Attribute"}
	value := createOption{"value", "Value"}
	condition := createOption{"condition", "Condition"}
	mapping := createOption{"mapping", "Subject mapping"}
	kind := domains[m.domain]
	if n != nil {
		if n.Ref == "" || m.snapshot.Nodes[n.Ref] != n {
			return nil
		}
		kind = n.Kind
	}
	var options []createOption
	switch kind {
	case "namespace":
		if n != nil && n.ID != "" {
			options = append(options, attribute)
		}
		return append(options, namespace, condition)
	case "attribute":
		if n.ID != "" {
			options = append(options, value)
		}
		if m.hasParentKind("namespace") {
			options = append(options, attribute)
		}
		return append(options, condition)
	case "value", "mapping", "condition", "action":
		if kind == "condition" {
			options = append(options, condition)
		}
		if m.canCreateMapping(n) {
			options = append(options, mapping)
		}
		if kind == "value" || kind == "mapping" {
			options = append(options, condition)
		}
		if kind == "value" && m.hasParentKind("attribute") {
			options = append(options, value)
		}
	case "kas":
		if n != nil && n.ID != "" && m.completeProviders() {
			return []createOption{{"key", "Key"}}
		}
	}
	return options
}

func (m *model) hasParentKind(kind string) bool {
	for ref, n := range m.snapshot.Nodes {
		if n != nil && n.Kind == kind && ref != "" && n.Ref == ref && n.ID != "" {
			return true
		}
	}
	return false
}

// Match the editor's namespace rules: only global mappings may use a
// value from a different namespace. Keep any preselected input fixed.
func (m *model) canCreateMapping(target *console.Node) bool {
	type scope struct{ namespace, value, condition, action bool }
	scopes := make(map[string]scope)
	anyValue := false
	for ref, n := range m.snapshot.Nodes {
		if n == nil || ref == "" || n.Ref != ref || n.ID == "" {
			continue
		}
		if target != nil && target.Kind == n.Kind && target != n {
			continue
		}
		id := n.NamespaceID
		if n.Kind == "namespace" {
			id = n.ID
		}
		s := scopes[id]
		switch n.Kind {
		case "namespace":
			s.namespace = true
		case "value":
			s.value, anyValue = true, true
		case "condition":
			s.condition = true
		case "action":
			s.action = true
		default:
			continue
		}
		scopes[id] = s
	}
	for id, s := range scopes {
		if s.condition && s.action && ((id == "" && anyValue) || (s.namespace && s.value)) {
			return true
		}
	}
	return false
}

func (m *model) completeProviders() bool {
	seen := make(map[string]bool)
	for _, ref := range m.snapshot.Roots["provider"] {
		n := m.snapshot.Nodes[ref]
		if n == nil || n.Ref != ref || n.Kind != "provider" || n.ID == "" || seen[n.ID] {
			return false
		}
		seen[n.ID] = true
	}
	return true
}

// Hints describe shortcuts, not authorization. The editor revalidates each
// operation against the snapshot before showing a confirmation.
func (m *model) actionHints() []string {
	if m.snapshot == nil || m.loading {
		return nil
	}
	const test = "[t] Test access"
	if m.writeBlock() != "" || domains[m.domain] == "tester" {
		return []string{test}
	}
	var hints []string
	n := m.selectedNode()
	if len(m.optionsFor(n)) > 0 {
		hints = append(hints, "[n] New")
	}
	if n == nil || n.ID == "" {
		return append(hints, test)
	}
	switch n.Kind {
	case "namespace", "attribute", "value":
		hints = append(hints, "[e] Edit")
		assign, remove := false, false
		for _, k := range m.snapshot.Nodes {
			if k == nil || k.Kind != "key" || k.ID == "" || k.Ref == "" {
				continue
			}
			if slices.Contains(n.Links, k.Ref) {
				remove = true
			} else if k.Status == "active" {
				assign = true
			}
			if assign && remove {
				break
			}
		}
		if assign {
			hints = append(hints, "[a] Assign key")
		}
		if remove {
			hints = append(hints, "[d] Remove key")
		}
	case "mapping", "condition":
		hints = append(hints, "[e] Edit")
		if m.canDelete(n) {
			hints = append(hints, "[D] Delete")
		}
	case "key":
		if n.Status == "active" && n.KID != "" && n.KASURI != "" {
			hints = append(hints, "[r] Rotate key")
		}
	}
	return append(hints, test)
}

func (m *model) canDelete(n *console.Node) bool {
	if n.Kind == "mapping" {
		for _, ref := range n.Links {
			linked := m.snapshot.Nodes[ref]
			if linked == nil || linked.ID == "" || (linked.Kind != "value" && linked.Kind != "condition" && linked.Kind != "action") {
				return false
			}
		}
		return true
	}
	if n.Kind != "condition" || n.DynamicUse || len(n.Links) > 0 {
		return false
	}
	for _, other := range m.snapshot.Nodes {
		if other != nil && other.Kind == "mapping" && slices.Contains(other.Links, n.Ref) {
			return false
		}
	}
	return true
}
