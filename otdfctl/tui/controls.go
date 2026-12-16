package tui

import (
	"slices"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/otdfctl/tui/manage"
)

const (
	lostSelectionNotice = "The selected item is no longer available. Select an item first."
	operationFailed     = "Operation failed. Refresh to check the current inventory."
	inventoryNotReady   = "Inventory is not ready."
)

type toastExpiry struct {
	id     uint64
	notice string
}

func (m *model) activeToast() (text string, success bool) {
	if m.mode != modeBrowse || m.transientNotice == "" || m.status != m.transientNotice {
		return "", false
	}
	return m.transientNotice, m.toastSuccess
}

func (m *model) operationNotice(text string) tea.Cmd {
	return m.toast(text, false)
}

// Keep the underlying status across consecutive notices. In a modal, leave
// validation inline until the next interaction, as before.
func (m *model) toast(text string, success bool) tea.Cmd {
	if m.status != m.transientNotice {
		m.priorNotice = m.status
	}
	m.status, m.transientNotice, m.toastSuccess = text, text, success
	m.toastID++
	if m.mode != modeBrowse {
		return nil
	}
	expiry := toastExpiry{m.toastID, text}
	return tea.Tick(2*time.Second, func(time.Time) tea.Msg { return expiry })
}

func (m *model) clearOperationNotice() {
	if m.transientNotice != "" && m.status == m.transientNotice {
		m.status = m.priorNotice
	}
	m.transientNotice, m.priorNotice = "", ""
	m.toastSuccess = false
}

func (m *model) clearLostSelection() {
	if m.selectionLost && m.status == lostSelectionNotice {
		m.status = ""
	}
	m.selectionLost = false
}

func (m *model) openTester() {
	if m.snapshot != nil && !m.loading {
		m.clearOperationNotice()
		m.testerReturnStatus = m.status
		m.mode, m.status, m.decisionField = modeDecision, "", 0
	}
}

func (m *model) writeBlock() string {
	switch {
	case m.lease == nil || m.snapshot == nil || m.loading:
		return inventoryNotReady
	case len(m.snapshot.Warnings) != 0:
		return "Writes are disabled while inventory is incomplete."
	case m.selectionLost:
		return "This item is no longer available."
	case domains[m.domain] == "audit":
		return "Audit is read-only. Open the resource to make changes."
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
	condition := createOption{"condition", "Condition Set"}
	mapping := createOption{"mapping", "Subject Mapping"}
	action := createOption{"action", "Action"}
	kind := domains[m.domain]
	if n != nil {
		if n.Ref == "" || m.snapshot.Nodes[n.Ref] != n || domainForKind(n.Kind) != m.domain {
			return nil
		}
		kind = n.Kind
	}
	var choices []createOption
	switch kind {
	case "namespace":
		choices = []createOption{attribute, namespace}
	case "attribute":
		choices = []createOption{value, attribute, namespace}
	case "value":
		choices = []createOption{mapping, value, attribute}
	case "mapping":
		choices = []createOption{mapping, condition, action}
	case "condition":
		choices = []createOption{condition, mapping, action}
	case "action":
		choices = []createOption{action, mapping, condition}
	case "kas", "key":
		choices = []createOption{{"kas", "KAS"}, {"key", "Key"}, {"key-mapping", "Key → Policy Mapping"}}
	case "provider":
		choices = []createOption{{"provider", "Provider Config"}}
	}
	return slices.DeleteFunc(choices, func(option createOption) bool {
		switch option.kind {
		case "attribute":
			if kind == "namespace" {
				return n == nil || n.ID == ""
			}
			return !m.hasParentKind("namespace")
		case "value":
			if kind == "attribute" {
				return n.ID == ""
			}
			return !m.hasParentKind("attribute")
		case "mapping":
			return !m.canCreateMapping(n)
		case "action", "key", "key-mapping":
			// Reuse the editors' inventory validation without initializing or
			// running a form. This also excludes already-linked key targets.
			_, err := manage.New("create:"+option.kind, n, m.snapshot)
			return err != nil
		}
		return false
	})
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
	// Every writable tab has a standalone creation flow except a value
	// row with no eligible parents. Avoid building forms on each repaint.
	if n == nil || (n.Ref != "" && m.snapshot.Nodes[n.Ref] == n && domainForKind(n.Kind) == m.domain &&
		(n.Kind != "value" || len(m.optionsFor(n)) > 0)) {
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
