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
	kind := domains[m.domain]
	if n != nil {
		kind = n.Kind
	}
	switch kind {
	case "namespace", "attribute", "value", "mapping", "condition", "kas":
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
