package tui

import (
	"slices"
	"strings"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

var viewGroups = [][]string{
	{"namespace"},
	{"kas", "provider"},
	{"mapping", "condition", "action"},
	{"tester"},
	{"audit"},
}

func (m *model) viewIndex() int {
	for i, group := range viewGroups {
		if slices.Contains(group, domains[m.domain]) {
			return i
		}
	}
	return 0
}

func (m *model) switchView(key string) {
	view := m.viewIndex()
	sub := 0
	switch key {
	case "[", "]", "{", "}":
		step := 1
		if key == "[" || key == "{" {
			step = -1
		}
		group := viewGroups[view]
		if len(group) > 1 {
			sub = (slices.Index(group, domains[m.domain]) + step + len(group)) % len(group)
		} else if key == "[" || key == "]" {
			view = (view + step + len(viewGroups)) % len(viewGroups)
		} else {
			return
		}
	default:
		view = int(key[0] - '1')
	}
	if next := domainForKind(viewGroups[view][sub]); next != m.domain {
		m.changeDomain(next)
	}
	m.setFocus(focusTree)
}

type treeRow struct {
	ref         string
	depth       int
	hasChildren bool
	open        bool
}

func domainForKind(kind string) int {
	switch kind {
	case "attribute", "value":
		kind = "namespace"
	case "key":
		kind = "kas"
	}
	return slices.Index(domains, kind)
}

func (m *model) rows() []treeRow {
	if m.snapshot == nil || m.domain < 0 || m.domain >= len(domains) {
		return nil
	}
	domain := domains[m.domain]
	kinds := []string{domain}
	switch domain {
	case "namespace":
		kinds = append(kinds, "attribute", "value")
	case "kas":
		kinds = append(kinds, "key")
	}
	query := strings.ToLower(strings.TrimSpace(m.query))
	var rows []treeRow
	// Roots indexes every kind, including children. Mark even hidden descendants
	// visited so only genuinely disconnected subtrees become fallback roots.
	seen := make(map[string]bool)
	var visit func(string, int, bool)
	visit = func(ref string, depth int, visible bool) {
		n := m.snapshot.Nodes[ref]
		if n == nil || seen[ref] {
			return
		}
		seen[ref] = true
		open, set := m.expanded[ref]
		if !set {
			open = n.Kind == "namespace" || n.Kind == "kas"
		}
		open = open || query != ""
		index := len(rows)
		if visible {
			rows = append(rows, treeRow{ref, depth, len(n.Children) > 0, open})
		}
		for _, child := range n.Children {
			visit(child, depth+1, visible && open)
		}
		// Retain ancestors of matches without changing the stored expansion state.
		if query != "" && len(rows) == index+1 && !matchesTreeQuery(n, query) {
			rows = rows[:index]
		}
	}
	for _, kind := range kinds {
		for _, ref := range m.snapshot.Roots[kind] {
			visit(ref, 0, true)
		}
	}
	return rows
}

func matchesTreeQuery(n *console.Node, query string) bool {
	// Never let filtering expose credentials, paths or queries hidden by the view.
	fields := []string{rowName(n), console.ResourceURL(n.FQN), n.Kind, n.ID, n.KID}
	if n.KASURI != "" {
		fields = append(fields, safeEndpoint(n.KASURI))
	}
	return strings.Contains(strings.ToLower(strings.Join(fields, " ")), query)
}

// A filtered tree retains ancestors for context, but actions should target
// the first row that actually matched, never its nonmatching parent.
func (m *model) applySearch() {
	m.clearOperationNotice()
	m.query, m.mode = m.searchDraft, modeBrowse
	m.treeIndex, m.treeOffset = -1, 0
	m.detailIndex, m.detailOffset, m.detailManual = 0, 0, false
	if m.selectionLost {
		return
	}
	query := strings.ToLower(strings.TrimSpace(m.query))
	for i, row := range m.rows() {
		if query == "" || matchesTreeQuery(m.snapshot.Nodes[row.ref], query) {
			m.treeIndex = i
			break
		}
	}
	if m.focus == focusDetails {
		m.enterDetails()
	}
}

func (m *model) setFocus(next focus) {
	m.clearOperationNotice()
	m.focus = next
	if next == focusDetails {
		m.enterDetails()
	}
}

func (m *model) selectedNode() *console.Node {
	rows := m.rows()
	if m.snapshot == nil || m.treeIndex < 0 || m.treeIndex >= len(rows) {
		return nil
	}
	return m.snapshot.Nodes[rows[m.treeIndex].ref]
}
func (m *model) links() []string { return m.relationshipRefs() }
func (m *model) clampSelection() {
	rows := m.rows()
	if m.treeIndex >= 0 {
		m.treeIndex = clamp(m.treeIndex, 0, max(0, len(rows)-1))
	}
	m.detailIndex = clamp(m.detailIndex, 0, max(0, len(m.links())-1))
}
func clamp(n, low, high int) int { return min(max(n, low), high) }
func (m *model) changeDomain(index int) {
	m.clearOperationNotice()
	m.clearLostSelection()
	m.domain = clamp(index, 0, len(domains)-1)
	m.treeIndex, m.treeOffset, m.detailIndex, m.detailOffset = 0, 0, 0, 0
	m.detailManual = false
	m.reloadRef = ""
	m.query = ""
}
func (m *model) selectRef(ref string) bool {
	rows := m.rows()
	for i, row := range rows {
		if row.ref == ref {
			m.treeIndex, m.detailIndex, m.detailOffset = i, 0, 0
			m.detailManual = false
			return true
		}
	}
	return false
}

// Reloads must never silently retarget actions to the item now at the same row.
func (m *model) restoreSelection(ref string) {
	n := m.snapshot.Nodes[ref]
	if n != nil {
		if m.selectRef(ref) {
			m.selectionLost = false
			return
		}
		seen := make(map[string]bool)
		for parent := n.Parent; parent != "" && !seen[parent]; {
			seen[parent] = true
			m.expanded[parent] = true
			p := m.snapshot.Nodes[parent]
			if p == nil {
				break
			}
			parent = p.Parent
		}
		if m.selectRef(ref) {
			m.selectionLost = false
			return
		}
		if m.query != "" {
			m.query = ""
			if m.selectRef(ref) {
				m.selectionLost = false
				return
			}
		}
	}
	m.treeIndex, m.treeOffset, m.detailIndex, m.detailOffset = -1, 0, 0, 0
	m.selectionLost = true
}
func (m *model) goTo(ref string, push bool) {
	if m.snapshot == nil {
		return
	}
	n := m.snapshot.Nodes[ref]
	if n == nil {
		return
	}
	domain := domainForKind(n.Kind)
	if domain < 0 {
		return
	}
	if push {
		if current := m.selectedNode(); current != nil {
			m.history = append(m.history, location{m.domain, current.Ref, m.query})
		}
	}
	m.changeDomain(domain)
	m.restoreSelection(ref)
	m.setFocus(focusTree)
}
func (m *model) goBack() {
	m.clearOperationNotice()
	if len(m.history) == 0 || m.snapshot == nil {
		return
	}
	loc := m.history[len(m.history)-1]
	m.history = m.history[:len(m.history)-1]
	m.changeDomain(loc.domain)
	m.query = loc.query
	m.restoreSelection(loc.ref)
	m.setFocus(focusTree)
}
func editText(value string, key tea.KeyMsg) string {
	switch key.Type {
	case tea.KeyBackspace, tea.KeyDelete:
		r := []rune(value)
		if len(r) > 0 {
			return string(r[:len(r)-1])
		}
	case tea.KeySpace:
		return value + " "
	case tea.KeyRunes:
		if len([]rune(value)) >= 4096 {
			return value
		}
		for _, r := range key.Runes {
			if unicode.IsPrint(r) && !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				value += string(r)
			}
		}
	}
	return value
}
func (m *model) handleKey(key tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := key.String()
	if k == "ctrl+c" {
		m.shutdown()
		return m, tea.Quit
	}
	if k == "ctrl+p" {
		if m.applying {
			m.status = "Wait for the operation to finish before switching profiles."
			return m, nil
		}
		m.reset(false)
		m.autoPreferred, m.profiles = false, nil
		m.mode, m.status = modeProfiles, ""
		return m, m.fetchProfiles()
	}
	switch m.mode {
	case modeProfiles:
		if m.loading {
			if k == "q" {
				m.shutdown()
				return m, tea.Quit
			}
			if k == "p" || k == "esc" {
				m.reset(false)
				m.autoPreferred, m.profiles = false, nil
				m.status = ""
				return m, m.fetchProfiles()
			}
			return m, nil
		}
		switch k {
		case "q", "esc":
			m.shutdown()
			return m, tea.Quit
		case "p":
			m.reset(false)
			m.autoPreferred, m.profiles = false, nil
			return m, m.fetchProfiles()
		case "up", "k":
			m.profileIndex = max(0, m.profileIndex-1)
		case "down", "j":
			m.profileIndex = min(max(0, len(m.profiles)-1), m.profileIndex+1)
		case "enter":
			if len(m.profiles) > 0 {
				return m, m.connect(m.profiles[m.profileIndex], false, "")
			}
		case "b":
			if len(m.profiles) == 0 {
				if m.profilesLoaded {
					m.status = "Create a profile first: otdfctl profile create <name> <endpoint>."
				} else {
					m.status = "Profiles are unavailable. Press p to retry."
				}
				return m, nil
			}
			m.selectedProfile = m.profiles[m.profileIndex]
			m.clientID, m.status, m.mode = "", "", modeClientID
		}
	case modeClientID:
		switch k {
		case "esc":
			m.mode, m.clientID = modeProfiles, ""
		case "enter":
			id := strings.TrimSpace(m.clientID)
			m.clientID = ""
			return m, m.connect(m.selectedProfile, true, id)
		default:
			m.clientID = editText(m.clientID, key)
		}
	case modeSearch:
		switch k {
		case "esc":
			m.searchDraft, m.mode = "", modeBrowse
		case "enter":
			m.applySearch()
		default:
			m.searchDraft = editText(m.searchDraft, key)
		}
	case modeHelp:
		switch k {
		case "esc", "?", "q":
			m.mode = modeBrowse
		case "up", "k", "pgup":
			m.modalOffset = max(0, m.modalOffset-1)
		case "down", "j", "pgdown":
			m.modalOffset = min(m.helpLimit(), m.modalOffset+1)
		}
	case modeCreate:
		options := m.createOptions()
		if m.createIndex < 0 || m.createIndex >= len(options) {
			m.mode = modeBrowse
			return m, nil
		}
		m.clearOperationNotice()
		switch k {
		case "esc":
			m.mode = modeBrowse
		case "up", "k":
			m.createIndex = max(0, m.createIndex-1)
		case "down", "j":
			m.createIndex = min(len(options)-1, m.createIndex+1)
		case "enter":
			return m, m.startEditor("create:" + options[m.createIndex].kind)
		}
	case modeEditor:
		if m.applying {
			return m, nil
		}
		if k == "esc" {
			m.closeEditor(m.editorReturn)
			return m, nil
		}
		const pasteHint = "Use your terminal's Paste command, not Ctrl+V."
		if k == "ctrl+v" {
			m.status = pasteHint
			return m, nil
		}
		if m.status == pasteHint {
			m.status = ""
		}
		if layout, confirming := m.confirmation(); confirming {
			switch k {
			case "ctrl+u":
				m.scrollPreview(-1, layout)
				return m, nil
			case "ctrl+d":
				m.scrollPreview(1, layout)
				return m, nil
			case "pgup":
				m.scrollPreview(-max(1, layout.height), layout)
				return m, nil
			case "pgdown":
				m.scrollPreview(max(1, layout.height), layout)
				return m, nil
			}
			if !m.reviewComplete(layout) {
				if !layout.usable {
					m.status = resizeNotice
				} else if k == " " && !key.Paste {
					m.acknowledgePreview(layout)
				} else {
					m.status = reviewNotice
				}
				return m, nil
			}
		}
		if k == "ctrl+u" {
			m.modalOffset = max(0, m.modalOffset-1)
			return m, nil
		}
		if k == "ctrl+d" {
			m.modalOffset = min(max(0, len(plainLines(m.editor.View()))-1), m.modalOffset+1)
			return m, nil
		}
		return m, m.updateEditor(key)
	case modeDecision:
		if m.loading {
			return m, nil
		}
		if m.picker != nil {
			m.pickValue(key)
			return m, nil
		}
		switch k {
		case "ctrl+f":
			if m.snapshot != nil {
				m.picker = newValuePicker(m.snapshot)
			}
		case "esc":
			m.mode, m.status, m.testerReturnStatus = modeBrowse, m.testerReturnStatus, ""
		case "tab", "down":
			m.decisionField = (m.decisionField + 1) % len(m.decisionFields)
		case "shift+tab", "up":
			m.decisionField = (m.decisionField + len(m.decisionFields) - 1) % len(m.decisionFields)
		case "enter":
			if m.decisionField < len(m.decisionFields)-1 {
				m.decisionField++
			} else {
				return m, m.evaluate()
			}
		case "ctrl+s":
			return m, m.evaluate()
		default:
			m.decisionFields[m.decisionField] = editText(m.decisionFields[m.decisionField], key)
		}
	case modeResults:
		switch k {
		case "esc", "q":
			m.mode = modeDecision
		case "up", "k", "down", "j", "pgup", "pgdown":
			page := max(1, m.resultPageSize())
			delta := 1
			if k == "pgup" || k == "pgdown" {
				delta = page
				if m.pinResultBanner() {
					delta--
				}
			}
			if k == "up" || k == "k" || k == "pgup" {
				delta = -delta
			}
			m.resultOffset = clamp(m.resultOffset+delta, 0, max(0, len(m.resultLines(m.width))-page))
		}
	case modeBrowse:
		switch k {
		case "q":
			m.shutdown()
			return m, tea.Quit
		case "p":
			m.reset(false)
			m.autoPreferred, m.profiles = false, nil
			m.mode, m.status = modeProfiles, ""
			return m, m.fetchProfiles()
		case "?":
			m.clearOperationNotice()
			m.mode, m.modalOffset = modeHelp, 0
		case "/":
			m.clearOperationNotice()
			m.searchDraft, m.mode = m.query, modeSearch
		case "R":
			if m.loading {
				return m, nil
			}
			m.clearOperationNotice()
			m.status = "Refreshing inventory…"
			return m, m.reload()
		case "c", "n":
			if reason := m.writeBlock(); reason != "" {
				return m, m.operationNotice(reason)
			}
			if len(m.createOptions()) == 0 {
				return m, m.operationNotice("No creation options are available here.")
			}
			m.clearOperationNotice()
			m.createIndex, m.mode = 0, modeCreate
		case "u", "e":
			return m, m.startEditor("update")
		case "a":
			return m, m.startEditor("assign")
		case "d":
			return m, m.startEditor("remove")
		case "D":
			return m, m.startEditor("delete")
		case "r":
			return m, m.startEditor("rotate")
		case "t":
			m.openTester()
		case "y", "Y":
			return m, m.copySelection(k == "Y")
		case "m":
			return m, m.toggleMouse()
		case "1", "2", "3", "4", "5", "[", "]", "{", "}":
			m.switchView(k)
		case "tab", "shift+tab":
			if m.focus == focusTree {
				m.setFocus(focusDetails)
			} else {
				m.setFocus(focusTree)
			}
		case "esc":
			if m.focus == focusDetails {
				m.setFocus(focusTree)
			} else {
				m.goBack()
			}
		case "backspace":
			m.goBack()
		case "up", "k":
			m.moveSelection(-1)
		case "down", "j":
			m.moveSelection(1)
		case "pgup":
			m.moveSelection(-m.pageStep())
		case "pgdown":
			m.moveSelection(m.pageStep())
		case "ctrl+u":
			if m.focus == focusDetails {
				m.clearOperationNotice()
				m.scrollDetails(-1)
			}
		case "ctrl+d":
			if m.focus == focusDetails {
				m.clearOperationNotice()
				m.scrollDetails(1)
			}
		case "left", "h":
			m.navigateLeft(k)
		case "right", "l", "enter":
			m.navigateRight(k)
		}
	}
	return m, nil
}

func (m *model) navigateLeft(key string) {
	m.clearOperationNotice()
	if m.focus == focusDetails {
		m.setFocus(focusTree)
		return
	}
	row, branch := m.selectedBranch()
	if branch && row.open {
		m.expanded[row.ref] = false
		m.clampSelection()
	} else if key == "left" && len(viewGroups[m.viewIndex()]) > 1 {
		m.switchView("[")
	} else if row.depth > 0 {
		rows := m.rows()
		for i := m.treeIndex - 1; i >= 0; i-- {
			if rows[i].depth < row.depth {
				m.moveSelection(i - m.treeIndex)
				break
			}
		}
	} else {
		m.goBack()
	}
}

func (m *model) navigateRight(key string) {
	enter := key == "enter"
	m.clearOperationNotice()
	if m.focus == focusDetails {
		links := m.links()
		if m.detailIndex >= 0 && m.detailIndex < len(links) {
			m.goTo(links[m.detailIndex], true)
		}
		return
	}
	if enter && domains[m.domain] == "audit" {
		if n := m.selectedNode(); n != nil && !m.loading && !m.selectionLost && len(m.snapshot.Warnings) == 0 {
			m.goTo(n.Ref, true)
		}
		return
	}
	if enter && domains[m.domain] == "tester" {
		m.openTester()
		return
	}
	row, branch := m.selectedBranch()
	if key == "right" && (!branch || row.open) && len(viewGroups[m.viewIndex()]) > 1 {
		m.switchView("]")
	} else if !branch {
		m.setFocus(focusDetails)
	} else if enter || !row.open {
		m.expanded[row.ref] = !row.open
		m.clampSelection()
	} else if rows := m.rows(); m.treeIndex+1 < len(rows) && rows[m.treeIndex+1].depth > row.depth {
		m.moveSelection(1)
	}
}

func (m *model) selectedBranch() (treeRow, bool) {
	rows := m.rows()
	if m.treeIndex < 0 || m.treeIndex >= len(rows) {
		return treeRow{}, false
	}
	row := rows[m.treeIndex]
	return row, row.hasChildren && strings.TrimSpace(m.query) == ""
}

func (m *model) moveSelection(delta int) {
	m.clearOperationNotice()
	switch m.focus {
	case focusTree:
		count := len(m.rows())
		m.treeIndex = clamp(m.treeIndex+delta, 0, max(0, count-1))
		if count > 0 {
			m.clearLostSelection()
		}
		m.detailIndex, m.detailOffset = 0, 0
		m.detailManual = false
	case focusDetails:
		count := len(m.links())
		if count == 0 {
			m.scrollDetails(delta)
		} else {
			m.detailIndex = clamp(m.detailIndex+delta, 0, count-1)
			m.detailManual = false
		}
	}
}
