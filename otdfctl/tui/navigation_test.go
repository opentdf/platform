package tui

import (
	"errors"
	"slices"
	"strconv"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

// The drawer can include parents and children as well as direct links.
func selectRelationship(t *testing.T, m *model, ref string) {
	t.Helper()
	index := slices.Index(m.links(), ref)
	require.NotEqual(t, -1, index)
	for range index - m.detailIndex {
		key(m, tea.KeyDown)
	}
	require.Equal(t, index, m.detailIndex)
}

func TestUnifiedTreeNavigation(t *testing.T) {
	m, _ := setupModel(t)
	require.Equal(t, []string{"namespace", "mapping", "condition", "action", "kas", "provider", "tester", "audit"}, domains)
	require.Equal(t, []string{"Policy Tree", "Subject Mappings", "Conditions", "Actions", "KAS & Keys", "Providers", "Access Tester", "Audit"}, domainLabels)
	require.Equal(t, []treeRow{{"n", 0, true, true}, {"a", 1, true, false}}, m.rows())
	key(m, tea.KeyLeft)
	require.Equal(t, []treeRow{{"n", 0, true, false}}, m.rows())
	key(m, tea.KeyRight)
	chars(m, "j")
	key(m, tea.KeyEnter)
	chars(m, "j")
	require.Equal(t, "v", m.selectedNode().Ref)
	chars(m, "k")
	require.Equal(t, "a", m.selectedNode().Ref)
	key(m, tea.KeyLeft)
	require.Len(t, m.rows(), 2)

	m.snapshot.Nodes["s"] = &console.Node{Ref: "s", Kind: "kas", Children: []string{"k"}}
	m.snapshot.Roots["kas"] = []string{"s"}
	m.snapshot.Nodes["k"].Parent = "s"
	m.changeDomain(domainForKind("kas"))
	require.Equal(t, []treeRow{{"s", 0, true, true}, {"k", 1, false, false}}, m.rows())
	key(m, tea.KeyEnter)
	require.Len(t, m.rows(), 1)
	m.goTo("v", true)
	require.Equal(t, "namespace", domains[m.domain])
	require.Equal(t, "v", m.selectedNode().Ref)
	m.goTo("k", true)
	require.Equal(t, "kas", domains[m.domain])
	require.Equal(t, "k", m.selectedNode().Ref)
	key(m, tea.KeyBackspace)
	require.Equal(t, "v", m.selectedNode().Ref)
	m.goTo("a", false)
	require.Equal(t, "namespace", domains[m.domain])
	require.Equal(t, "a", m.selectedNode().Ref)
}

func TestOrphansAndFilteredHistory(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n"].Children = nil
	m.snapshot.Nodes["a"].Parent = "missing"
	m.snapshot.Roots["attribute"] = []string{"a", "a"}
	require.Equal(t, []treeRow{{"n", 0, false, true}, {"a", 0, true, false}}, m.rows())
	m.query = "secret"
	require.Equal(t, []treeRow{{"a", 0, true, true}, {"v", 1, false, true}}, m.rows())
	chars(m, "j")
	m.goTo("k", true)
	require.Empty(t, m.query)
	require.Equal(t, "k", m.selectedNode().Ref)
	key(m, tea.KeyBackspace)
	require.Equal(t, "secret", m.query)
	require.Equal(t, "v", m.selectedNode().Ref)
	m.goTo("k", true)
	delete(m.snapshot.Nodes, "v")
	key(m, tea.KeyBackspace)
	require.True(t, m.selectionLost)
	require.Nil(t, m.selectedNode())
}

func TestTesterEnterAndEditorAliases(t *testing.T) {
	m, _ := setupModel(t)
	m.changeDomain(domainForKind("tester"))
	key(m, tea.KeyEnter)
	require.Equal(t, modeDecision, m.mode)
	key(m, tea.KeyEsc)
	require.Equal(t, modeBrowse, m.mode)
	m.goTo("a", false)
	chars(m, "n")
	require.Equal(t, modeCreate, m.mode)
	require.Equal(t, "value", m.createOptions()[m.createIndex].kind)
	key(m, tea.KeyEsc)
	m.deps.newEditor = func(op string, n *console.Node, _ *console.Snapshot) (editor, error) {
		require.Equal(t, "update", op)
		require.Equal(t, "a", n.Ref)
		return &fakeEditor{}, nil
	}
	chars(m, "e")
	require.Equal(t, modeEditor, m.mode)
	key(m, tea.KeyEsc)
	m.snapshot.Warnings = []string{"incomplete"}
	for _, binding := range []string{"n", "c", "e", "u"} {
		chars(m, binding)
		require.Equal(t, modeBrowse, m.mode)
		require.Contains(t, m.status, "disabled")
	}
}

func TestActionHintsFollowInventory(t *testing.T) {
	m, _ := setupModel(t)
	require.Contains(t, m.actionHints(), "[n] New")
	require.Contains(t, m.actionHints(), "[e] Edit")
	require.Contains(t, m.actionHints(), "[d] Remove key")
	require.NotContains(t, m.actionHints(), "[a] Assign key")
	k := m.snapshot.Nodes["k"]
	k.Status, k.KASURI, k.Links = "active", "https://example.test", []string{"n"}
	m.goTo("v", false)
	require.Contains(t, m.actionHints(), "[a] Assign key")
	require.NotContains(t, m.actionHints(), "[d] Remove key")
	m.goTo("k", false)
	require.Contains(t, m.actionHints(), "[r] Rotate key")
	k.Status = "rotated"
	require.NotContains(t, m.actionHints(), "[r] Rotate key")
	m.snapshot.Nodes["c"] = &console.Node{Kind: "condition", Ref: "c", ID: "c-id"}
	m.snapshot.Roots["condition"] = []string{"c"}
	m.goTo("c", false)
	require.Contains(t, m.actionHints(), "[D] Delete")
	m.snapshot.Nodes["m"].Links = []string{"c"}
	require.NotContains(t, m.actionHints(), "[D] Delete")
	m.goTo("m", false)
	require.Contains(t, m.actionHints(), "[D] Delete")
	m.snapshot.Warnings = []string{"incomplete"}
	require.Equal(t, []string{"[t] Test access"}, m.actionHints())
	m.loading = true
	require.Empty(t, m.actionHints())
}

func TestViewReselectionPreservesLostSelection(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["old"] = &console.Node{Ref: "old", Kind: "namespace", ID: "old-id"}
	m.snapshot.Roots["namespace"] = append(m.snapshot.Roots["namespace"], "old")
	require.True(t, m.selectRef("old"))
	run(t, m, m.reload())
	require.True(t, m.selectionLost)
	key(m, tea.KeyShiftTab)
	require.Equal(t, focusDetails, m.focus)
	key(m, tea.KeyUp)
	key(m, tea.KeyPgUp)
	chars(m, "1")
	require.Equal(t, focusTree, m.focus)
	require.True(t, m.selectionLost)
	require.Nil(t, m.selectedNode())
	chars(m, "n")
	require.Equal(t, modeBrowse, m.mode)
	require.Contains(t, m.status, "no longer available")
	// Explicit navigation within the same domain still selects its target.
	m.goTo("a", false)
	require.False(t, m.selectionLost)
	require.Equal(t, "a", m.selectedNode().Ref)
}

func TestTreeSearchUsesOnlySafeEndpoints(t *testing.T) {
	m, _ := setupModel(t)
	m.changeDomain(domainForKind("kas"))
	server := &console.Node{Ref: "s", Kind: "kas", ID: "server-id", Label: "https://visible.test/private-label", KASURI: "https://hidden-user:password@visible.test/private-server?token=secret", Children: []string{"k"}}
	m.snapshot.Nodes["s"] = server
	m.snapshot.Roots["kas"] = []string{"s"}
	m.snapshot.Nodes["k"].Parent = "s"
	m.snapshot.Nodes["k"].KASURI = "https://visible.test/private-key"
	for _, query := range []string{"private-label", "private-server", "private-key", "hidden-user", "password", "token", "secret"} {
		m.query = query
		require.Empty(t, m.rows(), query)
	}
	m.query = "VISIBLE.test"
	require.Len(t, m.rows(), 2)
	server.KASURI = ""
	m.query = "private-label"
	require.Empty(t, m.rows())
	server.Label = "Regional server"
	m.query = "regional"
	require.Len(t, m.rows(), 1)
}

func TestSearchSelectsMatchNotAncestor(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["s"] = &console.Node{Ref: "s", Kind: "kas", ID: "server", Label: "Server", Children: []string{"k"}}
	m.snapshot.Nodes["k"].Parent = "s"
	m.snapshot.Roots["kas"] = []string{"s"}
	for _, tc := range []struct{ domain, query, ref string }{{"namespace", "SECRET", "v"}, {"kas", "kid", "k"}} {
		m.changeDomain(domainForKind(tc.domain))
		m.detailIndex, m.detailOffset, m.detailManual = 3, 20, true
		chars(m, "/")
		chars(m, tc.query)
		key(m, tea.KeyEnter)
		require.Equal(t, tc.ref, m.selectedNode().Ref)
		require.NotEqual(t, tc.ref, m.rows()[0].ref)
		require.Zero(t, m.detailIndex)
		require.Zero(t, m.detailOffset)
		require.False(t, m.detailManual)
	}
	m.changeDomain(0)
	m.restoreSelection("deleted")
	chars(m, "/")
	chars(m, "secret")
	key(m, tea.KeyEnter)
	require.True(t, m.selectionLost)
	require.Nil(t, m.selectedNode())
	require.NotEmpty(t, m.writeBlock())
}

func TestOperationNoticeClearsWithoutLosingPersistentStatus(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.newEditor = func(string, *console.Node, *console.Snapshot) (editor, error) { return nil, nil }
	chars(m, "r")
	require.Contains(t, m.status, "rotate")
	key(m, tea.KeyDown)
	require.Empty(t, m.status)
	const failure = "Operation failed. Refresh to check the current inventory."
	m.status = failure
	chars(m, "D")
	chars(m, "r")
	key(m, tea.KeyUp)
	require.Equal(t, failure, m.status)
	const warning = "Inventory is incomplete; writes are disabled."
	m.snapshot.Warnings = []string{"incomplete"}
	m.status = warning
	chars(m, "e")
	key(m, tea.KeyTab)
	require.Equal(t, warning, m.status)
}

func TestKeyboardEntryDoesNotFollowHiddenDetailLink(t *testing.T) {
	for _, binding := range []tea.KeyType{tea.KeyTab, tea.KeyShiftTab, tea.KeyEnter, tea.KeyRight} {
		m, _ := setupModel(t)
		m.goTo("v", false)
		m.width, m.height = 30, 8
		m.detailIndex, m.detailOffset = 1, 3
		key(m, binding)
		require.Equal(t, focusDetails, m.focus)
		require.True(t, m.detailManual)
		require.Zero(t, m.detailOffset)
		require.Equal(t, -1, m.detailIndex)
		key(m, tea.KeyEnter)
		require.Equal(t, "v", m.selectedNode().Ref)
		require.Empty(t, m.history)
		key(m, tea.KeyDown)
		require.Zero(t, m.detailIndex)
		require.False(t, m.detailManual)
		first := m.links()[0]
		key(m, tea.KeyEnter)
		require.Equal(t, first, m.selectedNode().Ref)
	}
}

func TestGroupedViewShortcuts(t *testing.T) {
	m, _ := setupModel(t)
	key(m, tea.KeyTab)
	for _, tc := range []struct {
		key, domain string
		view        int
	}{
		{"[", "audit", 4}, {"]", "namespace", 0}, {"2", "kas", 1},
		{"{", "provider", 1}, {"}", "kas", 1}, {"3", "mapping", 2},
		{"}", "condition", 2}, {"}", "action", 2}, {"}", "mapping", 2},
		{"{", "action", 2}, {"4", "tester", 3}, {"5", "audit", 4},
		{"3", "mapping", 2}, {"1", "namespace", 0},
	} {
		chars(m, tc.key)
		require.Equal(t, tc.domain, domains[m.domain])
		require.Equal(t, tc.view, m.viewIndex())
		require.Equal(t, focusTree, m.focus)
	}
	chars(m, "/")
	chars(m, "2")
	chars(m, "}")
	require.Equal(t, "2}", m.searchDraft)
	key(m, tea.KeyEsc)
	require.Equal(t, 0, m.viewIndex())
}

func TestSubtabBrackets(t *testing.T) {
	for _, pair := range []string{"[]", "{}"} {
		m, _ := setupModel(t)
		prev, next := pair[:1], pair[1:]
		for _, tc := range []struct{ button, want string }{
			{"2", "kas"}, {next, "provider"}, {next, "kas"}, {prev, "provider"}, {prev, "kas"},
			{"3", "mapping"}, {next, "condition"}, {next, "action"}, {next, "mapping"},
			{prev, "action"}, {prev, "condition"}, {prev, "mapping"},
		} {
			key(m, tea.KeyTab)
			chars(m, tc.button)
			require.Equal(t, tc.want, domains[m.domain], pair)
			require.Equal(t, focusTree, m.focus)
		}
	}
}

func TestSubtabArrows(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["s"] = &console.Node{Ref: "s", Kind: "kas", Children: []string{"k"}}
	m.snapshot.Roots["kas"] = []string{"s"}
	m.snapshot.Nodes["k"].Parent = "s"
	chars(m, "2")
	move := func(direction tea.KeyType, want string) {
		t.Helper()
		key(m, direction)
		require.Equal(t, want, domains[m.domain])
		require.Equal(t, focusTree, m.focus)
	}
	move(tea.KeyLeft, "kas")
	require.Len(t, m.rows(), 1)
	move(tea.KeyRight, "kas")
	require.Len(t, m.rows(), 2)
	move(tea.KeyRight, "provider")
	move(tea.KeyRight, "kas")
	chars(m, "l")
	require.Equal(t, "k", m.selectedNode().Ref)
	move(tea.KeyLeft, "provider")
	move(tea.KeyLeft, "kas")
	move(tea.KeyLeft, "kas")
	require.Len(t, m.rows(), 1)
	move(tea.KeyLeft, "provider")
	chars(m, "3")
	for _, want := range []string{"condition", "action", "mapping"} {
		move(tea.KeyRight, want)
	}
	for _, want := range []string{"action", "condition", "mapping"} {
		move(tea.KeyLeft, want)
	}
	key(m, tea.KeyEnter)
	require.Equal(t, focusDetails, m.focus)
	move(tea.KeyLeft, "mapping")
}
func TestSubtabShortcutsStayInModal(t *testing.T) {
	m, _ := setupModel(t)
	chars(m, "3")
	for _, trigger := range []string{"?", "/"} {
		chars(m, trigger)
		modal := m.mode
		require.NotEqual(t, modeBrowse, modal)
		for _, k := range "[]{}" {
			chars(m, string(k))
			require.Equal(t, "mapping", domains[m.domain])
		}
		for _, k := range []tea.KeyType{tea.KeyLeft, tea.KeyRight} {
			key(m, k)
			require.Equal(t, "mapping", domains[m.domain])
			require.Equal(t, modal, m.mode)
		}
		if trigger == "/" {
			require.Equal(t, "[]{}", m.searchDraft)
		}
		key(m, tea.KeyEsc)
	}
}

func TestSubtabHints(t *testing.T) {
	m, _ := setupModel(t)
	for _, start := range []string{"2", "3"} {
		chars(m, start)
		for _, pane := range []focus{focusTree, focusDetails} {
			m.setFocus(pane)
			for _, width := range []int{20, 38, 48, 100} {
				bar := ansi.Strip(m.subTabs(width))
				require.Equal(t, width, ansi.StringWidth(bar))
				require.Contains(t, bar, "[] Subtabs")
				require.Contains(t, m.browseFooter(width), "[] Subtabs")
			}
		}
	}
}
func TestDirectionalTreeAndInspectorNavigation(t *testing.T) {
	m, _ := setupModel(t)
	chars(m, "l")
	require.Equal(t, "a", m.selectedNode().Ref)
	chars(m, "l")
	require.Len(t, m.rows(), 3)
	key(m, tea.KeyRight)
	require.Equal(t, "v", m.selectedNode().Ref)
	chars(m, "l")
	require.Equal(t, focusDetails, m.focus)
	key(m, tea.KeyEsc)
	require.Equal(t, focusTree, m.focus)
	for _, binding := range []tea.KeyType{tea.KeyTab, tea.KeyShiftTab} {
		key(m, binding)
		require.Equal(t, focusDetails, m.focus)
		key(m, binding)
		require.Equal(t, focusTree, m.focus)
	}
	key(m, tea.KeyTab)
	chars(m, "h")
	require.Equal(t, focusTree, m.focus)
	require.Equal(t, "v", m.selectedNode().Ref)
	key(m, tea.KeyLeft)
	require.Equal(t, "a", m.selectedNode().Ref)
	chars(m, "h")
	require.Len(t, m.rows(), 2)
	chars(m, "h")
	require.Equal(t, "n", m.selectedNode().Ref)
}

func TestInspectorDirectionalJumpAndReturn(t *testing.T) {
	m, _ := setupModel(t)
	m.goTo("v", false)
	key(m, tea.KeyRight)
	selectRelationship(t, m, "m")
	chars(m, "l")
	require.Equal(t, focusTree, m.focus)
	require.Equal(t, "m", m.selectedNode().Ref)
	require.Equal(t, 2, m.viewIndex())
	key(m, tea.KeyTab)
	key(m, tea.KeyEsc)
	require.Equal(t, focusTree, m.focus)
	require.Equal(t, "m", m.selectedNode().Ref)
	key(m, tea.KeyBackspace)
	require.Equal(t, "v", m.selectedNode().Ref)
	require.Zero(t, m.viewIndex())
}

func TestBrowseCopySelection(t *testing.T) {
	m, _ := setupModel(t)
	var copied []string
	m.deps.copyText = func(text string) error { copied = append(copied, text); return nil }
	const id = "12345678-abcd-4321-9876-123456789abc"
	const fqn = "https://example/attr/clearance/value/" + id
	m.goTo("v", false)
	n := m.selectedNode()
	n.ID = "\x1b[31m" + id + "\x1b[0m\r\n"
	n.FQN = fqn + "\u202e\t"
	m.status = "Prior warning"
	chars(m, "y")
	require.Contains(t, m.status, "Copied ID")
	key(m, tea.KeyTab)
	require.Equal(t, "Prior warning", m.status)
	chars(m, "Y")
	require.Contains(t, m.status, "Copied FQN")
	n.FQN = ""
	chars(m, "Y")
	require.Contains(t, m.status, "No FQN")
	chars(m, "/")
	chars(m, "y")
	chars(m, "Y")
	require.Equal(t, "yY", m.searchDraft)
	key(m, tea.KeyEsc)
	require.Equal(t, []string{id, fqn}, copied)
	m.deps.copyText = func(string) error { return errors.New("private error details") }
	chars(m, "y")
	require.Contains(t, m.status, "Could not copy ID")
	require.NotContains(t, m.status, "private")
}

func TestCopyWhileLoadingPreservesFailure(t *testing.T) {
	m, _ := setupModel(t)
	const failure = "Operation failed. Refresh to check the current inventory."
	m.loading, m.status = true, failure
	m.deps.copyText = func(string) error { t.Fatal("clipboard invoked while loading"); return nil }
	for _, binding := range []string{"y", "Y"} {
		chars(m, binding)
		require.Equal(t, failure, m.status)
		require.Empty(t, m.transientNotice)
	}
}

func TestTreePageStepMatchesViewport(t *testing.T) {
	for _, tc := range []struct {
		domain              string
		width, height, step int
	}{
		{"namespace", 100, 32, 25}, {"kas", 100, 32, 24}, {"mapping", 100, 32, 24},
		{"namespace", 60, 32, 25}, {"mapping", 60, 7, 1}, {"namespace", 60, 4, 1},
	} {
		m, _ := setupModel(t)
		m.width, m.height = tc.width, tc.height
		m.changeDomain(domainForKind(tc.domain))
		for i := range 30 {
			ref := "row-" + strconv.Itoa(i)
			m.snapshot.Nodes[ref] = &console.Node{Kind: tc.domain, Ref: ref, Label: ref}
			m.snapshot.Roots[tc.domain] = append(m.snapshot.Roots[tc.domain], ref)
		}
		key(m, tea.KeyPgDown)
		require.Equal(t, tc.step, m.treeIndex, tc)
		key(m, tea.KeyPgUp)
		require.Zero(t, m.treeIndex, tc)
	}
}

func TestHelpScrollStopsAtLastPage(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 26, 8
	chars(m, "?")
	limit := m.helpLimit()
	require.Greater(t, limit, 17)
	for range limit + 2 {
		key(m, tea.KeyDown)
	}
	require.Equal(t, limit, m.modalOffset)
	m.height = 100
	key(m, tea.KeyPgDown)
	require.Zero(t, m.modalOffset)
}

func TestCreateEscapeReturnsThroughChooserToFilteredSubtab(t *testing.T) {
	m, _ := setupModel(t)
	for _, ref := range []string{"first", "second"} {
		m.snapshot.Nodes[ref] = &console.Node{Ref: ref, ID: ref, Kind: "condition", Label: "Team " + ref}
		m.snapshot.Roots["condition"] = append(m.snapshot.Roots["condition"], ref)
	}
	m.snapshot.Nodes["read"] = &console.Node{Ref: "read", ID: "read", Kind: "action"}
	chars(m, "3")
	chars(m, "}")
	chars(m, "/")
	chars(m, "Team")
	key(m, tea.KeyEnter)
	key(m, tea.KeyDown)
	key(m, tea.KeyTab)
	assertBrowser := func() {
		t.Helper()
		require.Equal(t, modeBrowse, m.mode)
		require.Equal(t, 2, m.viewIndex())
		require.Equal(t, "condition", domains[m.domain])
		require.Equal(t, "Team", m.query)
		require.Equal(t, 1, m.treeIndex)
		require.Equal(t, "second", m.selectedNode().Ref)
		require.Equal(t, focusDetails, m.focus)
	}
	assertBrowser()
	e := &fakeEditor{}
	m.deps.newEditor = func(_ string, n *console.Node, _ *console.Snapshot) (editor, error) {
		require.Equal(t, "second", n.Ref)
		return e, nil
	}
	chars(m, "n")
	require.Equal(t, modeCreate, m.mode)
	require.Equal(t, "condition", m.createOptions()[m.createIndex].kind)
	key(m, tea.KeyDown)
	key(m, tea.KeyEnter)
	require.Equal(t, modeEditor, m.mode)
	require.Equal(t, "create:mapping", m.editorOp)
	require.Equal(t, m.editorSize(), e.updates[0])
	m.Update(tea.WindowSizeMsg{Width: 68, Height: 20})
	require.Equal(t, m.editorSize(), e.updates[1])
	late := editorMsg{m.gen, m.editorID, tea.KeyMsg{Type: tea.KeyEnter}}
	key(m, tea.KeyEsc)
	require.Equal(t, modeCreate, m.mode)
	require.Nil(t, m.editor)
	require.Equal(t, 1, m.createIndex)
	require.Equal(t, "mapping", m.createOptions()[m.createIndex].kind)
	key(m, tea.KeyEsc)
	assertBrowser()
	chars(m, "e")
	require.Equal(t, modeEditor, m.mode)
	require.Equal(t, "update", m.editorOp)
	m.Update(late)
	require.False(t, m.applying)
	key(m, tea.KeyEsc)
	assertBrowser()
}

func TestCreateOptionsRespectSelectionAndScope(t *testing.T) {
	m, _ := setupModel(t)
	check := func(want ...string) {
		t.Helper()
		var got []string
		for _, option := range m.createOptions() {
			got = append(got, option.kind)
			_, err := defaultDependencies().newEditor("create:"+option.kind, m.selectedNode(), m.snapshot)
			require.NoError(t, err, option.kind)
		}
		require.Equal(t, want, got)
		require.Equal(t, len(want) > 0, slices.Contains(m.actionHints(), "[n] New"))
	}
	check("attribute", "namespace", "condition")
	m.goTo("a", false)
	check("value", "attribute", "condition")
	m.goTo("v", false)
	check("condition", "value")
	nodes := m.snapshot.Nodes
	nodes["v"].NamespaceID = "n-id"
	nodes["c"] = &console.Node{Ref: "c", Kind: "condition", ID: "c-id"}
	nodes["read"] = &console.Node{Ref: "read", Kind: "action", ID: "read-id"}
	check("mapping", "condition", "value") // Global actions and conditions accept any value.
	nodes["read"].NamespaceID = "n-id"
	check("condition", "value")
	nodes["c"].NamespaceID = "n-id"
	check("mapping", "condition", "value")
	m.goTo("m", false)
	check("mapping", "condition")
	nodes["read"].ID = ""
	check("condition")
	m.goTo("k", false)
	check()
	chars(m, "n")
	require.Equal(t, modeBrowse, m.mode)
	nodes["s"] = &console.Node{Ref: "s", Kind: "kas", ID: "s-id"}
	m.snapshot.Roots["kas"] = []string{"s"}
	m.goTo("s", false)
	check("key")
	m.snapshot.Roots["provider"] = []string{"missing"}
	check()
	m.changeDomain(domainForKind("provider"))
	check()
	m.changeDomain(domainForKind("namespace"))
	m.snapshot.Nodes = nil
	check("namespace", "condition")
	m.snapshot.Warnings = []string{"incomplete"}
	check()
}
