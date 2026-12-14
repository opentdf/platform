package tui

import (
	"slices"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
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
	for _, pane := range []focus{focusDomains, focusTree} {
		m.focus = pane
		key(m, tea.KeyEnter)
		require.Equal(t, modeDecision, m.mode)
		key(m, tea.KeyEsc)
		require.Equal(t, modeBrowse, m.mode)
	}
	m.goTo("a", false)
	chars(m, "n")
	require.Equal(t, modeCreate, m.mode)
	require.Equal(t, "attribute", createKinds[m.createIndex])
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

func TestSidebarBoundaryPreservesLostSelection(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["old"] = &console.Node{Ref: "old", Kind: "namespace", ID: "old-id"}
	m.snapshot.Roots["namespace"] = append(m.snapshot.Roots["namespace"], "old")
	require.True(t, m.selectRef("old"))
	run(t, m, m.reload())
	require.True(t, m.selectionLost)
	key(m, tea.KeyShiftTab)
	require.Equal(t, focusDomains, m.focus)
	key(m, tea.KeyUp)
	key(m, tea.KeyPgUp)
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
	for _, tc := range []struct {
		pane    focus
		binding tea.KeyType
	}{
		{focusTree, tea.KeyTab}, {focusDomains, tea.KeyShiftTab}, {focusDomains, tea.KeyLeft}, {focusTree, tea.KeyEnter}, {focusTree, tea.KeyRight},
	} {
		m, _ := setupModel(t)
		m.goTo("v", false)
		m.width, m.height, m.focus = 30, 8, tc.pane
		m.detailIndex, m.detailOffset = 1, 3
		key(m, tc.binding)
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
