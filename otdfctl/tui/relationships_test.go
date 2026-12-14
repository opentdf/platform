package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestDescendantMappingDetailsAndFollow(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["c"] = &console.Node{Ref: "c", Kind: "condition", Label: "Staff", Details: []string{"department = engineering\x1b]52;c;SECRET\a"}}
	s.Nodes["read"] = &console.Node{Ref: "read", Kind: "action", Label: "read"}
	s.Roots["action"] = []string{"read"}
	s.Nodes["m"].Links = []string{"v", "c", "read", "missing"}
	s.Nodes["a"].Children = []string{"v", "missing", "a"}
	s.Nodes["v"].Links = []string{"m", "m"}
	for _, ref := range []string{"n", "a"} {
		m.goTo(ref, false)
		lines, start := m.detailsContent(120)
		text := ansi.Strip(strings.Join(lines[:start], "\n"))
		for _, want := range []string{"Engineering/Clearance/Secret", "Staff", "department = engineering", "read", "[e] Edit"} {
			require.Contains(t, text, want)
		}
		require.NotContains(t, text, "SECRET")
		require.Len(t, lines[start:], len(m.links()))
	}
	m.changeDomain(0)
	require.Equal(t, []string{"k", "a", "m", "v", "c", "read"}, m.links())
	m.focus = focusDetails
	m.moveSelection(5)
	view := m.detailsView(42, 2)
	require.Contains(t, ansi.Strip(view[1]), "read")
	key(m, tea.KeyEnter)
	require.Equal(t, "read", m.selectedNode().Ref)
}

func TestRelationshipKeyScopeAndEndpointRedaction(t *testing.T) {
	m, _ := setupModel(t)
	nodes := m.snapshot.Nodes
	nodes["local"] = &console.Node{Ref: "local", Kind: "key", KID: "local-kid", Parent: "server", Links: []string{"provider"}}
	endpoint := "https://user:password@kas.example/private?secret=123"
	nodes["server"] = &console.Node{Ref: "server", Kind: "kas", Label: endpoint, KASURI: endpoint}
	nodes["provider"] = &console.Node{Ref: "provider", Kind: "provider", Label: "Hardware"}
	nodes["v"].Links = []string{"m", "local"}
	nodes["n"].Parent = "v"
	m.goTo("v", false)
	lines, _ := m.detailsContent(100)
	text := ansi.Strip(strings.Join(lines, "\n"))
	require.Contains(t, text, "Engineering / Clearance / Secret")
	require.Contains(t, text, "Direct key  local-kid")
	require.Contains(t, text, "Parent key (namespace)  kid")
	require.Equal(t, []string{"m", "local", "a", "n", "k"}, m.links())
	m.snapshot.Roots["key"] = append(m.snapshot.Roots["key"], "local")
	m.goTo("local", false)
	lines, _ = m.detailsContent(100)
	text = ansi.Strip(strings.Join(lines, "\n"))
	require.Contains(t, text, "Hardware")
	require.Contains(t, text, "https://kas.example")
	for _, secret := range []string{"password", "private", "secret=123"} {
		require.NotContains(t, text, secret)
	}
	require.Equal(t, []string{"provider", "server"}, m.links())
}

func TestSharedKeyNavigatesAtEveryAssignmentScope(t *testing.T) {
	m, _ := setupModel(t)
	for _, ref := range []string{"v", "a", "n"} {
		m.snapshot.Nodes[ref].Links = []string{"k", "k"}
	}
	for _, tc := range []struct {
		index int
		role  string
	}{{0, "Direct key"}, {2, "Parent key (attribute)"}, {4, "Parent key (namespace)"}} {
		m.goTo("v", false)
		require.Equal(t, []string{"k", "a", "k", "n", "k"}, m.links())
		m.focus = focusDetails
		m.moveSelection(tc.index)
		view := m.detailsView(50, 2)
		require.Contains(t, ansi.Strip(view[1]), "› "+tc.role+"  kid")
		key(m, tea.KeyEnter)
		require.Equal(t, "k", m.selectedNode().Ref)
	}
}

func TestRelationshipPreviewPrecedesIdentifiersAndMappingDetails(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["a"].Links = []string{"k"}
	m.goTo("a", false)
	lines, _ := m.detailsContent(100)
	text := ansi.Strip(strings.Join(lines, "\n"))
	preview, rest, ok := strings.Cut(text, "ID  a-id")
	require.True(t, ok)
	require.Contains(t, preview, "Child value  Secret")
	require.Contains(t, preview, "Direct key  kid")
	require.Contains(t, preview, "Parent key (namespace)  kid")
	require.Contains(t, rest, "Mapping  Mapping")
}

func TestDrawerSelectionAndHintWrappingWithoutColor(t *testing.T) {
	m, _ := setupModel(t)
	m.focus = focusDetails
	m.moveSelection(1)
	for _, width := range []int{18, 26, 40} {
		lines, start := m.detailsContent(width)
		require.Positive(t, start)
		require.Len(t, lines[start:], len(m.links()))
		text := ansi.Strip(strings.Join(lines[:start], "\n"))
		require.Contains(t, text, "[n] New  [e] Edit")
		require.Contains(t, text, "[d] Remove key")
		require.Contains(t, text, "[t] Test access")
		require.Contains(t, ansi.Strip(lines[start+1]), "› Child attribute")
		require.Equal(t, 1, strings.Count(ansi.Strip(strings.Join(lines[start:], "\n")), "›"))
	}
	m.focus = focusTree
	lines, start := m.detailsContent(26)
	require.NotContains(t, ansi.Strip(strings.Join(lines[start:], "\n")), "›")
}

func TestEnterDetailsKeepsLongResourceAtTopUntilDown(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 100, 16
	m.snapshot.Nodes["n"].Details = []string{strings.Repeat("long detail ", 100)}
	m.detailIndex, m.detailOffset = 2, 40
	m.enterDetails()
	view := ansi.Strip(strings.Join(m.detailsView(31, 10), "\n"))
	require.True(t, m.detailManual)
	require.Zero(t, m.detailOffset)
	require.Equal(t, -1, m.detailIndex)
	for _, want := range []string{"Engineering", "↓ links", "ctrl+u/d scroll"} {
		require.Contains(t, view, want)
	}
	key(m, tea.KeyCtrlD)
	require.Equal(t, 1, m.detailOffset)
	require.Equal(t, -1, m.detailIndex)
	key(m, tea.KeyDown)
	require.Zero(t, m.detailIndex)
	require.False(t, m.detailManual)
	require.Contains(t, ansi.Strip(strings.Join(m.detailsView(31, 10), "\n")), "› Direct key  kid")
	key(m, tea.KeyEnter)
	require.Equal(t, "k", m.selectedNode().Ref)
}

func TestEnterDetailsFirstLinkAtViewportBoundary(t *testing.T) {
	m, _ := setupModel(t)
	m.width = 60
	_, start := m.detailsContent(58)
	require.Positive(t, start)
	// Four frame rows, two borders, one heading, then exactly start content rows.
	m.height = start + 7
	m.enterDetails()
	require.Equal(t, -1, m.detailIndex)
	m.height++
	m.enterDetails()
	require.Zero(t, m.detailIndex)
	require.Zero(t, m.detailOffset)
	require.Contains(t, ansi.Strip(m.View()), "› Direct key  kid")
	key(m, tea.KeyEnter)
	require.Equal(t, "k", m.selectedNode().Ref)
}

func TestEnterDetailsNoRelationships(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n"].Children = nil
	m.snapshot.Nodes["n"].Links = nil
	m.width, m.height = 38, 8
	m.enterDetails()
	require.Zero(t, m.detailIndex)
	require.NotContains(t, ansi.Strip(m.View()), "↓ links")
	key(m, tea.KeyDown)
	require.Equal(t, 1, m.detailOffset)
}
