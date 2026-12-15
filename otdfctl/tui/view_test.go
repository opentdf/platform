package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestPolicyRowSummaries(t *testing.T) {
	m := &model{snapshot: fixture()}
	nodes := m.snapshot.Nodes
	nodes["a"].Status = "inactive"
	nodes["a"].Details = []string{"Rule: hierarchy"}
	nodes["v"].Links = append(nodes["v"].Links, "k")
	nodes["c"] = &console.Node{Kind: "condition", Label: "Staff", Links: []string{"m"}, DynamicUse: true}
	nodes["read"] = &console.Node{Kind: "action", Label: "global / read\x1b]52;c;SECRET\a"}
	nodes["m"].Links = []string{"read", "c", "v", "missing"}
	nodes["p"] = &console.Node{Kind: "provider", Label: "Remote", Links: []string{"k"}, Details: []string{"Configuration: SECRET"}}
	nodes["k"].Status = "rotated"
	nodes["k"].Base = true
	nodes["k"].Details = []string{"Algorithm: ALGORITHM_RSA_2048", "SECRET"}
	nodes["k"].Links = []string{"p", "n", "v"}
	for ref, want := range map[string][]string{
		"n": {"Engineering", "1 attr · 1 key"}, "a": {"Clearance inactive", "HIERARCHY", "1 value · 1 subj · 0 keys"}, "v": {"Secret", "1 subj · 1 key"}, "m": {"Engineering/Clearance/Secret", "read", "Condition unavailable"}, "c": {"Condition unavailable", "Engineering/Clearance/Secret · dynamic use"}, "p": {"Remote", "—", "1 "}, "k": {"kid [BASE] rotated", "RSA_2048", "2"},
	} {
		m.domain = domainForKind(nodes[ref].Kind)
		cols, _ := columnsFor(domains[m.domain], 100)
		line := ansi.Strip(m.treeLine(cols, treeRow{ref: ref}, false))
		for _, part := range want {
			require.Contains(t, line, part, ref)
		}
		require.NotContains(t, line, "SECRET")
	}
	nodes["kas"] = &console.Node{Kind: "kas", Label: "https://user:SECRET@kas.test/path?token=SECRET", Children: []string{"k"}}
	cols, _ := columnsFor("kas", 100)
	require.Contains(t, ansi.Strip(m.treeLine(cols, treeRow{ref: "kas"}, false)), "https://kas.test  1 key")
}

func TestViewBarAndCompactFocus(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 132, 24
	view := ansi.Strip(m.View())
	for _, want := range []string{"OpenTDF", "[p] Profiles", "[1] Policy", "[2] Keys", "[3] Mappings", "[4] Access Test", "[5] Audit", "NAME", "RULE", "SUMMARY"} {
		require.Contains(t, view, want)
	}
	require.NotContains(t, view, "NAVIGATION")
	require.Equal(t, 2, strings.Count(view, "╭"))
	require.Equal(t, 1, strings.Count(view, "[n] New"))
	chars(m, "2")
	view = ansi.Strip(m.View())
	for _, want := range []string{"KAS & Keys", "Providers", "KAS / KEY ID", "ALG", "MODE", "MAPS"} {
		require.Contains(t, view, want)
	}
	chars(m, "3")
	view = ansi.Strip(m.View())
	for _, want := range []string{"Subject Mappings", "Conditions", "Actions"} {
		require.Contains(t, view, want)
	}
	m.width, m.height = 38, 8
	chars(m, "4")
	view = ansi.Strip(m.View())
	require.Contains(t, view, "Press Enter to test access.")
	require.NotContains(t, view, "NAVIGATION")
	require.Equal(t, 1, strings.Count(view, "╭"))
}

func TestBrowseFrameSizesAndHelp(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n"].Label = strings.Repeat("界", 60)
	for _, width := range []int{1, 20, 89, 90, 100, 120, 140} {
		for _, f := range []focus{focusTree, focusDetails} {
			m.width, m.height, m.focus = width, 12, f
			lines := strings.Split(m.View(), "\n")
			require.Len(t, lines, m.height)
			for _, line := range lines {
				require.Equal(t, width, ansi.StringWidth(line))
			}
		}
	}
	m.mode, m.height = modeHelp, 24
	view := ansi.Strip(m.View())
	require.Contains(t, view, "KEYBOARD GUIDE  ·  Policy Tree")
	require.Contains(t, view, "[d] Remove key")
	require.Contains(t, view, "n,c / e,u")
	m.snapshot.Warnings = []string{"partial"}
	require.NotContains(t, ansi.Strip(m.View()), "[d] Remove key")
}

func TestTreeSelectionAndCompactMapping(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 100, 20
	nodes := m.snapshot.Nodes
	nodes["n"].Status = "active"
	require.Contains(t, ansi.Strip(m.View()), "›▾ Engineering")
	require.NotContains(t, ansi.Strip(m.View()), "● active")
	m.treeIndex = 1
	view := ansi.Strip(m.View())
	require.NotContains(t, view, "›▾ Engineering")
	require.Contains(t, view, "›  ▸ Clearance")

	setupTableRows(m)
	m.changeDomain(domainForKind("mapping"))
	for _, size := range [][2]int{{100, 32}, {140, 42}} {
		m.width, m.height = size[0], size[1]
		lines := strings.Split(ansi.Strip(m.View()), "\n")
		require.Len(t, lines, m.height)
		var header, row string
		for _, line := range lines {
			require.Equal(t, m.width, ansi.StringWidth(line))
			left := ansi.Truncate(line, listWidth(m.width), "")
			if strings.Contains(left, "ACTIONS") {
				header = left
			}
			if strings.Contains(left, "›· ") {
				row = left
			}
		}
		path := "Clearance/Secret"
		if m.width == 140 {
			path = "Engineering/" + path
		}
		assertMappingColumns(t, header, row, path)
		require.NotContains(t, row, nodes["c"].ID[:8])
	}
}

func TestFooterKeepsWholeHints(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 24, 12
	lines := strings.Split(ansi.Strip(m.View()), "\n")
	require.NotContains(t, lines[len(lines)-2], "[n]")
	require.Equal(t, "[enter] Collapse", strings.TrimSpace(lines[len(lines)-1]))
}

func TestMappingActionScopeAcrossMappings(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("action")}
	nodes := m.snapshot.Nodes
	nodes["global"] = &console.Node{Kind: "action", Label: "global / read"}
	nodes["scoped"] = &console.Node{Kind: "action", NamespaceID: "global-ns-id", Label: "global / read"}
	nodes["local"] = &console.Node{Kind: "action", NamespaceID: "n-id", Label: "Engineering / read"}
	nodes["write"] = &console.Node{Kind: "action", NamespaceID: "n-id", Label: "Engineering / write"}
	cols, _ := columnsFor("mapping", 100)
	actionCols, _ := columnsFor("action", 53)
	for ref, want := range map[string]string{"global": "read", "scoped": "global / read", "local": "Engineering / read", "write": "Engineering / write"} {
		actionLine := m.treeLine(actionCols, treeRow{ref: ref}, false)
		require.Equal(t, "· "+want, strings.TrimSpace(ansi.Cut(actionLine, 0, actionCols.name)))

		nodes["m"].Links = []string{"v", ref}
		line := m.treeLine(cols, treeRow{ref: "m"}, false)
		require.Equal(t, want, strings.TrimSpace(ansi.Cut(line, cols.name, cols.name+cols.actions)))
	}
}

func TestTesterExplainsUnavailableInventory(t *testing.T) {
	m, _ := setupModel(t)
	m.changeDomain(domainForKind("tester"))
	m.width, m.height, m.status = 60, 14, ""
	for _, f := range []focus{focusTree, focusDetails} {
		m.focus = f
		m.snapshot, m.loading = fixture(), true
		view := ansi.Strip(m.View())
		require.Contains(t, view, "Loading inventory")
		require.NotContains(t, strings.ToLower(view), "enter")
		m.snapshot, m.loading = nil, false
		view = ansi.Strip(m.View())
		require.Contains(t, view, "Inventory unavailable")
		require.NotContains(t, strings.ToLower(view), "enter")
	}
}

func TestDetailsFooterRequiresSelectedLink(t *testing.T) {
	m, _ := setupModel(t)
	m.focus, m.detailIndex = focusDetails, -1
	footer := m.browseFooter(100)
	require.Contains(t, footer, "[↓] To links")
	require.NotContains(t, footer, "[enter] Follow")
	m.detailIndex = 0
	require.Contains(t, m.browseFooter(100), "[enter] Follow")
}
