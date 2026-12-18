package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestCreateChooserRoutes(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.newEditor = defaultDependencies().newEditor
	s := m.snapshot
	for _, n := range []*console.Node{
		{Kind: "condition", Ref: "c", ID: "c-id"},
		{Kind: "action", Ref: "read", ID: "read-id"},
		{Kind: "provider", Ref: "p", ID: "p-id"},
		{Kind: "kas", Ref: "s", ID: "s-id", KASURI: "https://kas.test", Children: []string{"k"}},
	} {
		s.Nodes[n.Ref] = n
		s.Roots[n.Kind] = []string{n.Ref}
	}
	s.Nodes["k"].Parent, s.Nodes["k"].KASURI, s.Nodes["k"].Status = "s", s.Nodes["s"].KASURI, "active"
	for _, tc := range []struct {
		ref    string
		labels []string
	}{
		{"n", []string{"Attribute", "Namespace"}},
		{"a", []string{"Value", "Attribute", "Namespace"}},
		{"v", []string{"Subject Mapping", "Value", "Attribute"}},
		{"m", []string{"Subject Mapping", "Condition Set", "Action"}},
		{"c", []string{"Condition Set", "Subject Mapping", "Action"}},
		{"read", []string{"Action", "Subject Mapping", "Condition Set"}},
		{"s", []string{"KAS", "Key", "Key → Policy Mapping"}},
		{"k", []string{"KAS", "Key", "Key → Policy Mapping"}},
		{"p", []string{"Provider Config"}},
	} {
		m.goTo(tc.ref, false)
		chars(m, "n")
		require.Equal(t, modeCreate, m.mode, tc.ref)
		opts := m.createOptions()
		require.Len(t, opts, len(tc.labels), tc.ref)
		for i, label := range tc.labels {
			require.Equal(t, label, opts[i].label, tc.ref)
			key(m, tea.KeyEnter)
			require.Equal(t, modeEditor, m.mode, label)
			require.Equal(t, "create:"+opts[i].kind, m.editorOp)
			key(m, tea.KeyEsc)
			require.Equal(t, modeCreate, m.mode)
			key(m, tea.KeyDown)
		}
		key(m, tea.KeyEsc)
	}
}

func TestCreateKeyPrerequisites(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	m.goTo("k", false)
	k := s.Nodes["k"]
	k.Status = "active"
	mapping := createOption{"key-mapping", "Key → Policy Mapping"}
	require.Contains(t, m.createOptions(), mapping)
	s.Nodes["a"].Status = "inactive"
	s.Nodes["v"].Links = []string{"k"}
	require.NotContains(t, m.createOptions(), mapping)
	s.Nodes["a"].Status = "active"
	k.Status = "rotated"
	require.NotContains(t, m.createOptions(), mapping)
	s.Nodes["s"] = &console.Node{Kind: "kas", Ref: "s", ID: "s-id", Children: []string{"k"}}
	s.Roots["kas"] = []string{"s"}
	k.Parent = "s"
	require.NotContains(t, m.createOptions(), createOption{"key", "Key"})
	k.KASURI, s.Nodes["s"].KASURI = "https://kas.test", "https://kas.test"
	require.Contains(t, m.createOptions(), createOption{"key", "Key"})
}

func TestAuditBlocksWriteShortcuts(t *testing.T) {
	m, _ := setupModel(t)
	m.changeDomain(domainForKind("audit"))
	require.NotNil(t, m.selectedNode())
	require.Empty(t, m.createOptions())
	require.Equal(t, []string{"[t] Test access"}, m.actionHints())
	for _, binding := range []string{"n", "c", "e", "u", "a", "d", "D", "r"} {
		chars(m, binding)
		require.Equal(t, modeBrowse, m.mode)
		require.Contains(t, m.status, "read-only")
	}
}
