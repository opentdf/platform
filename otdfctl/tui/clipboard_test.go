package tui

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestBrowseCopySelection(t *testing.T) {
	m, _ := setupModel(t)
	var copied []string
	m.deps.clipboard = clipboardFunc(func(text string) error { copied = append(copied, text); return nil })
	const id = "12345678-abcd-4321-9876-123456789abc"
	const fqn = "https://example/attr/clearance/value/" + id
	m.goTo("v", false)
	n := m.selectedNode()
	n.ID = "\x1b[31m" + id + "\x1b[0m\r\n"
	n.FQN = fqn + "\u202e\t"
	m.status = "Prior warning"
	chars(m, "y")
	require.Equal(t, "Copied ID: 12345678…", m.status)
	key(m, tea.KeyTab)
	require.Equal(t, "Prior warning", m.status)
	chars(m, "Y")
	require.Contains(t, m.status, "Copied FQN")
	require.NotContains(t, m.status, id)
	n.FQN = ""
	chars(m, "Y")
	require.Equal(t, "Copied ID: 12345678…", m.status)
	chars(m, "/")
	chars(m, "y")
	chars(m, "Y")
	require.Equal(t, "yY", m.searchDraft)
	key(m, tea.KeyEsc)
	require.Equal(t, []string{id, fqn, id}, copied)
	m.deps.clipboard = clipboardFunc(func(string) error { return errors.New("private error details") })
	chars(m, "y")
	require.Contains(t, m.status, "Could not copy ID")
	require.NotContains(t, m.status, "private")
}

func TestCopyWhileLoadingPreservesFailure(t *testing.T) {
	m, _ := setupModel(t)
	const failure = "Operation failed. Refresh to check the current inventory."
	m.loading, m.status = true, failure
	m.deps.clipboard = clipboardFunc(func(string) error { t.Fatal("clipboard invoked while loading"); return nil })
	for _, binding := range []string{"y", "Y"} {
		chars(m, binding)
		require.Equal(t, failure, m.status)
		require.Empty(t, m.transientNotice)
	}
}

func TestClipboardTransport(t *testing.T) {
	var terminal bytes.Buffer
	var local []string
	native := clipboardFunc(func(text string) error { local = append(local, text); return nil })
	env := func(string) string { return "" }
	require.NoError(t, selectClipboard(env, &terminal, native).WriteText("local"))
	require.Empty(t, terminal.String())
	for _, name := range []string{"SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"} {
		terminal.Reset()
		remote := func(key string) string {
			if key == name {
				return "ssh"
			}
			return ""
		}
		require.Nil(t, selectClipboard(remote, nil, native))
		require.NoError(t, selectClipboard(remote, &terminal, native).WriteText("id"))
		require.Equal(t, "\x1b]52;c;aWQ=\a", terminal.String())
	}
	require.Equal(t, []string{"local"}, local)
}

func TestCopyToastExpiry(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.clipboard = clipboardFunc(func(string) error { return nil })
	m.status = "Inventory warning"
	require.NotNil(t, chars(m, "y"))
	first := toastExpiry{m.toastID, m.status}
	require.NotNil(t, chars(m, "y"))
	m.Update(first)
	require.Equal(t, "Copied ID: n-id", m.status)
	m.Update(toastExpiry{m.toastID, m.status})
	require.Equal(t, "Inventory warning", m.status)
	chars(m, "y")
	expiry := toastExpiry{m.toastID, m.status}
	m.status = "Refresh failed"
	m.Update(expiry)
	require.Equal(t, "Refresh failed", m.status)
	chars(m, "y")
	old := toastExpiry{m.toastID, m.status}
	m.reset(false)
	m.operationNotice(old.notice)
	m.Update(old)
	require.Equal(t, old.notice, m.status)
}

// Find coordinates in the actual composed frame, independently of hit testing.
func copyCell(t *testing.T, m *model, needle string) tea.MouseMsg {
	t.Helper()
	frame := ansi.Strip(m.View())
	for y, line := range strings.Split(frame, "\n") {
		if i := strings.LastIndex(line, needle); i >= 0 && ansi.StringWidth(line[:i]) >= listWidth(m.width) {
			return tea.MouseMsg{X: ansi.StringWidth(line[:i]), Y: y, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress}
		}
	}
	t.Fatalf("missing %q in %s", needle, frame)
	return tea.MouseMsg{}
}

func clickCopy(m *model, press tea.MouseMsg) tea.Cmd {
	m.Update(press)
	press.Action = tea.MouseActionRelease
	_, cmd := m.Update(press)
	return cmd
}

func TestCopyRenderedFields(t *testing.T) {
	m, _ := setupModel(t)
	var copied []string
	m.deps.clipboard = clipboardFunc(func(s string) error { copied = append(copied, s); return nil })
	m.goTo("v", false)
	const id = "12345678-abcd-4321-9876-123456789abc"
	n := m.selectedNode()
	n.ID = id
	require.NotContains(t, m.View(), "[copy]")
	press := copyCell(t, m, "12345678…")
	require.NotNil(t, clickCopy(m, press))
	press.X = m.width - 2
	require.NotNil(t, clickCopy(m, press))
	require.Equal(t, "Copied ID: 12345678…", m.status)
	require.NotNil(t, clickCopy(m, copyCell(t, m, "FQN:")))
	n.FQN = "https://example/attr/" + strings.Repeat("long/", 14) + "tail"
	m.Update(tea.WindowSizeMsg{Width: 27, Height: 12})
	m.setFocus(focusDetails)
	m.scrollDetails(5)
	require.NotNil(t, clickCopy(m, copyCell(t, m, "tail")))
	require.Equal(t, []string{id, id, "https://example/attr/clearance/value/secret", n.FQN}, copied)
}

func TestCopyURI(t *testing.T) {
	m, _ := setupModel(t)
	var copied []string
	m.deps.clipboard = clipboardFunc(func(s string) error { copied = append(copied, s); return nil })
	m.goTo("k", false)
	n := m.selectedNode()
	n.KASURI = "https://kas.example:9999/full%2Fpath"
	chars(m, "Y")
	require.Equal(t, "Copied URI: https://kas.example:9999", m.status)
	clickCopy(m, copyCell(t, m, "KAS URI:"))
	n.KASURI = "https://user:pwd@kas.example/private?token=secret#fragment"
	chars(m, "Y")
	clickCopy(m, copyCell(t, m, "KAS URI:"))
	require.Equal(t, []string{"https://kas.example:9999/full%2Fpath", "https://kas.example:9999/full%2Fpath", "https://kas.example", "https://kas.example"}, copied)
	for _, secret := range []string{"user:", "pwd", "private", "token", "fragment"} {
		require.NotContains(t, m.View(), secret)
	}
}

func TestCopyParentURI(t *testing.T) {
	m, _ := setupModel(t)
	const uri = "https://kas.example/full/path"
	m.snapshot.Nodes["server"] = &console.Node{Ref: "server", Kind: "kas", Label: uri, KASURI: uri, Children: []string{"k"}}
	m.snapshot.Roots["kas"] = []string{"server"}
	k := m.snapshot.Nodes["k"]
	k.Parent, k.KASURI = "server", uri
	var copied []string
	m.deps.clipboard = clipboardFunc(func(s string) error { copied = append(copied, s); return nil })
	m.goTo("k", false)
	require.NotContains(t, m.View(), "[copy]")
	parent := copyCell(t, m, "kas.example")
	parent.X = m.width - 2
	require.NotNil(t, clickCopy(m, parent))
	chars(m, "Y")
	m.goTo("server", false)
	require.NotNil(t, clickCopy(m, copyCell(t, m, "URI:")))
	require.Equal(t, []string{uri, uri, uri}, copied)
}

func TestCopyRejectsUnintendedClicks(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.clipboard = clipboardFunc(func(string) error { t.Fatal("unexpected copy"); return nil })
	press := copyCell(t, m, "ID: n-id")
	release := press
	release.Action = tea.MouseActionRelease
	m.Update(release)
	m.Update(press)
	motion := press
	motion.Action = tea.MouseActionMotion
	motion.X++
	m.Update(motion)
	m.Update(release)
	m.Update(press)
	m.Update(tea.WindowSizeMsg{Width: m.width, Height: m.height})
	m.Update(release)
	m.Update(press)
	m.selectedNode().ID = "changed"
	m.Update(release)
	border := press
	border.X = m.width - 1
	clickCopy(m, border)
	border.X = listWidth(m.width)
	clickCopy(m, border)
	border.X--
	clickCopy(m, border)
	clickCopy(m, copyCell(t, m, "Type:"))
	m.mode = modeHelp
	clickCopy(m, press)
	m.mode = modeBrowse
	m.loading = true
	clickCopy(m, press)
	m.loading = false
	require.NotNil(t, chars(m, "m"))
	require.True(t, m.mouseDisabled)
	clickCopy(m, press)
	require.NotNil(t, chars(m, "m"))
	require.False(t, m.mouseDisabled)
}

func TestCopyHintsAndSearchUseSafeFields(t *testing.T) {
	m, _ := setupModel(t)
	n := m.selectedNode()
	n.FQN = "not a URL"
	n.KASURI = "https://example.com/kas"
	require.Contains(t, m.browseFooter(180), "[Y] Copy URI")
	require.NotContains(t, m.browseFooter(180), "[Y] Copy FQN")
	n.FQN = "https://user:private@example.com/secret?key=token"
	for _, word := range []string{"private", "secret", "token"} {
		require.False(t, matchesTreeQuery(n, word))
		require.NotContains(t, m.View(), word)
	}
	m.loading = true
	m.status = "Operation failed. Refresh to check the current inventory."
	require.Nil(t, chars(m, "m"))
	require.Contains(t, m.status, "Operation failed")
}

func TestMouseToggleKeepsKeyboardCopy(t *testing.T) {
	m, _ := setupModel(t)
	var copied string
	m.deps.clipboard = clipboardFunc(func(s string) error { copied = s; return nil })
	press := copyCell(t, m, "ID: n-id")
	press.X = listWidth(m.width) + 1
	require.NotNil(t, chars(m, "m"))
	require.Nil(t, clickCopy(m, press))
	require.Empty(t, copied)
	chars(m, "y")
	require.Equal(t, "n-id", copied)
	copied = ""
	require.NotNil(t, chars(m, "m"))
	require.NotNil(t, clickCopy(m, press))
	require.Equal(t, "n-id", copied)
}
