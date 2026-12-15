package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/manage"
	"github.com/stretchr/testify/require"
)

func TestCreateDialogFrame(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n"].Label = "example.com\x1b]52;c;SECRET\a"
	chars(m, "n")
	for _, size := range []tea.WindowSizeMsg{{Width: 40, Height: 12}, {Width: 48, Height: 14}, {Width: 101, Height: 32}} {
		m.Update(size)
		view := ansi.Strip(m.View())
		require.Contains(t, view, "Target: example.com")
		require.NotContains(t, view, "SECRET")
		require.Contains(t, view, "› Attribute")
		require.Equal(t, 1, strings.Count(view, "enter continue"))
		require.Contains(t, view, "esc back")
		lines := strings.Split(view, "\n")
		require.Len(t, lines, size.Height)
		top, bottom := -1, -1
		for i, line := range lines {
			require.Equal(t, size.Width, ansi.StringWidth(line))
			if strings.Contains(line, "╭") {
				top = i
			}
			if strings.Contains(line, "╰") {
				bottom = i
			}
		}
		require.Positive(t, top)
		require.Greater(t, bottom, top)
		require.InDelta(t, top, size.Height-1-bottom, 1)
		require.Equal(t, min(74, size.Width), ansi.StringWidth(strings.TrimSpace(lines[top])))
		require.Equal(t, max(0, (size.Width-74)/2), strings.Index(lines[top], "╭"))
	}
}

func TestThreeChoiceDialogAtMinimumSize(t *testing.T) {
	m, _ := setupModel(t)
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 12})
	m.goTo("a", false)
	chars(m, "n")
	key(m, tea.KeyDown)
	key(m, tea.KeyDown)
	view := ansi.Strip(m.View())
	for _, want := range []string{"New resource", "Target: Clearance", "Value", "Attribute", "› Namespace", "enter continue", "esc back", "╯"} {
		require.Contains(t, view, want)
	}
}

func TestCreateDialogContext(t *testing.T) {
	m, _ := setupModel(t)
	for _, tc := range []struct{ ref, kind, title, context string }{
		{"k", "kas", "Create KAS", "Profile: test"},
		{"", "provider", "Create provider config", "Profile: test"},
		{"k", "key", "Create key", "From: kid"},
		{"k", "key-mapping", "Create key → policy mapping", "From: kid"},
		{"m", "condition", "Create condition set", "From: Mapping"},
	} {
		if tc.ref == "" {
			m.changeDomain(domainForKind("provider"))
		} else {
			m.goTo(tc.ref, false)
		}
		m.mode = modeEditor
		m.editorOp = "create:" + tc.kind
		require.Equal(t, tc.title, m.dialogTitle())
		require.Equal(t, tc.context, ansi.Strip(m.dialogSubtitle(40)))
	}
}

func TestDialogFormResizesAndSanitizes(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.editorOp, m.editorReturn = modeEditor, "create:namespace", modeCreate
	e, err := manage.New(m.editorOp, m.selectedNode(), m.snapshot)
	require.NoError(t, err)
	m.editor = e
	e.Init()
	for _, size := range []tea.WindowSizeMsg{{Width: 100, Height: 32}, {Width: 48, Height: 14}} {
		m.Update(size)
		view := ansi.Strip(m.View())
		for _, want := range []string{"Profile: test", "│ Namespace name", ">", "enter submit", "esc back to chooser", "╯"} {
			require.Contains(t, view, want)
		}
		require.NotContains(t, view, "Target:")
		require.NotContains(t, view, "┃")
	}
	m.editorOp = "update"
	m.editor = &fakeEditor{view: "┃ Label\n┃ > 漢字\x1b]52;c;SECRET\a\u202e"}
	view := ansi.Strip(m.View())
	require.Contains(t, view, "Edit namespace")
	require.Contains(t, view, "Target: Engineering")
	require.Contains(t, view, "> 漢字")
	require.NotContains(t, view, "SECRET")
	require.NotContains(t, view, "\u202e")
	m.editorOp = "create:attribute"
	require.Contains(t, ansi.Strip(m.View()), "From: Engineering")
}

type dialogControls struct {
	reviewingEditor
	controls string
}

func (e *dialogControls) Controls() string { return e.controls }

func TestDialogRejectsOverflowingControls(t *testing.T) {
	m, _ := setupModel(t)
	m.mode = modeEditor
	e := &dialogControls{controls: strings.Repeat("Required field\n", 7) + "Selected: Apply"}
	e.preview = strings.Repeat("界", 22) + "FULL-REVIEW-ID"
	m.editor = e
	m.Update(tea.WindowSizeMsg{Width: 48, Height: 14})
	require.Contains(t, ansi.Strip(m.View()), "Resize")
	require.Nil(t, chars(m, "y"))
	require.False(t, e.ready)
	m.Update(tea.WindowSizeMsg{Width: 48, Height: 15})
	first := ansi.Strip(m.View())
	require.Contains(t, first, strings.Repeat("界", 22))
	require.NotContains(t, first, "FULL-REVIEW-ID")
	require.Contains(t, first, "Selected: Apply")
	require.Nil(t, chars(m, "y"))
	require.False(t, e.ready)
	key(m, tea.KeySpace)
	second := ansi.Strip(m.View())
	require.Contains(t, second, "FULL-REVIEW-ID")
	require.Contains(t, second, "Selected: Apply")
	require.Contains(t, second, "╯")
	layout, ok := m.confirmation()
	require.True(t, ok)
	require.False(t, m.reviewComplete(layout))
	key(m, tea.KeySpace)
	require.True(t, m.reviewComplete(layout))
}

type spaceEditor struct {
	reviewingEditor
	spaces int
}

func (e *spaceEditor) Update(msg tea.Msg) tea.Cmd {
	if k, ok := msg.(tea.KeyMsg); ok && k.String() == " " {
		e.spaces++
	}
	return e.reviewingEditor.Update(msg)
}

func TestDialogAcknowledgesOnlyLastRenderedRange(t *testing.T) {
	m, _ := setupModel(t)
	e := &spaceEditor{}
	e.preview = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight"
	m.mode, m.editor = modeEditor, e
	m.Update(tea.WindowSizeMsg{Width: 48, Height: 12})
	key(m, tea.KeySpace) // No frame yet.
	first := ansi.Strip(m.View())
	require.Contains(t, first, "Space")
	require.Contains(t, first, "0/8")
	key(m, tea.KeyPgDown)
	key(m, tea.KeySpace) // The current range has not rendered.
	require.Contains(t, ansi.Strip(m.View()), "0/8")
	key(m, tea.KeySpace)
	key(m, tea.KeySpace) // No intervening render.
	key(m, tea.KeyRight)
	require.False(t, e.selected)
	frame := ansi.Strip(m.View())
	require.Contains(t, frame, "4/8")
	require.Contains(t, frame, "one")
	require.Contains(t, frame, "Selected: Cancel")
	require.Zero(t, e.spaces)
	key(m, tea.KeySpace)
	require.NotContains(t, ansi.Strip(m.View()), "Space")
	key(m, tea.KeySpace) // Forward to KID or other normal form input.
	require.Equal(t, 1, e.spaces)
	e.preview = strings.Replace(e.preview, "one", "ONE", 1)
	key(m, tea.KeySpace)
	require.Contains(t, ansi.Strip(m.View()), "0/8")
	key(m, tea.KeySpace)
	require.Contains(t, ansi.Strip(m.View()), "4/8")
	m.Update(tea.WindowSizeMsg{Width: 48, Height: 13})
	key(m, tea.KeySpace)
	require.Contains(t, ansi.Strip(m.View()), "0/8")
	require.Equal(t, 1, e.spaces)
}

func TestDialogSinglePageDoesNotConsumeSpace(t *testing.T) {
	m, _ := setupModel(t)
	e := &spaceEditor{}
	e.preview = "One change"
	m.mode, m.editor = modeEditor, e
	require.NotContains(t, ansi.Strip(m.View()), "Space")
	key(m, tea.KeySpace)
	require.Equal(t, 1, e.spaces)
	key(m, tea.KeyRight)
	require.True(t, e.selected)
}
