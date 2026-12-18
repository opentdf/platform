package tui

import (
	"errors"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/stretchr/testify/require"
)

func TestWriteNoticeSurvivesFastReload(t *testing.T) {
	for _, tc := range []struct {
		name          string
		applyErr      error
		warning       bool
		notice, after string
	}{
		{"success", nil, false, "Operation completed.", ""},
		{"failure", errors.New("private details"), false, "Operation failed.", "Operation failed. Refresh to check the current inventory."},
		{"warning", nil, true, "Operation completed.", "Inventory is incomplete; writes are disabled."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := setupModel(t)
			m.mode, m.applying = modeEditor, true
			_, cmd := m.Update(appliedMsg{gen: m.gen, editorID: m.editorID, err: tc.applyErr})
			require.True(t, m.loading)
			require.NotNil(t, cmd)
			batch, ok := cmd().(tea.BatchMsg)
			require.True(t, ok)
			require.Len(t, batch, 2, "reload and expiry run independently")
			expiry := toastExpiry{m.toastID, m.status}
			s := fixture()
			if tc.warning {
				s.Warnings = []string{"private details"}
			}
			m.Update(loadedMsg{gen: m.gen, snapshot: s})
			text, success := m.activeToast()
			require.Equal(t, tc.notice, text)
			require.Equal(t, tc.applyErr == nil, success)
			m.Update(expiry)
			require.Equal(t, tc.after, m.status)
			text, _ = m.activeToast()
			require.Empty(t, text)
		})
	}
}

func TestFailedReloadReplacesSuccess(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.applying = modeEditor, true
	m.Update(appliedMsg{gen: m.gen, editorID: m.editorID})
	old := toastExpiry{m.toastID, m.status}
	m.Update(loadedMsg{gen: m.gen, err: errors.New("private details")})
	_, success := m.activeToast()
	require.False(t, success)
	m.Update(old)
	require.Equal(t, "Could not load inventory. Press R to retry.", m.status)
}

func TestUnavailableNoticeRestoresWarning(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Warnings = []string{"incomplete"}
	m.status = "Inventory warning"
	m.deps.clipboard = clipboardFunc(func(string) error { return nil })
	chars(m, "y")
	old := toastExpiry{m.toastID, m.status}
	require.NotNil(t, chars(m, "n"))
	m.Update(old)
	text, success := m.activeToast()
	require.Contains(t, text, "disabled")
	require.False(t, success)
	m.Update(toastExpiry{m.toastID, m.status})
	require.Equal(t, "Inventory warning", m.status)
	chars(m, "e")
	chars(m, "?")
	text, _ = m.activeToast()
	require.Empty(t, text)
	require.Equal(t, "Inventory warning", m.status)
}

func TestAccessTestRestoresBrowseStatus(t *testing.T) {
	for _, status := range []string{"Inventory is incomplete; writes are disabled.", operationFailed} {
		m, _ := setupModel(t)
		m.status = status
		m.deps.clipboard = clipboardFunc(func(string) error { return nil })
		chars(m, "y")
		old := toastExpiry{m.toastID, m.status}
		chars(m, "t")
		require.Equal(t, modeDecision, m.mode)
		require.Empty(t, m.status)
		key(m, tea.KeyCtrlS)
		m.Update(old)
		key(m, tea.KeyEsc)
		require.Equal(t, modeBrowse, m.mode)
		require.Equal(t, status, m.status)
	}
}

func TestProfileSwitchDiscardsTesterReturnStatus(t *testing.T) {
	m, _ := setupModel(t)
	m.status = operationFailed
	chars(m, "t")
	key(m, tea.KeyCtrlP)
	require.Equal(t, modeProfiles, m.mode)
	require.Empty(t, m.testerReturnStatus)
}

func TestReloadClearsNotReadyNotice(t *testing.T) {
	m, _ := setupModel(t)
	chars(m, "R")
	chars(m, "n")
	text, _ := m.activeToast()
	require.Equal(t, "Inventory is not ready.", text)
	old := toastExpiry{m.toastID, m.status}
	s := fixture()
	s.Warnings = []string{"incomplete"}
	m.Update(loadedMsg{gen: m.gen, snapshot: s})
	text, _ = m.activeToast()
	require.Empty(t, text)
	m.Update(old)
	require.Equal(t, "Inventory is incomplete; writes are disabled.", m.status)
}

func TestToastBlocksCoveredCopyField(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 90, 14
	copies := 0
	m.deps.clipboard = clipboardFunc(func(string) error { copies++; return nil })
	press := copyCell(t, m, "ID: n-id")
	chars(m, "y")
	require.True(t, m.toastCovers(press.X, press.Y))
	require.Nil(t, clickCopy(m, press))
	require.Equal(t, 1, copies)
	m.Update(toastExpiry{m.toastID, m.status})
	require.NotNil(t, clickCopy(m, press))
	require.Equal(t, 2, copies)
}
