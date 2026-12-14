package tui

import (
	"slices"
	"strings"
)

// confirmationEditor exposes the separately scrollable preview and controls.
type confirmationEditor interface {
	PreviewText() string
	Controls() string
}

type confirmationLayout struct {
	preview, controls []string
	height            int
	usable            bool
}

func (m *model) confirmation() (confirmationLayout, bool) {
	e, ok := m.editor.(confirmationEditor)
	if !ok || e.PreviewText() == "" {
		return confirmationLayout{}, false
	}
	text := e.PreviewText()
	preview := wrapLines(plainLines(text), m.width)
	if text != m.previewText || m.width != m.previewWidth {
		m.previewText, m.previewWidth = text, m.width
		m.previewControls = nil
		m.previewSeen = make([]bool, len(preview))
		m.previewOffset = 0
	}
	controls := wrapLines(plainLines(e.Controls()), m.width)
	for len(controls) > 0 && strings.TrimSpace(controls[0]) == "" {
		controls = controls[1:]
	}
	for len(controls) > 0 && strings.TrimSpace(controls[len(controls)-1]) == "" {
		controls = controls[:len(controls)-1]
	}
	height := max(0, m.height-4-len(controls))
	usable := m.width >= 40 && m.height >= 12 && len(controls) > 0 && height > 0
	return confirmationLayout{preview: preview, controls: controls, height: height, usable: usable}, true
}

func (m *model) reviewComplete(layout confirmationLayout) bool {
	if !layout.usable || len(m.previewSeen) != len(layout.preview) || !slices.Equal(m.previewControls, layout.controls) {
		return false
	}
	for _, seen := range m.previewSeen {
		if !seen {
			return false
		}
	}
	return true
}

// confirmationView records only lines actually included in an outer render.
// Scrolling over unseen lines cannot satisfy review, and resizing width starts
// review again because the wrapped line boundaries have changed.
func (m *model) confirmationView(width, height int, layout confirmationLayout) []string {
	if !layout.usable {
		return viewport([]string{"Resize to review and confirm.", "Minimum terminal: 40 columns × 12 rows.", "Confirmation controls also need room."}, 0, height, width)
	}
	m.previewOffset = clamp(m.previewOffset, 0, max(0, len(layout.preview)-layout.height))
	for i := m.previewOffset; i < min(len(layout.preview), m.previewOffset+layout.height); i++ {
		m.previewSeen[i] = true
	}
	m.previewControls = append([]string(nil), layout.controls...)
	if m.reviewComplete(layout) && m.status == "Review the entire preview before confirming." {
		m.status = ""
	}
	lines := viewport(layout.preview, m.previewOffset, layout.height, width)
	for _, line := range layout.controls {
		lines = append(lines, fit(line, width))
	}
	return lines
}

func (m *model) scrollPreview(delta int, layout confirmationLayout) {
	if !layout.usable {
		return
	}
	m.previewOffset = clamp(m.previewOffset+delta, 0, max(0, len(layout.preview)-layout.height))
}
