package tui

import (
	"fmt"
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

// A View can be buffered and superseded before reaching the terminal. For
// long previews it only identifies which lines Space may acknowledge.
type previewReview struct {
	text                       string
	width, height              int
	offset                     int
	renderedStart, renderedEnd int
	controls                   []string
	acknowledged               []bool
}

const (
	reviewNotice = "Review the entire preview before confirming."
	resizeNotice = "Resize the terminal to review and confirm."
)

func (m *model) confirmation() (confirmationLayout, bool) {
	e, ok := m.editor.(confirmationEditor)
	if !ok {
		m.review = previewReview{}
		return confirmationLayout{}, false
	}
	text := e.PreviewText()
	if text == "" {
		m.review = previewReview{}
		return confirmationLayout{}, false
	}
	d := m.dialogLayout()
	preview := wrapLines(plainLines(text), d.width)
	if text != m.review.text || m.width != m.review.width || m.height != m.review.height {
		m.review = previewReview{text: text, width: m.width, height: m.height, acknowledged: make([]bool, len(preview))}
	}
	controls := formLines(e.Controls(), d.width, true)
	height := max(0, d.height-len(controls))
	usable := m.width >= 40 && m.height >= 12 && len(controls) > 0 && height > 0
	if !usable || !slices.Equal(m.review.controls, controls) {
		m.review.controls = nil
		m.review.renderedEnd = 0
	}
	return confirmationLayout{preview: preview, controls: controls, height: height, usable: usable}, true
}

func (m *model) reviewComplete(layout confirmationLayout) bool {
	return layout.usable && len(m.review.acknowledged) == len(layout.preview) &&
		!slices.Contains(m.review.acknowledged, false) && slices.Equal(m.review.controls, layout.controls)
}

func (m *model) acknowledgePreview(layout confirmationLayout) {
	r := &m.review
	end := min(len(layout.preview), r.offset+layout.height)
	if !layout.usable || r.offset != r.renderedStart || end != r.renderedEnd || !slices.Equal(r.controls, layout.controls) {
		return
	}
	for i := r.offset; i < end; i++ {
		r.acknowledged[i] = true
	}
	if next := slices.Index(r.acknowledged, false); next >= 0 {
		r.offset = min(next, len(layout.preview)-layout.height)
		r.renderedEnd = 0
	}
}

func (m *model) confirmationView(width, height int, layout confirmationLayout) []string {
	if !layout.usable || layout.height+len(layout.controls) > height {
		return []string{"Resize to review and confirm.", "The controls need more room."}
	}
	r := &m.review
	r.offset = clamp(r.offset, 0, max(0, len(layout.preview)-layout.height))
	r.renderedStart = r.offset
	r.renderedEnd = min(len(layout.preview), r.offset+layout.height)
	r.controls = slices.Clone(layout.controls)
	if len(layout.preview) <= layout.height {
		// A single page needs no extra key before using the confirmation form.
		m.acknowledgePreview(layout)
	}
	complete := m.reviewComplete(layout)
	if m.status == resizeNotice || (m.status == reviewNotice && complete) {
		m.status = ""
	}
	lines := slices.Clone(layout.preview[r.offset:r.renderedEnd])
	if len(lines) < layout.height {
		lines = append(lines, "")
	}
	controls := slices.Clone(layout.controls)
	if complete {
		styleForm(controls, width)
	} else {
		for i, line := range controls {
			if rest, ok := strings.CutPrefix(line, "┃"); ok {
				line = "│" + rest
			}
			controls[i] = mutedStyle.Render(line)
		}
	}
	return append(lines, controls...)
}

func (m *model) scrollPreview(delta int, layout confirmationLayout) {
	if !layout.usable {
		return
	}
	r := &m.review
	next := clamp(r.offset+delta, 0, max(0, len(layout.preview)-layout.height))
	if next != r.offset {
		r.offset = next
		r.renderedEnd = 0
	}
}

func (m *model) reviewFooter(layout confirmationLayout, back string) string {
	if !layout.usable {
		return back
	}
	if !m.reviewComplete(layout) {
		count := 0
		for _, ack := range m.review.acknowledged {
			if ack {
				count++
			}
		}
		progress := fmt.Sprintf("%d/%d", count, len(layout.preview))
		full := "Space acknowledge page  " + progress + " lines  " + back
		if len(full) > m.width {
			full = "Space acknowledge  " + progress + "  esc back"
		}
		if len(full) > m.width {
			full = "Space review  " + progress
		}
		return fitHints(m.width, []string{full, "PgUp/PgDn scroll"})
	}
	if len(layout.preview) > layout.height {
		return fitHints(m.width, []string{"Reviewed", back, "PgUp/PgDn scroll"})
	}
	return back
}
