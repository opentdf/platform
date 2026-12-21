package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"iter"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
)

// StreamList renders a list of items incrementally to w.
//
// In JSON mode (the printer configured for JSON output) it writes a JSON array,
// encoding one item at a time so the full result set is never held in memory.
// This is the memory-bounded path, suitable for very large lists.
//
// In styled mode it renders a bordered, styled table with the given column
// headers, one row per item derived from row. Aligning and styling the table
// requires every cell, so the styled path buffers rows until the stream
// completes; use JSON mode when memory bounds matter for a large result set.
//
// items is an iter.Seq2 yielding (item, err) so callers can feed a paged
// iterator without materializing it. A non-nil err (for example, a failed page
// fetch) aborts the stream and is returned, so a mid-iteration failure surfaces
// to the caller rather than looking like normal exhaustion. row maps an item to
// its table cells and is only invoked in styled mode.
func (c *Cli) StreamList(w io.Writer, headers []string, row func(any) []string, items iter.Seq2[any, error]) error {
	if c.printer != nil && c.printer.json {
		return streamJSONArray(w, items)
	}
	return renderStyledTable(w, headers, row, items)
}

// streamJSONArray writes items as a pretty-printed JSON array, marshaling one
// item at a time to bound memory. Indentation and HTML-escaping match printJSON.
// A non-nil iterator error aborts before closing the array and is returned.
func streamJSONArray(w io.Writer, items iter.Seq2[any, error]) error {
	if _, err := io.WriteString(w, "["); err != nil {
		return err
	}
	first := true
	for item, err := range items {
		if err != nil {
			return err
		}
		b, err := marshalStreamItem(item)
		if err != nil {
			return err
		}
		sep := ",\n  "
		if first {
			sep = "\n  "
			first = false
		}
		if _, err := io.WriteString(w, sep); err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	tail := "]\n"
	if !first {
		tail = "\n]\n"
	}
	_, err := io.WriteString(w, tail)
	return err
}

// marshalStreamItem encodes a single item indented for placement inside the
// streamed array, without a trailing newline.
func marshalStreamItem(item any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("  ", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(item); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// renderStyledTable buffers every row, then renders a rounded, styled table
// matching the look of NewTable. Alignment and styling need all rows, so the
// stream is drained first; a non-nil iterator error aborts before rendering and
// is returned. The rendered table is written to w in a single call.
func renderStyledTable(w io.Writer, headers []string, row func(any) []string, items iter.Seq2[any, error]) error {
	rows := make([][]string, 0)
	for item, err := range items {
		if err != nil {
			return err
		}
		rows = append(rows, row(item))
	}

	maxWidth := TermWidth()
	if maxWidth <= 0 {
		maxWidth = defaultWidth
	}
	headers, rows = fitStreamColumnsToWidth(headers, rows, maxWidth)

	t := table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(styleTable).
		StyleFunc(styledTableCell).
		Rows(rows...)
	if len(headers) > 0 {
		t = t.Headers(headers...)
	}

	view := t.String()
	if lipgloss.Width(view) > maxWidth {
		view = t.Width(maxWidth).String()
	}
	_, err := io.WriteString(w, view+"\n")
	return err
}

// fitStreamColumnsToWidth drops trailing columns and appends "..." when a
// multi-column styled table would exceed maxWidth.
func fitStreamColumnsToWidth(headers []string, rows [][]string, maxWidth int) ([]string, [][]string) {
	colCount := len(headers)
	for _, r := range rows {
		colCount = max(colCount, len(r))
	}
	if colCount <= 1 {
		return headers, rows
	}
	if maxWidth <= 0 {
		maxWidth = defaultWidth
	}

	const cellPadding = 2 // styledTableCell uses Padding(0, 1)

	natural := make([]int, colCount)
	for i := range colCount {
		w := 1
		if i < len(headers) {
			w = max(w, lipgloss.Width(headers[i]))
		}
		for _, r := range rows {
			if i < len(r) {
				w = max(w, lipgloss.Width(r[i]))
			}
		}
		natural[i] = w
	}

	totalAll := 1 // left border
	for _, w := range natural {
		totalAll += w + cellPadding + 1
	}
	if totalAll <= maxWidth {
		return headers, rows
	}

	// Reserve left border + padded ellipsis column + right border.
	usedWidth := 1 + lipgloss.Width(ellipsisText) + cellPadding + 1
	keptCount := 0
	for i, w := range natural {
		needed := w + cellPadding + 1
		if usedWidth+needed <= maxWidth {
			keptCount++
			usedWidth += needed
			continue
		}
		if i == 0 {
			keptCount = 1
		}
		break
	}

	if len(headers) > 0 {
		trimmed := make([]string, 0, keptCount+1)
		for i := range keptCount {
			if i < len(headers) {
				trimmed = append(trimmed, headers[i])
			} else {
				trimmed = append(trimmed, "")
			}
		}
		trimmed = append(trimmed, ellipsisText)
		headers = trimmed
	}

	trimmedRows := make([][]string, len(rows))
	for ri, r := range rows {
		trimmed := make([]string, 0, keptCount+1)
		for ci := range keptCount {
			if ci < len(r) {
				trimmed = append(trimmed, r[ci])
			} else {
				trimmed = append(trimmed, "")
			}
		}
		trimmed = append(trimmed, ellipsisText)
		trimmedRows[ri] = trimmed
	}

	return headers, trimmedRows
}

// styledTableCell styles table cells to match NewTable: adaptive foreground with
// horizontal padding for every cell, bold for the header row.
func styledTableCell(row, _ int) lipgloss.Style {
	style := styleTable.Padding(0, 1)
	if row == table.HeaderRow {
		return style.Bold(true)
	}
	return style
}
