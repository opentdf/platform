package tui

import (
	"net/url"
	"strings"
	"unicode"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

var (
	brandStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#B8A5FF"))
	accentStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#86D9D0"))
	mutedStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#8994A9"))
	selectedStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#111827")).Background(lipgloss.Color("#A9E5DD"))
	warningStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFD18A"))
)

// safeText rejects terminal controls, escape sequences, and invisible format
// characters even when a remote server violates the display-safe contract.
func safeText(s string) string {
	s = ansi.Strip(s)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}
func safeEndpoint(s string) string {
	u, err := url.Parse(s)
	if err == nil && u.Host != "" {
		host := u.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return safeText(u.Scheme + "://" + host + portSuffix(u))
	}
	// Unparseable endpoints are not trustworthy enough to display.
	return "configured endpoint"
}
func portSuffix(u *url.URL) string {
	if p := u.Port(); p != "" {
		return ":" + p
	}
	return ""
}
func transportStatus(host string, insecure bool) string {
	u, err := url.Parse(host)
	if err != nil || u.Host == "" {
		return "TLS status unknown"
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "Plaintext · no TLS"
	case "https":
		if insecure {
			return "TLS verification off"
		}
		return "TLS verified"
	default:
		return "TLS status unknown"
	}
}
func fit(s string, width int) string {
	if width <= 0 {
		return ""
	}
	s = ansi.Truncate(s, width, "")
	return s + strings.Repeat(" ", max(0, width-ansi.StringWidth(s)))
}
func plainLines(s string) []string {
	s = ansi.Strip(s)
	raw := strings.Split(s, "\n")
	lines := make([]string, 0, len(raw))
	for _, line := range raw {
		lines = append(lines, safeText(line))
	}
	return lines
}
func wrapLines(lines []string, width int) []string {
	var wrapped []string
	for _, line := range lines {
		wrapped = append(wrapped, strings.Split(ansi.Hardwrap(line, max(1, width), true), "\n")...)
	}
	return wrapped
}
func (m *model) resultLines(width int) []string {
	lines := []string{accentStyle.Render("DECISION RESULTS"), ""}
	for _, line := range m.results {
		lines = append(lines, plainLines(line)...)
	}
	if len(m.results) == 0 {
		lines = append(lines, "No results returned.")
	}
	return wrapLines(lines, width)
}
func visibleOffset(selected, offset, height int) int {
	if height <= 0 {
		return 0
	}
	if selected < offset {
		return selected
	}
	if selected >= offset+height {
		return selected - height + 1
	}
	return max(0, offset)
}
func viewport(lines []string, offset, height, width int) []string {
	result := make([]string, 0, max(0, height))
	offset = clamp(offset, 0, max(0, len(lines)-1))
	for i := 0; i < height; i++ {
		line := ""
		if offset+i < len(lines) {
			line = lines[offset+i]
		}
		result = append(result, fit(line, width))
	}
	return result
}
func (m *model) View() string {
	width, height := max(1, m.width), max(1, m.height)
	var lines []string
	title := brandStyle.Render("OPEN TDF")
	if m.lease != nil {
		s := m.lease.session
		profile := safeText(s.Profile)
		if profile == "" {
			profile = "default"
		}
		auth := "profile"
		if m.login {
			auth = "browser"
		}
		title += "  " + accentStyle.Render("CONNECTED") + "  " + accentStyle.Render(profile) + "  " + safeEndpoint(s.Host) + "  " + mutedStyle.Render(auth+" · "+transportStatus(s.Host, s.Insecure))
	} else {
		title += "  " + mutedStyle.Render("DISCONNECTED")
	}
	lines = append(lines, fit(title, width))
	if height > 1 {
		lines = append(lines, fit(mutedStyle.Render(strings.Repeat("─", width)), width))
	}
	bodyHeight := max(0, height-4)
	var body []string
	switch m.mode {
	case modeBrowse, modeSearch:
		body = m.browseView(width, bodyHeight)
	default:
		body = m.modalView(width, bodyHeight)
	}
	lines = append(lines, body...)
	if height >= 3 {
		status := safeText(m.status)
		if m.mode == modeSearch {
			status = "/ " + safeText(m.searchDraft) + "_"
		}
		if status == "" && m.query != "" {
			status = "Filter: " + safeText(m.query)
		}
		lines = append(lines, fit(warningStyle.Render(status), width))
	}
	if height >= 4 {
		footer := "↑↓ navigate  tab focus  enter open  / search  ? help  p profiles  q quit"
		switch m.mode {
		case modeProfiles:
			footer = "↑↓ choose  enter connect  b browser login  p retry  q quit"
			if len(m.profiles) == 0 {
				footer = "p retry  q quit"
			}
		case modeClientID:
			footer = "enter sign in  esc cancel"
		case modeSearch:
			footer = "enter apply filter  esc cancel"
		case modeHelp:
			footer = "↑↓ scroll  esc close"
		case modeCreate:
			footer = "↑↓ choose type  enter continue  esc cancel"
		case modeEditor:
			footer = "Complete and confirm the form  ·  esc cancel  ·  ctrl+u/d scroll"
			if m.applying {
				footer = "Operation in progress · profile switching is unavailable"
			} else if _, confirming := m.confirmation(); confirming {
				footer = "Ctrl+u/d, PgUp/PgDn: review preview · Esc cancel"
			}
		case modeDecision:
			footer = "tab next field  ctrl+s evaluate  esc back"
		case modeResults:
			footer = "↑↓ / pgup pgdn scroll  esc back"
		}
		lines = append(lines, fit(mutedStyle.Render(footer), width))
	}
	if len(lines) > height {
		lines = lines[:height]
	}
	return strings.Join(lines, "\n")
}
func (m *model) browseView(width, height int) []string {
	if height == 0 {
		return nil
	}
	if width < 90 {
		switch m.focus {
		case focusDomains:
			return m.domainView(width, height)
		case focusDetails:
			return m.detailsView(width, height)
		default:
			return m.treeView(width, height)
		}
	}
	left := min(23, width/4)
	right := max(24, width/3)
	center := width - left - right - 2
	a, b, c := m.domainView(left, height), m.treeView(center, height), m.detailsView(right, height)
	lines := make([]string, height)
	for i := range lines {
		lines[i] = a[i] + mutedStyle.Render("│") + b[i] + mutedStyle.Render("│") + c[i]
	}
	return lines
}
func heading(name string, active bool) string {
	if active {
		return accentStyle.Render("● " + name)
	}
	return mutedStyle.Render("  " + name)
}
func (m *model) domainView(width, height int) []string {
	lines := []string{heading("DOMAINS", m.focus == focusDomains)}
	for i, name := range domainLabels {
		prefix := "  "
		if i == m.domain {
			prefix = "› "
		}
		line := prefix + name
		if i == m.domain {
			line = selectedStyle.Render(fit(line, width))
		}
		lines = append(lines, line)
	}
	// Keep the heading fixed while scrolling the sidebar.
	m.domainOffset = visibleOffset(m.domain, m.domainOffset, max(1, height-1))
	content := viewport(lines[1:], m.domainOffset, max(0, height-1), width)
	return append([]string{fit(lines[0], width)}, content...)
}
func (m *model) treeView(width, height int) []string {
	label := domainLabels[m.domain]
	lines := []string{heading(strings.ToUpper(label), m.focus == focusTree)}
	rows := m.rows()
	for i, row := range rows {
		n := m.snapshot.Nodes[row.ref]
		icon := "·"
		if row.hasChildren {
			icon = "▸"
			if row.open {
				icon = "▾"
			}
		}
		label := safeText(n.Label)
		if label == "" {
			label = safeText(n.ID)
		}
		if label == "" {
			label = "(unnamed)"
		}
		line := strings.Repeat("  ", min(row.depth, 12)) + icon + " " + label
		if i == m.treeIndex {
			line = selectedStyle.Render(fit(line, width))
		}
		lines = append(lines, line)
	}
	if len(rows) == 0 {
		text := "No items"
		if m.loading {
			text = "Loading…"
		} else if m.query != "" {
			text = "No matches"
		} else if m.snapshot == nil {
			text = "Inventory unavailable"
		}
		lines = append(lines, mutedStyle.Render("  "+text))
	}
	m.treeOffset = visibleOffset(m.treeIndex, m.treeOffset, max(1, height-1))
	return append([]string{fit(lines[0], width)}, viewport(lines[1:], m.treeOffset, max(0, height-1), width)...)
}
func (m *model) detailsContent(width int) ([]string, int) {
	n := m.selectedNode()
	if n == nil {
		return []string{mutedStyle.Render("  Select an item")}, -1
	}
	lines := []string{accentStyle.Render(safeText(n.Label)), mutedStyle.Render(safeText(n.Kind))}
	if n.ID != "" {
		lines = append(lines, "ID  "+safeText(n.ID))
	}
	if n.FQN != "" {
		lines = append(lines, "FQN  "+safeText(n.FQN))
	}
	if n.KID != "" {
		lines = append(lines, "KID  "+safeText(n.KID))
	}
	if n.KASURI != "" {
		lines = append(lines, "KAS  "+safeEndpoint(n.KASURI))
	}
	if n.Status != "" {
		lines = append(lines, "Status  "+safeText(n.Status))
	}
	for _, detail := range n.Details {
		lines = append(lines, plainLines(detail)...)
	}
	lines = wrapLines(lines, width)
	links := m.links()
	start := -1
	if len(links) > 0 {
		lines = append(lines, "", mutedStyle.Render("RELATED  ·  enter to follow"))
		start = len(lines)
	}
	for i, ref := range links {
		linked := m.snapshot.Nodes[ref]
		line := "› " + safeText(linked.Label) + "  " + safeText(linked.Kind)
		if i == m.detailIndex && m.focus == focusDetails {
			line = selectedStyle.Render(fit(line, width))
		}
		lines = append(lines, line)
	}
	return lines, start
}
func (m *model) detailsView(width, height int) []string {
	lines, start := m.detailsContent(width)
	if start >= 0 && m.focus == focusDetails && !m.detailManual {
		m.detailOffset = visibleOffset(start+m.detailIndex, m.detailOffset, max(1, height-1))
	}
	m.detailOffset = clamp(m.detailOffset, 0, max(0, len(lines)-max(1, height-1)))
	return append([]string{fit(heading("DETAILS & LINKS", m.focus == focusDetails), width)}, viewport(lines, m.detailOffset, max(0, height-1), width)...)
}
func (m *model) scrollDetails(delta int) {
	width := m.width
	if width >= 90 {
		width = max(24, width/3)
	}
	lines, _ := m.detailsContent(width)
	height := max(0, m.height-4)
	maxOffset := max(0, len(lines)-max(1, height-1))
	m.detailManual = true
	m.detailOffset = clamp(m.detailOffset+delta, 0, maxOffset)
}
func (m *model) modalView(width, height int) []string {
	if height == 0 {
		return nil
	}
	var lines []string
	selected := -1
	switch m.mode {
	case modeProfiles:
		lines = []string{accentStyle.Render("SELECT A PROFILE"), "", "Use a saved profile or sign in with a browser.", ""}
		if len(m.profiles) == 0 && !m.loading && m.profilesLoaded {
			lines = []string{accentStyle.Render("NO PROFILES"), "", "Create a profile, then return here:", "", "otdfctl profile create <name> <endpoint>"}
		} else if len(m.profiles) == 0 && !m.loading {
			lines = []string{accentStyle.Render("PROFILES UNAVAILABLE"), "", "Check the status below and press p to retry."}
		}
		for i, p := range m.profiles {
			label := safeText(p)
			line := "  " + label
			if i == m.profileIndex {
				line = selectedStyle.Render(fit("› "+label, width))
				selected = len(lines)
			}
			lines = append(lines, line)
		}
	case modeClientID:
		lines = []string{accentStyle.Render("BROWSER LOGIN"), "", "Client ID (leave blank for default)", "  " + safeText(m.clientID) + "_", "", "Press Enter to open the browser sign-in flow."}
	case modeHelp:
		lines = []string{accentStyle.Render("KEYBOARD GUIDE"), "", "↑ / ↓         Move selection or scroll", "Tab / Shift+Tab  Switch domains, tree and details", "Enter / →     Expand a tree item or follow a link", "←             Collapse an item or go back", "Backspace     Return to the previous linked item", "Ctrl+U / Ctrl+D  Scroll details or a form", "/             Search the current domain", "R             Refresh inventory", "c / u         Create / update", "a / d         Assign / remove", "D             Delete mapping or unused condition set", "r             Rotate a key", "t             Test a decision", "p / Ctrl+P    Switch profile", "? / Esc       Close help", "q / Ctrl+C    Quit", "", "Writes are disabled if inventory is incomplete."}
	case modeCreate:
		lines = []string{accentStyle.Render("CREATE"), "", "Choose a resource type:", ""}
		for i, name := range createLabels {
			line := "  " + name
			if i == m.createIndex {
				line = selectedStyle.Render(fit("› "+name, width))
				selected = len(lines)
			}
			lines = append(lines, line)
		}
	case modeEditor:
		if m.applying {
			lines = []string{accentStyle.Render("APPLYING"), "", "Please wait while the operation completes."}
		} else if m.editor != nil {
			if layout, confirming := m.confirmation(); confirming {
				return m.confirmationView(width, height, layout)
			}
			lines = plainLines(m.editor.View())
		}
	case modeDecision:
		lines = []string{accentStyle.Render("TEST A DECISION"), "", "Username or email", "  " + safeText(m.decisionFields[0]), "", "Action name", "  " + safeText(m.decisionFields[1]), "", "Value FQNs (comma-separated)", "  " + safeText(m.decisionFields[2]), "", "Enter on the last field or Ctrl+S to evaluate."}
		selected = 3 + m.decisionField*3
		if selected < len(lines) {
			lines[selected] = selectedStyle.Render(fit(lines[selected]+"_", width))
		}
	case modeResults:
		lines = m.resultLines(width)
	}
	offset := 0
	switch m.mode {
	case modeHelp, modeEditor:
		offset = m.modalOffset
	case modeResults:
		offset = m.resultOffset
	default:
		if selected >= height {
			offset = selected - height + 1
		}
	}
	return viewport(lines, offset, height, width)
}
