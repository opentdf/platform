package tui

import (
	"net/url"
	"strconv"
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
		if status == "" && m.mode == modeBrowse && domains[m.domain] == "tester" && width < 90 && m.focus != focusTree {
			status = m.testerUnavailable()
		}
		if status == "" && m.mode == modeBrowse {
			lines = append(lines, fit(accentStyle.Render(fitHints(width, m.actionHints())), width))
		} else {
			lines = append(lines, fit(warningStyle.Render(status), width))
		}
	}
	if height >= 4 {
		var footer string
		switch m.mode {
		case modeBrowse:
			footer = m.browseFooter(width)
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
		if m.mode != modeEditor && m.mode != modeBrowse {
			footer = fitHints(width, strings.Split(footer, "  "))
		}
		lines = append(lines, fit(mutedStyle.Render(footer), width))
	}
	if len(lines) > height {
		lines = lines[:height]
	}
	return strings.Join(lines, "\n")
}

func (m *model) testerUnavailable() string {
	switch {
	case m.loading:
		return "Loading inventory…"
	case m.snapshot == nil:
		return "Inventory unavailable. Press R to retry."
	default:
		return ""
	}
}
func (m *model) browseFooter(width int) string {
	open := "[enter] Open"
	var scroll string
	switch m.focus {
	case focusDomains:
		open = "[enter] Browse"
	case focusTree:
		if row, ok := m.selectedBranch(); ok {
			open = "[enter] Expand"
			if row.open {
				open = "[enter] Collapse"
			}
		} else {
			open = "[enter] Details"
		}
	case focusDetails:
		open = "[ctrl+u/d] Scroll"
		if count := len(m.links()); count > 0 {
			scroll = open
			if m.detailIndex < 0 || m.detailIndex >= count {
				open = "[↓] To links"
			} else {
				open = "[enter] Follow"
			}
		}
	}
	if domains[m.domain] == "tester" && m.focus != focusDetails {
		open = "[enter] Test access"
		if m.testerUnavailable() != "" {
			open = ""
		}
	}
	hints := []string{open, "[tab] Focus", "[?] Help"}
	if scroll != "" {
		hints = append(hints, scroll)
	}
	hints = append(hints, "[q] Quit", "[/] Search", "[↑↓] Move", "[R] Refresh", "[p] Profiles")
	return fitHints(width, hints)
}

func fitHints(width int, hints []string) string {
	var footer string
	for _, hint := range hints {
		if ansi.StringWidth(hint) > width {
			continue
		}
		if footer == "" {
			footer = hint
		} else if ansi.StringWidth(footer)+2+ansi.StringWidth(hint) <= width {
			footer += "  " + hint
		}
	}
	return footer
}

func (m *model) browseView(width, height int) []string {
	if height <= 0 {
		return nil
	}
	pane := func(which focus, w int, content func(int, int) []string) []string {
		if w < 4 || height < 4 {
			return content(w, height)
		}
		style := mutedStyle
		if m.focus == which {
			style = accentStyle
		}
		edge := style.Render("│")
		rule := strings.Repeat("─", w-2)
		lines := []string{style.Render("╭" + rule + "╮")}
		for _, line := range content(w-2, height-2) {
			lines = append(lines, edge+fit(line, w-2)+edge)
		}
		return append(lines, style.Render("╰"+rule+"╯"))
	}
	if width < 90 {
		switch m.focus {
		case focusDomains:
			return pane(focusDomains, width, m.domainView)
		case focusDetails:
			return pane(focusDetails, width, m.detailsView)
		default:
			return pane(focusTree, width, m.treeView)
		}
	}
	left, right := 26, width/3
	lines := pane(focusDomains, left, m.domainView)
	tree := pane(focusTree, width-left-right, m.treeView)
	drawer := pane(focusDetails, right, m.detailsView)
	for i := range lines {
		lines[i] += tree[i] + drawer[i]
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
	var lines []string
	selected := 0
	for i, name := range domainLabels {
		kind := domains[i]
		var group string
		switch kind {
		case "namespace":
			group = "POLICY"
		case "kas":
			group = "KEY MANAGEMENT"
		case "tester":
			group = "TOOLS"
		}
		if group != "" {
			if i != 0 && height >= 14 {
				lines = append(lines, "")
			}
			lines = append(lines, brandStyle.Render("  "+group))
		}
		prefix := "  "
		if i == m.domain {
			prefix = "› "
			selected = len(lines)
		}
		line := prefix + name
		if m.snapshot != nil && kind != "tester" {
			badge := "[" + strconv.Itoa(len(m.snapshot.Roots[kind])) + "]"
			if gap := width - ansi.StringWidth(line) - len(badge); gap > 0 {
				line += strings.Repeat(" ", gap) + badge
			}
		}
		if i == m.domain {
			if m.focus == focusDomains {
				line = selectedStyle.Render(fit(line, width))
			} else {
				line = accentStyle.Render(line)
			}
		}
		lines = append(lines, line)
	}
	h := max(1, height-1)
	m.domainOffset = clamp(visibleOffset(selected, m.domainOffset, h), 0, max(0, len(lines)-h))
	content := viewport(lines, m.domainOffset, h, width)
	if height <= 1 {
		return content
	}
	return append([]string{fit(heading("NAVIGATION", m.focus == focusDomains), width)}, content...)
}

func (m *model) treeView(width, height int) []string {
	label := strings.ToUpper(domainLabels[m.domain])
	rows := m.rows()
	h := max(1, height-1)
	m.treeOffset = clamp(visibleOffset(m.treeIndex, m.treeOffset, h), 0, max(0, len(rows)-h))
	var lines []string
	if domains[m.domain] == "tester" {
		prompt := accentStyle.Render("Press Enter to test access.")
		if reason := m.testerUnavailable(); reason != "" {
			prompt = mutedStyle.Render(reason)
		}
		lines = wrapLines([]string{prompt, "", "Check a user’s access to policy values for an action."}, width)
	} else if len(rows) == 0 {
		text := "No items"
		switch {
		case m.loading:
			text = "Loading…"
		case m.query != "":
			text = "No matches"
		case m.snapshot == nil:
			text = "Inventory unavailable"
		case domains[m.domain] == "audit" && len(m.snapshot.Warnings) > 0:
			text = "Audit unavailable: incomplete inventory"
		}
		lines = wrapLines([]string{mutedStyle.Render("  " + text)}, width)
	} else {
		label += " [" + strconv.Itoa(len(rows)) + " shown]"
		for i := m.treeOffset; i < min(len(rows), m.treeOffset+h); i++ {
			row := rows[i]
			icon := "·"
			if row.hasChildren {
				icon = "▸"
				if row.open {
					icon = "▾"
				}
			}
			marker := " "
			if i == m.treeIndex {
				marker = "›"
			}
			prefix := marker + strings.Repeat("  ", min(row.depth, 12)) + icon + " "
			n := m.snapshot.Nodes[row.ref]
			var summary string
			if n.Kind == "mapping" {
				summary = mappingRow(n, m.snapshot.Nodes, width-ansi.StringWidth(prefix))
			} else {
				summary = m.rowLabel(n)
			}
			line := prefix + summary
			line = ansi.Truncate(line, width, "…")
			if i == m.treeIndex {
				if m.focus == focusTree {
					line = selectedStyle.Render(fit(line, width))
				} else {
					line = accentStyle.Render(line)
				}
			}
			lines = append(lines, line)
		}
	}
	content := viewport(lines, 0, h, width)
	if height <= 1 {
		return content
	}
	return append([]string{fit(heading(label, m.focus == focusTree), width)}, content...)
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
		lines = []string{
			accentStyle.Render("KEYBOARD GUIDE  ·  " + domainLabels[m.domain]),
			fitHints(width, m.actionHints()),
			"↑↓ / k,j       Move up, down",
			"Tab / Shift+Tab  Change focus",
			"Enter / →      Open or follow link",
			"← / Backspace  Collapse / go back",
			"Ctrl+U/D       Scroll details or form",
			"/              Filter domain",
			"R              Refresh inventory",
			"n,c / e,u      New / edit",
			"a / d          Assign / remove key",
			"D              Delete mapping or unused condition",
			"r              Rotate active key",
			"t              Open Access Tester",
			"p / Ctrl+P     Switch profile",
			"? / Esc        Close help",
			"q / Ctrl+C     Quit from browser",
			"Incomplete inventory disables writes.",
		}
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
	case modeHelp:
		offset = min(m.modalOffset, max(0, len(lines)-height))
	case modeEditor:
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
