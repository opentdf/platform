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
func (m *model) header(width int) string {
	left := brandStyle.Render("OPEN TDF")
	right := mutedStyle.Render("○ DISCONNECTED")
	if m.lease != nil {
		s := m.lease.session
		profile := safeText(s.Profile)
		if profile == "" {
			profile = "default"
		}
		host := safeEndpoint(s.Host)
		transport := transportStatus(s.Host, s.Insecure)
		style := warningStyle
		if transport == "TLS verified" {
			style = mutedStyle
		}
		right = style.Render(transport) + "  " + selectedStyle.Render(" ● CONNECTED ")
		if m.mode == modeBrowse && width >= ansi.StringWidth(right)+38 {
			right += "  " + accentStyle.Render("[p] Profiles")
		}
		auth := "profile"
		if m.login {
			auth = "browser"
		}
		room := width - ansi.StringWidth(left+right) - 6
		if room >= ansi.StringWidth(profile+host+auth)+3 {
			right = mutedStyle.Render(auth+" · ") + right
			room -= len(auth) + 3
		}
		if room > 0 {
			profile = ansi.Truncate(profile, max(room/2, room-ansi.StringWidth(host)), "…")
			left += "  " + accentStyle.Render(profile) + "  " + ansi.Truncate(host, room-ansi.StringWidth(profile), "…")
		}
	}
	return fit(fit(left, max(10, width-ansi.StringWidth(right)))+right, width)
}

func tabs(labels []string, active, width int) string {
	compact := ansi.StringWidth(strings.Join(labels, "    "))+3 > width
	var items []string
	for i, label := range labels {
		if i == active {
			label = "› " + label
			if !compact {
				label += " "
			}
			items = append(items, selectedStyle.Render(label))
		} else {
			if !compact {
				label = "  " + label + " "
			}
			items = append(items, mutedStyle.Render(label))
		}
	}
	line := strings.Join(items, " ")
	if ansi.StringWidth(line) > width {
		line = items[active]
	}
	return ansi.Truncate(line, max(0, width), "…")
}

func (m *model) subTabs(width int) string {
	group := viewGroups[m.viewIndex()]
	if len(group) < 2 {
		return ""
	}
	var labels []string
	active := 0
	for i, kind := range group {
		labels = append(labels, domainLabels[domainForKind(kind)])
		if kind == domains[m.domain] {
			active = i
		}
	}
	const hint = "{ } "
	space := max(0, width-len(hint))
	return fit(tabs(labels, active, space), space) + mutedStyle.Render(ansi.Truncate(hint, width, ""))
}

func (m *model) View() string {
	width, height := max(1, m.width), max(1, m.height)
	lines := []string{m.header(width)}
	if height > 1 {
		nav := mutedStyle.Render(strings.Repeat("─", width))
		if m.mode == modeBrowse || m.mode == modeSearch {
			nav = tabs([]string{"[1] Policy", "[2] Keys", "[3] Mappings", "[4] Access Test", "[5] Audit"}, m.viewIndex(), width)
		}
		lines = append(lines, fit(nav, width))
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
		if m.mode == modeBrowse {
			parts := strings.Split(footer, "  ")
			for i, part := range parts {
				key, label, _ := strings.Cut(part, " ")
				parts[i] = accentStyle.Render(key) + " " + label
			}
			footer = strings.Join(parts, "  ")
		} else {
			footer = mutedStyle.Render(footer)
		}
		lines = append(lines, fit(footer, width))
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
	hints := []string{open}
	if scroll != "" {
		hints = append(hints, scroll)
	}
	if domains[m.domain] != "tester" {
		hints = append(hints, m.actionHints()...)
	}
	hints = append(hints, "[tab] Focus")
	if domains[m.domain] != "tester" {
		if n := m.selectedNode(); n != nil && !m.selectionLost && !m.loading {
			if strings.TrimSpace(safeText(n.ID)) != "" {
				hints = append(hints, "[y] Copy ID")
			}
			if strings.TrimSpace(safeText(n.FQN)) != "" {
				hints = append(hints, "[Y] Copy FQN")
			}
		}
		hints = append(hints, "[/] Search")
	}
	hints = append(hints, "[R] Refresh", "[q] Quit")
	const help = "[?] Help"
	if size := ansi.StringWidth(open); size > 0 && size <= width && size+2+len(help) > width {
		return open
	}
	if prefix := fitHints(width-len(help)-2, hints); prefix != "" {
		return prefix + "  " + help
	}
	return fitHints(width, []string{help, open})
}

func fitHints(width int, hints []string) string {
	var footer string
	for _, hint := range hints {
		if hint == "" || ansi.StringWidth(hint) > width {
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

func listWidth(width int) int {
	if width < 90 {
		return 0 // Show only the focused pane.
	}
	return width * 55 / 100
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
			style = accentStyle.Bold(false)
		}
		edge := style.Render("│")
		rule := strings.Repeat("─", w-2)
		lines := []string{style.Render("╭" + rule + "╮")}
		for _, line := range content(w-2, height-2) {
			lines = append(lines, edge+fit(line, w-2)+edge)
		}
		return append(lines, style.Render("╰"+rule+"╯"))
	}
	left := listWidth(width)
	if left == 0 {
		if m.focus == focusDetails {
			return pane(focusDetails, width, m.detailsView)
		}
		return pane(focusTree, width, m.treeView)
	}
	lines := pane(focusTree, left, m.treeView)
	drawer := pane(focusDetails, width-left, m.detailsView)
	for i := range lines {
		lines[i] += drawer[i]
	}
	return lines
}

func (m *model) detailsSize() (int, int) {
	width, height := max(1, m.width), max(0, m.height-4)
	width -= listWidth(width)
	if width >= 4 && height >= 4 {
		width -= 2
		height -= 2
	}
	return width, height
}

func (m *model) helpLines(width int) []string {
	lines := []string{
		accentStyle.Render("KEYBOARD GUIDE  ·  " + domainLabels[m.domain]),
		fitHints(width, m.actionHints()),
		"1–5            Policy, Keys, Mappings, Access Test, Audit",
		"[ / ]          Previous / next view",
		"{ / }          Previous / next tab in Keys or Mappings",
		"↑↓ / k,j       Move up, down",
		"Tab / Shift+Tab  Switch between list and details",
		"Enter / →      Open or follow link",
		"← / Backspace  Collapse / go back",
		"Ctrl+U/D       Scroll details or form",
		"y / Y          Copy full ID / full FQN when available",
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
	return wrapLines(lines, width)
}

func (m *model) helpLimit() int {
	height := max(0, m.height-4)
	if height == 0 {
		return 0
	}
	return max(0, len(m.helpLines(max(1, m.width)))-height)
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
		lines = m.helpLines(width)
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
