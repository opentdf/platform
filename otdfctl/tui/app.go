// Package tui provides the interactive policy console.
package tui

import (
	"context"
	"errors"
	"reflect"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/otdfctl/tui/data"
	"github.com/opentdf/platform/otdfctl/tui/decision"
	"github.com/opentdf/platform/otdfctl/tui/manage"
)

type editor interface {
	Init() tea.Cmd
	Update(tea.Msg) tea.Cmd
	View() string
	Ready() bool
	Apply(context.Context, *handlers.Handler) error
}

type dependencies struct {
	load         func(context.Context, *handlers.Handler) (*console.Snapshot, error)
	evaluate     func(context.Context, *handlers.Handler, string, string, []string, *console.Snapshot) ([]string, error)
	newEditor    func(string, *console.Node, *console.Snapshot) (editor, error)
	closeSession func(*console.Session)
}

func defaultDependencies() dependencies {
	return dependencies{
		load:      data.Load,
		evaluate:  decision.Evaluate,
		newEditor: func(op string, n *console.Node, s *console.Snapshot) (editor, error) { return manage.New(op, n, s) },
		closeSession: func(s *console.Session) {
			if s != nil && s.Handler != nil {
				_ = s.Handler.Close()
			}
		},
	}
}

// Run starts the console and releases all sessions when it exits.
func Run(ctx context.Context, c console.Connector) error {
	if c == nil {
		return errors.New("console connector is unavailable")
	}
	m := newModel(ctx, c, defaultDependencies())
	defer m.shutdown()
	_, err := tea.NewProgram(m, tea.WithAltScreen(), tea.WithContext(ctx)).Run()
	if err != nil {
		return errors.New("interactive console stopped")
	}
	return nil
}

type mode int

const (
	modeProfiles mode = iota
	modeClientID
	modeBrowse
	modeSearch
	modeHelp
	modeCreate
	modeEditor
	modeDecision
	modeResults
)

type focus int

const (
	focusDomains focus = iota
	focusTree
	focusDetails
)

var domains = []string{"namespace", "attribute", "value", "mapping", "condition", "action", "kas", "key", "provider", "audit"}
var domainLabels = []string{"Namespaces", "Attributes", "Values", "Subject mappings", "Conditions", "Actions", "Key access servers", "Keys", "Providers", "Audit"}
var createKinds = []string{"namespace", "attribute", "value", "mapping", "condition", "key"}
var createLabels = []string{"Namespace", "Attribute", "Value", "Subject mapping", "Condition", "Key (select a key access server first)"}

type model struct {
	root                        context.Context
	connector                   console.Connector
	deps                        dependencies
	pool                        *sessionPool
	ctx                         context.Context
	cancel                      context.CancelFunc
	gen                         uint64
	lease                       *sessionLease
	width, height               int
	mode                        mode
	focus                       focus
	profiles                    []string
	profilesLoaded              bool
	profileIndex                int
	autoPreferred               bool
	selectedProfile             string
	login                       bool
	clientID                    string
	status                      string
	loading                     bool
	snapshot                    *console.Snapshot
	domain                      int
	treeIndex, treeOffset       int
	domainOffset                int
	detailIndex, detailOffset   int
	detailManual                bool
	expanded                    map[string]bool
	query, searchDraft          string
	history                     []location
	createIndex                 int
	editor                      editor
	editorID                    uint64
	applying                    bool
	decisionFields              [3]string
	decisionField               int
	results                     []string
	resultOffset                int
	modalOffset                 int
	previewText                 string
	previewControls             []string
	previewWidth, previewOffset int
	previewSeen                 []bool
	reloadRef                   string
	selectionLost               bool
}

type location struct {
	domain int
	ref    string
}
type profilesMsg struct {
	gen       uint64
	names     []string
	preferred string
	err       error
}
type connectedMsg struct {
	gen   uint64
	lease *sessionLease
	err   error
	login bool
}
type loadedMsg struct {
	gen      uint64
	snapshot *console.Snapshot
	err      error
}
type appliedMsg struct {
	gen      uint64
	editorID uint64
	err      error
}
type evaluatedMsg struct {
	gen   uint64
	lines []string
	err   error
}
type editorMsg struct {
	gen, editorID uint64
	msg           tea.Msg
}

func newModel(ctx context.Context, c console.Connector, d dependencies) *model {
	m := &model{root: ctx, connector: c, deps: d, pool: newSessionPool(d.closeSession), width: 100, height: 30, mode: modeProfiles, focus: focusTree, expanded: make(map[string]bool), autoPreferred: true}
	m.reset(false)
	return m
}

func (m *model) reset(stop bool) {
	if m.cancel != nil {
		m.cancel()
	}
	m.gen = m.pool.advance(stop)
	m.lease = nil
	m.snapshot = nil
	m.loading = false
	m.applying = false
	m.editor = nil
	m.editorID++
	m.results = nil
	m.clientID = ""
	m.decisionFields = [3]string{}
	m.query, m.searchDraft = "", ""
	m.history = nil
	m.expanded = make(map[string]bool)
	m.treeIndex, m.treeOffset, m.detailIndex, m.detailOffset = 0, 0, 0, 0
	m.detailManual = false
	m.previewText, m.previewControls, m.previewWidth, m.previewOffset, m.previewSeen = "", nil, 0, 0, nil
	m.reloadRef, m.selectionLost = "", false
	if !stop {
		m.ctx, m.cancel = context.WithCancel(m.root)
	}
}
func (m *model) shutdown()     { m.reset(true) }
func (m *model) Init() tea.Cmd { return m.fetchProfiles() }
func (m *model) fetchProfiles() tea.Cmd {
	ctx, gen, c := m.ctx, m.gen, m.connector
	m.loading = true
	m.profilesLoaded = false
	return func() tea.Msg {
		names, preferred, err := c.Profiles(ctx)
		return profilesMsg{gen, names, preferred, err}
	}
}
func (m *model) connect(profile string, login bool, clientID string) tea.Cmd {
	m.reset(false)
	m.selectedProfile, m.login = profile, login
	m.mode, m.loading, m.status = modeProfiles, true, "Connecting…"
	ctx, gen, c, pool := m.ctx, m.gen, m.connector, m.pool
	return func() tea.Msg {
		s, err := c.Connect(ctx, profile, login, clientID)
		l := pool.register(ctx, gen, s)
		if err == nil && l == nil {
			err = errors.New("connection unavailable")
		}
		return connectedMsg{gen, l, err, login}
	}
}
func (m *model) reload() tea.Cmd {
	if m.lease == nil || m.loading {
		return nil
	}
	if n := m.selectedNode(); n != nil {
		m.reloadRef = n.Ref
	}
	l, ctx, gen, load := m.lease, m.ctx, m.gen, m.deps.load
	m.loading = true
	return func() tea.Msg {
		if !l.acquire() {
			return loadedMsg{gen: gen, err: context.Canceled}
		}
		defer l.release()
		s, err := load(ctx, l.session.Handler)
		return loadedMsg{gen, s, err}
	}
}
func (m *model) apply() tea.Cmd {
	if m.applying || m.lease == nil || m.editor == nil {
		return nil
	}
	m.applying = true
	l, ctx, gen, id, e := m.lease, m.ctx, m.gen, m.editorID, m.editor
	return func() tea.Msg {
		if !l.acquire() {
			return appliedMsg{gen, id, context.Canceled}
		}
		defer l.release()
		return appliedMsg{gen, id, e.Apply(ctx, l.session.Handler)}
	}
}
func (m *model) evaluate() tea.Cmd {
	if m.loading || m.lease == nil || m.snapshot == nil {
		return nil
	}
	entity, action := strings.TrimSpace(m.decisionFields[0]), strings.TrimSpace(m.decisionFields[1])
	if entity == "" || action == "" || strings.TrimSpace(m.decisionFields[2]) == "" {
		m.status = "Enter a username or email, action name and at least one value FQN."
		return nil
	}
	var fqns []string
	for _, fqn := range strings.Split(m.decisionFields[2], ",") {
		fqn = strings.TrimSpace(fqn)
		if fqn == "" {
			m.status = "Invalid value FQN. Enter non-empty value FQNs separated by commas."
			return nil
		}
		fqns = append(fqns, fqn)
	}
	m.loading, m.status = true, "Evaluating…"
	l, ctx, gen, snapshot, eval := m.lease, m.ctx, m.gen, m.snapshot, m.deps.evaluate
	return func() tea.Msg {
		if !l.acquire() {
			return evaluatedMsg{gen: gen, err: context.Canceled}
		}
		defer l.release()
		lines, err := eval(ctx, l.session.Handler, entity, action, fqns, snapshot)
		return evaluatedMsg{gen, lines, err}
	}
}

// wrapEditor keeps late form messages from being delivered to a different editor.
func wrapEditor(cmd tea.Cmd, gen, id uint64) tea.Cmd {
	if cmd == nil {
		return nil
	}
	return func() tea.Msg { return editorMsg{gen, id, cmd()} }
}
func (m *model) updateEditor(msg tea.Msg) tea.Cmd {
	if m.editor == nil || m.applying {
		return nil
	}
	layout, confirming := m.confirmation()
	allowed := !confirming || m.reviewComplete(layout)
	previewText := m.previewText
	cmd := m.editor.Update(msg)
	if m.editor.Ready() {
		_, nowConfirming := m.confirmation()
		if !allowed || (nowConfirming && (!confirming || m.previewText != previewText)) {
			m.editor = nil
			m.editorID++
			m.mode = modeBrowse
			m.status = "Confirmation canceled: review the entire preview first."
			return nil
		}
		return m.apply()
	}
	return wrapEditor(cmd, m.gen, m.editorID)
}
func (m *model) startEditor(op string) tea.Cmd {
	if m.lease == nil || m.snapshot == nil || m.loading {
		m.status = "Inventory is not ready."
		return nil
	}
	if len(m.snapshot.Warnings) != 0 {
		m.status = "Writes are disabled while inventory is incomplete."
		return nil
	}
	if m.selectionLost {
		m.status = "The selected item is no longer available. Select an item first."
		return nil
	}
	n := m.selectedNode()
	if op != "create:" && !strings.HasPrefix(op, "create:") && n == nil {
		m.status = "Select an item first."
		return nil
	}
	e, err := m.deps.newEditor(op, n, m.snapshot)
	if err != nil || e == nil {
		m.status = "This operation is not available for the selected item."
		if op == "create:key" {
			m.status = "Select a key access server before creating a key."
		}
		if op == "delete" {
			m.status = "Select a subject mapping or an unused condition set to delete."
		}
		if op == "rotate" {
			m.status = "Select an active key with complete inventory to rotate."
		}
		return nil
	}
	m.editor, m.mode, m.modalOffset = e, modeEditor, 0
	m.previewText, m.previewControls, m.previewWidth, m.previewOffset, m.previewSeen = "", nil, 0, 0, nil
	m.editorID++
	m.status = ""
	size := e.Update(tea.WindowSizeMsg{Width: m.width, Height: max(1, m.height-4)})
	return wrapEditor(tea.Batch(size, e.Init()), m.gen, m.editorID)
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = max(1, v.Width), max(1, v.Height)
		if m.mode == modeEditor {
			return m, m.updateEditor(tea.WindowSizeMsg{Width: m.width, Height: max(1, m.height-4)})
		}
		return m, nil
	case profilesMsg:
		if v.gen != m.gen {
			return m, nil
		}
		m.loading = false
		if v.err != nil {
			m.status = profileListError(v.err)
			return m, nil
		}
		m.profiles = nil
		m.profilesLoaded = true
		for _, name := range v.names {
			if name != "" {
				m.profiles = append(m.profiles, name)
			}
		}
		if v.preferred != "" {
			found := false
			for _, name := range m.profiles {
				if name == v.preferred {
					found = true
					break
				}
			}
			if !found {
				m.profiles = append(m.profiles, v.preferred)
			}
		}
		m.profileIndex = 0
		for i, name := range m.profiles {
			if name == v.preferred {
				m.profileIndex = i
				break
			}
		}
		auto := m.autoPreferred
		m.autoPreferred = false
		if auto && v.preferred != "" {
			return m, m.connect(v.preferred, false, "")
		}
		if len(m.profiles) == 0 {
			m.status = "No profiles. Run otdfctl profile create <name> <endpoint>."
			return m, nil
		}
		m.status = "Choose a profile or press b for browser login."
		return m, nil
	case connectedMsg:
		if v.gen != m.gen {
			return m, nil
		}
		m.loading = false
		if v.err != nil || v.lease == nil || v.lease.session.Handler == nil {
			// A connector may return a session along with an error.
			m.reset(false)
			m.mode = modeProfiles
			for i, name := range m.profiles {
				if name == m.selectedProfile {
					m.profileIndex = i
					break
				}
			}
			m.status = connectionError(v.err)
			return m, nil
		}
		m.lease, m.login, m.mode = v.lease, v.login, modeBrowse
		m.status = "Loading inventory…"
		return m, m.reload()
	case loadedMsg:
		if v.gen != m.gen {
			return m, nil
		}
		m.loading = false
		if v.err != nil || v.snapshot == nil {
			m.snapshot = nil
			m.status = "Could not load inventory. Press R to retry."
			return m, nil
		}
		ref := m.reloadRef
		if n := m.selectedNode(); n != nil {
			ref = n.Ref
		} else if m.selectionLost {
			ref = ""
		}
		m.snapshot = v.snapshot
		m.reloadRef = ""
		if ref != "" {
			m.restoreSelection(ref)
		} else if !m.selectionLost {
			m.clampSelection()
		}
		if len(v.snapshot.Warnings) > 0 {
			m.status = "Inventory is incomplete; writes are disabled."
		} else if m.selectionLost {
			m.status = "The selected item is no longer available. Select an item first."
		} else if m.status != "Operation failed. Refresh to check the current inventory." {
			m.status = ""
		}
		return m, nil
	case appliedMsg:
		if v.gen != m.gen || v.editorID != m.editorID || !m.applying {
			return m, nil
		}
		m.applying, m.editor, m.mode = false, nil, modeBrowse
		if v.err != nil {
			m.status = "Operation failed. Refresh to check the current inventory."
			return m, m.reload()
		}
		m.status = "Operation completed. Refreshing inventory…"
		return m, m.reload()
	case evaluatedMsg:
		if v.gen != m.gen {
			return m, nil
		}
		m.loading = false
		if v.err != nil {
			if errors.Is(v.err, decision.ErrInvalidFQN) {
				m.status = "Invalid value FQN. Enter a valid value FQN and try again."
			} else {
				m.status = "Decision evaluation failed."
			}
			return m, nil
		}
		m.results, m.resultOffset, m.mode, m.status = append([]string(nil), v.lines...), 0, modeResults, ""
		return m, nil
	case editorMsg:
		if v.gen != m.gen || v.editorID != m.editorID || m.mode != modeEditor || m.applying {
			return m, nil
		}
		if batch, ok := v.msg.(tea.BatchMsg); ok {
			cmds := make([]tea.Cmd, 0, len(batch))
			for _, cmd := range batch {
				cmds = append(cmds, wrapEditor(cmd, m.gen, m.editorID))
			}
			return m, tea.Batch(cmds...)
		}
		// Bubble Tea's ordered sequence message is unexported. Preserve the
		// sequence while tagging each command, so old form messages cannot
		// arrive unguarded after a profile or editor change.
		typ := reflect.TypeOf(v.msg)
		if typ != nil && typ.PkgPath() == "github.com/charmbracelet/bubbletea" && typ.Name() == "sequenceMsg" {
			value := reflect.ValueOf(v.msg)
			cmds := make([]tea.Cmd, 0, value.Len())
			for i := 0; i < value.Len(); i++ {
				if cmd, ok := value.Index(i).Interface().(tea.Cmd); ok {
					cmds = append(cmds, wrapEditor(cmd, m.gen, m.editorID))
				}
			}
			return m, tea.Sequence(cmds...)
		}
		return m, m.updateEditor(v.msg)
	case tea.KeyMsg:
		return m.handleKey(v)
	}
	if m.mode == modeEditor {
		return m, m.updateEditor(msg)
	}
	return m, nil
}
