package tui

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/otdfctl/tui/decision"
	"github.com/opentdf/platform/otdfctl/tui/manage"
	"github.com/stretchr/testify/require"
)

type fakeConnector struct {
	profiles func(context.Context) ([]string, string, error)
	connect  func(context.Context, string, bool, string) (*console.Session, error)
}

func (f fakeConnector) Profiles(ctx context.Context) ([]string, string, error) {
	return f.profiles(ctx)
}
func (f fakeConnector) Connect(ctx context.Context, p string, b bool, id string) (*console.Session, error) {
	return f.connect(ctx, p, b, id)
}

type fakeEditor struct {
	ready   bool
	applied int
	updates []tea.Msg
	view    string
}

func (e *fakeEditor) Init() tea.Cmd { return nil }
func (e *fakeEditor) Update(msg tea.Msg) tea.Cmd {
	e.updates = append(e.updates, msg)
	if k, ok := msg.(tea.KeyMsg); ok && k.String() == "enter" {
		e.ready = true
	}
	return nil
}
func (e *fakeEditor) View() string                                   { return e.view }
func (e *fakeEditor) Ready() bool                                    { return e.ready }
func (e *fakeEditor) Apply(context.Context, *handlers.Handler) error { e.applied++; return nil }

func fixture() *console.Snapshot {
	return &console.Snapshot{Nodes: map[string]*console.Node{
		"n": {Ref: "n", Kind: "namespace", ID: "n-id", Label: "Engineering", Children: []string{"a"}, Links: []string{"k"}},
		"a": {Ref: "a", Kind: "attribute", ID: "a-id", Label: "Clearance", Parent: "n", Children: []string{"v"}},
		"v": {Ref: "v", Kind: "value", ID: "v-id", Label: "Secret", Parent: "a", FQN: "https://example/attr/clearance/value/secret", Links: []string{"m"}},
		"m": {Ref: "m", Kind: "mapping", ID: "m-id", Label: "Mapping", Links: []string{"v", "k"}},
		"k": {Ref: "k", Kind: "key", ID: "k-id", Label: "Key", KID: "kid", Links: []string{"n", "m"}},
	}, Roots: map[string][]string{"namespace": {"n"}, "attribute": {"a"}, "value": {"v"}, "mapping": {"m"}, "key": {"k"}, "audit": {"n"}}}
}
func setupModel(t *testing.T) (*model, *console.Session) {
	t.Helper()
	s := &console.Session{Profile: "test", Host: "https://example.test", Handler: &handlers.Handler{}}
	d := dependencies{load: func(context.Context, *handlers.Handler) (*console.Snapshot, error) { return fixture(), nil }, closeSession: func(*console.Session) {}}
	c := fakeConnector{profiles: func(context.Context) ([]string, string, error) { return []string{"test", "other"}, "test", nil }, connect: func(context.Context, string, bool, string) (*console.Session, error) { return s, nil }}
	m := newModel(context.Background(), c, d)
	t.Cleanup(m.shutdown)
	run(t, m, m.Init())
	require.Equal(t, modeBrowse, m.mode)
	return m, s
}
func run(t *testing.T, m *model, cmd tea.Cmd) {
	t.Helper()
	require.NotNil(t, cmd)
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, child := range batch {
			run(t, m, child)
		}
		return
	}
	_, next := m.Update(msg)
	if next != nil {
		run(t, m, next)
	}
}
func key(m *model, k tea.KeyType) tea.Cmd { _, cmd := m.Update(tea.KeyMsg{Type: k}); return cmd }
func chars(m *model, s string) tea.Cmd {
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)})
	return cmd
}

func TestProfilePickerAndBrowserLogin(t *testing.T) {
	m, _ := setupModel(t)
	var profile, id string
	var login bool
	m.connector = fakeConnector{profiles: func(context.Context) ([]string, string, error) { return []string{"test", "other"}, "test", nil }, connect: func(_ context.Context, p string, b bool, client string) (*console.Session, error) {
		profile, id, login = p, client, b
		return &console.Session{Profile: p, Host: "https://example.test", Handler: &handlers.Handler{}}, nil
	}}
	run(t, m, chars(m, "p"))
	require.Equal(t, modeProfiles, m.mode, "switching must show the picker instead of reconnecting the preferred profile")
	key(m, tea.KeyDown)
	chars(m, "b")
	require.Equal(t, modeClientID, m.mode)
	chars(m, "public-client")
	run(t, m, key(m, tea.KeyEnter))
	require.Equal(t, "other", profile)
	require.Equal(t, "public-client", id)
	require.True(t, login)
	require.Empty(t, m.clientID)
	require.Equal(t, modeBrowse, m.mode)
}

func TestCanceledConnectionCannotLeakOrReplaceSession(t *testing.T) {
	started, finish := make(chan context.Context, 1), make(chan struct{})
	closed := make(chan *console.Session, 1)
	stale := &console.Session{Profile: "old", Handler: &handlers.Handler{}}
	c := fakeConnector{profiles: func(context.Context) ([]string, string, error) { return []string{"new"}, "", nil }, connect: func(ctx context.Context, _ string, _ bool, _ string) (*console.Session, error) {
		started <- ctx
		<-finish
		return stale, nil
	}}
	d := dependencies{closeSession: func(s *console.Session) { closed <- s }}
	m := newModel(context.Background(), c, d)
	defer m.shutdown()
	cmd := m.connect("old", false, "")
	result := make(chan tea.Msg, 1)
	go func() { result <- cmd() }()
	ctx := <-started
	picker := key(m, tea.KeyCtrlP)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	run(t, m, picker)
	close(finish)
	msg := <-result
	require.Same(t, stale, <-closed)
	_, next := m.Update(msg)
	require.Nil(t, next)
	require.Nil(t, m.lease)
	require.Equal(t, modeProfiles, m.mode)
}

func TestRetiredSessionWaitsForInflightRequestAndDropsOldResult(t *testing.T) {
	m, s := setupModel(t)
	started, finish := make(chan context.Context, 1), make(chan struct{})
	var mu sync.Mutex
	var closed int
	m.pool.closeSession = func(*console.Session) { mu.Lock(); closed++; mu.Unlock() }
	m.deps.load = func(ctx context.Context, _ *handlers.Handler) (*console.Snapshot, error) {
		started <- ctx
		<-finish
		return fixture(), nil
	}
	cmd := m.reload()
	results := make(chan tea.Msg, 1)
	go func() { results <- cmd() }()
	ctx := <-started
	picker := key(m, tea.KeyCtrlP)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	mu.Lock()
	require.Equal(t, 0, closed)
	mu.Unlock()
	run(t, m, picker)
	close(finish)
	msg := <-results
	m.Update(msg)
	mu.Lock()
	require.Equal(t, 1, closed)
	mu.Unlock()
	require.Nil(t, m.snapshot)
	require.Nil(t, m.lease)
	require.NotNil(t, s)
}

func TestTreeLinksBackSearchAndAudit(t *testing.T) {
	m, _ := setupModel(t)
	require.Equal(t, "n", m.selectedNode().Ref)
	key(m, tea.KeyDown)
	require.Equal(t, "a", m.selectedNode().Ref)
	key(m, tea.KeyEnter)
	key(m, tea.KeyDown)
	require.Equal(t, "v", m.selectedNode().Ref)
	key(m, tea.KeyTab)
	require.Equal(t, focusDetails, m.focus)
	selectRelationship(t, m, "m")
	key(m, tea.KeyEnter)
	require.Equal(t, "m", m.selectedNode().Ref)
	require.Equal(t, "mapping", domains[m.domain])
	key(m, tea.KeyTab)
	selectRelationship(t, m, "v")
	key(m, tea.KeyEnter)
	require.Equal(t, "v", m.selectedNode().Ref)
	key(m, tea.KeyBackspace)
	require.Equal(t, "m", m.selectedNode().Ref)
	key(m, tea.KeyBackspace)
	require.Equal(t, "v", m.selectedNode().Ref)
	m.changeDomain(0)
	chars(m, "/")
	chars(m, "secret")
	key(m, tea.KeyEnter)
	rows := m.rows()
	require.Len(t, rows, 3)
	require.Equal(t, "v", rows[2].ref)
	m.changeDomain(domainForKind("audit"))
	require.Equal(t, "n", m.selectedNode().Ref)
}

func TestEditorConfirmationRoutingAndIncompleteInventory(t *testing.T) {
	m, _ := setupModel(t)
	e := &fakeEditor{view: "safe form"}
	var op string
	var target *console.Node
	m.deps.newEditor = func(operation string, n *console.Node, _ *console.Snapshot) (editor, error) {
		op, target = operation, n
		return e, nil
	}
	m.snapshot.Warnings = []string{"private error"}
	require.NotNil(t, chars(m, "u"), "blocked edits schedule notice expiry")
	require.Contains(t, m.status, "disabled")
	require.Empty(t, op)
	m.snapshot.Warnings = nil
	chars(m, "D")
	require.Equal(t, "delete", op)
	key(m, tea.KeyEsc)
	require.Zero(t, e.applied)
	chars(m, "u")
	require.Equal(t, "update", op)
	require.Equal(t, "n", target.Ref)
	require.Equal(t, modeEditor, m.mode)
	require.Zero(t, e.applied)
	cmd := key(m, tea.KeyEnter)
	require.True(t, m.applying)
	require.NotNil(t, cmd)
	require.Nil(t, key(m, tea.KeyEnter))
	require.Zero(t, e.applied)
	run(t, m, cmd)
	require.Equal(t, 1, e.applied)
	require.False(t, m.loading, "inventory reload completed")
	require.Equal(t, modeBrowse, m.mode)
	chars(m, "c")
	require.Equal(t, modeCreate, m.mode)
	key(m, tea.KeyEnter)
	require.Equal(t, "create:attribute", op)
	key(m, tea.KeyEsc)
	require.Equal(t, modeCreate, m.mode)
	key(m, tea.KeyEsc)
	require.Equal(t, modeBrowse, m.mode)
	require.Equal(t, 1, e.applied)
}

func TestDecisionInputEvaluationAndResultIsolation(t *testing.T) {
	m, _ := setupModel(t)
	var gotEntity, gotAction string
	var gotFQNs []string
	m.deps.evaluate = func(_ context.Context, _ *handlers.Handler, entity, action string, fqns []string, _ *console.Snapshot) ([]string, error) {
		gotEntity, gotAction, gotFQNs = entity, action, fqns
		return []string{"Decision: ALLOW"}, nil
	}
	chars(m, "t")
	require.Equal(t, modeDecision, m.mode)
	require.Nil(t, key(m, tea.KeyCtrlS))
	require.Contains(t, m.status, "Enter a username or email")
	chars(m, "person@example.test")
	key(m, tea.KeyTab)
	chars(m, "read")
	key(m, tea.KeyTab)
	chars(m, "  fqn:one, fqn:two  ")
	run(t, m, key(m, tea.KeyEnter))
	require.Equal(t, "person@example.test", gotEntity)
	require.Equal(t, "read", gotAction)
	require.Equal(t, []string{"fqn:one", "fqn:two"}, gotFQNs)
	require.Equal(t, modeResults, m.mode)
	require.Contains(t, ansi.Strip(m.View()), "✓ ALLOW")
	key(m, tea.KeyEsc)
	require.Equal(t, modeDecision, m.mode)
	oldGen := m.gen
	run(t, m, key(m, tea.KeyCtrlP))
	m.Update(evaluatedMsg{gen: oldGen, lines: []string{"old result"}})
	require.NotEqual(t, modeResults, m.mode)
	require.Empty(t, m.results)
}

func TestRenderingSanitizesRemoteContentAndFitsTerminal(t *testing.T) {
	m, s := setupModel(t)
	s.Profile = "safe\x1b]52;c;SECRET\a"
	s.Host = "https://user:password@example.test:443/private?token=secret"
	m.snapshot.Nodes["n"].Label = "Name\x1b[31mInjected\x1b[0m\r\x1b]52;c;SECRET\a"
	m.snapshot.Nodes["n"].Details = []string{"detail\x1b]52;c;SECRET\a"}
	for _, size := range []tea.WindowSizeMsg{{Width: 100, Height: 20}, {Width: 38, Height: 8}, {Width: 1, Height: 1}} {
		m.Update(size)
		text := m.View()
		plain := ansi.Strip(text)
		require.NotContains(t, plain, "SECRET")
		require.NotContains(t, text, "\x1b]52")
		require.NotContains(t, plain, "password")
		require.NotContains(t, plain, "token=secret")
		require.NotContains(t, plain, "\r")
		lines := strings.Split(text, "\n")
		require.LessOrEqual(t, len(lines), size.Height)
		for _, line := range lines {
			require.LessOrEqual(t, ansi.StringWidth(line), size.Width)
		}
	}
}

func TestErrorsNeverReachView(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.load = func(context.Context, *handlers.Handler) (*console.Snapshot, error) {
		return nil, errors.New("secret token backend traceback")
	}
	run(t, m, m.reload())
	require.Contains(t, m.View(), "Could not load inventory")
	require.NotContains(t, m.View(), "secret token")
	require.Nil(t, m.snapshot, "an unsuccessful refresh must not leave stale inventory writable")
}

func TestLongDecisionResultsWrapAndScroll(t *testing.T) {
	m, _ := setupModel(t)
	m.Update(tea.WindowSizeMsg{Width: 20, Height: 8})
	m.mode = modeResults
	m.results = []string{"abcdefghijklmnopqrstuvwxyz0123456789\nsecond line"}
	lines := m.resultLines(m.width)
	require.Contains(t, lines, "abcdefghijklmnopqrst")
	require.Contains(t, lines, "uvwxyz0123456789")
	require.Contains(t, lines, "second line")
	for range 4 {
		key(m, tea.KeyDown)
	}
	require.Equal(t, 1, m.resultOffset, "the last page fills the four-row viewport")
	require.Contains(t, ansi.Strip(m.View()), "second line")
}

func TestRealEditorReachesExplicitConfirmation(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.newEditor = func(op string, n *console.Node, s *console.Snapshot) (editor, error) { return manage.New(op, n, s) }
	var dispatch func(tea.Cmd, int)
	dispatch = func(cmd tea.Cmd, depth int) {
		if cmd == nil {
			return
		}
		require.Less(t, depth, 80)
		msg := cmd()
		if batch, ok := msg.(tea.BatchMsg); ok {
			for _, c := range batch {
				dispatch(c, depth+1)
			}
			return
		}
		typ := reflect.TypeOf(msg)
		if typ != nil && typ.Name() == "sequenceMsg" && typ.PkgPath() == "github.com/charmbracelet/bubbletea" {
			value := reflect.ValueOf(msg)
			for i := 0; i < value.Len(); i++ {
				dispatch(value.Index(i).Interface().(tea.Cmd), depth+1)
			}
			return
		}
		if msg == nil {
			return
		}
		if wrapped, ok := msg.(editorMsg); ok {
			kind := reflect.TypeOf(wrapped.msg)
			if kind != nil && kind.PkgPath() == "github.com/charmbracelet/bubbles/cursor" {
				return
			}
		}
		_, next := m.Update(msg)
		dispatch(next, depth+1)
	}
	chars(m, "n")
	require.Equal(t, modeCreate, m.mode)
	key(m, tea.KeyDown)
	dispatch(key(m, tea.KeyEnter), 0)
	dispatch(chars(m, "example.test"), 0)
	dispatch(key(m, tea.KeyEnter), 0)
	require.Equal(t, modeEditor, m.mode)
	require.False(t, m.applying)
	view := ansi.Strip(m.View())
	require.Contains(t, view, "Create namespace")
	require.Contains(t, view, "example.test")
	require.Contains(t, view, "Selected: Cancel")

	// Even after previewing the change, Escape unwinds the chooser without writing.
	key(m, tea.KeyEsc)
	require.Equal(t, modeCreate, m.mode)
	require.Nil(t, m.editor)
	require.False(t, m.applying)
	require.Equal(t, "namespace", m.createOptions()[m.createIndex].kind)
	key(m, tea.KeyEsc)
	require.Equal(t, modeBrowse, m.mode)
	require.Equal(t, "n", m.selectedNode().Ref)
}

func TestEditorCommandsRemainGenerationScoped(t *testing.T) {
	m, _ := setupModel(t)
	old := &fakeEditor{}
	fresh := &fakeEditor{}
	m.deps.newEditor = func(string, *console.Node, *console.Snapshot) (editor, error) { return old, nil }
	chars(m, "u")
	gen, id := m.gen, m.editorID
	seq := tea.Sequence(func() tea.Msg { return tea.KeyMsg{Type: tea.KeyEnter} }, func() tea.Msg { return nil })
	_, cmd := m.Update(editorMsg{gen, id, seq()})
	require.NotNil(t, cmd)
	// Escape and open another editor before the old sequence can be delivered.
	key(m, tea.KeyEsc)
	m.deps.newEditor = func(string, *console.Node, *console.Snapshot) (editor, error) { return fresh, nil }
	chars(m, "u")
	sequence := cmd()
	command := reflect.ValueOf(sequence).Index(0).Interface().(tea.Cmd)
	message := command()
	require.IsType(t, editorMsg{}, message)
	m.Update(message)
	require.False(t, fresh.ready)
	require.False(t, m.applying)
}

func TestConnectionStatusAndTransport(t *testing.T) {
	m, s := setupModel(t)
	m.Update(tea.WindowSizeMsg{Width: 180, Height: 12})
	cases := []struct {
		host     string
		insecure bool
		want     string
	}{
		{"http://example.test", false, "Plaintext · no TLS"},
		{"http://example.test", true, "Plaintext · no TLS"},
		{"https://example.test", false, "TLS verified"},
		{"https://example.test", true, "TLS verification off"},
		{"not-an-endpoint", false, "TLS status unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.host+tc.want, func(t *testing.T) {
			s.Host, s.Insecure = tc.host, tc.insecure
			text := ansi.Strip(m.View())
			require.Contains(t, text, "CONNECTED")
			require.Contains(t, text, tc.want)
			if strings.HasPrefix(tc.host, "http://") {
				require.NotContains(t, text, "TLS verified")
			}
		})
	}
	m.reset(false)
	require.Contains(t, ansi.Strip(m.View()), "DISCONNECTED")
}

func TestPreferredFailureKeepsPickerAndLoginTarget(t *testing.T) {
	var called []string
	c := fakeConnector{
		profiles: func(context.Context) ([]string, string, error) {
			return []string{"first", "preferred"}, "preferred", nil
		},
		connect: func(_ context.Context, profile string, login bool, _ string) (*console.Session, error) {
			called = append(called, profile)
			if !login {
				return nil, console.ConnectionError("Credentials expired. Press b to sign in.")
			}
			return &console.Session{Profile: profile, Host: "https://example.test", Handler: &handlers.Handler{}}, nil
		},
	}
	d := dependencies{closeSession: func(*console.Session) {}, load: func(context.Context, *handlers.Handler) (*console.Snapshot, error) { return fixture(), nil }}
	m := newModel(context.Background(), c, d)
	defer m.shutdown()
	run(t, m, m.Init())
	require.Equal(t, modeProfiles, m.mode)
	require.Equal(t, 1, m.profileIndex)
	require.Contains(t, m.status, "Press b to sign in")
	chars(m, "b")
	require.Equal(t, modeClientID, m.mode)
	run(t, m, key(m, tea.KeyEnter))
	require.Equal(t, []string{"preferred", "preferred"}, called)
	require.Equal(t, modeBrowse, m.mode)
}

func TestEmptyProfilesCannotConnectOrStartLogin(t *testing.T) {
	calls := 0
	c := fakeConnector{profiles: func(context.Context) ([]string, string, error) { return []string{""}, "", nil }, connect: func(context.Context, string, bool, string) (*console.Session, error) { calls++; return nil, nil }}
	m := newModel(context.Background(), c, dependencies{closeSession: func(*console.Session) {}})
	defer m.shutdown()
	run(t, m, m.Init())
	require.Empty(t, m.profiles)
	require.Contains(t, ansi.Strip(m.View()), "otdfctl profile create")
	require.NotContains(t, ansi.Strip(m.View()), "Current configuration")
	require.Nil(t, key(m, tea.KeyEnter))
	require.Nil(t, chars(m, "b"))
	require.Equal(t, modeProfiles, m.mode)
	require.Zero(t, calls)
}

func TestConnectorErrorGuidanceDoesNotExposeRawErrors(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("wrapped: %w", console.ConnectionError("Credentials expired. Press b to sign in.")), "Press b to sign in"},
		{console.ConnectionError("Browser login failed. Check the client ID."), "Check the client ID"},
		{console.ConnectionError("Check profile store permissions."), "profile store permissions"},
		{console.ConnectionError("TLS verification failed."), "TLS verification failed"},
		{console.ConnectionError("Safe \x1b]52;c;SECRET\a notice"), "Safe  notice"},
		{errors.New("profile credentials are missing or expired. Log in or add client credentials"), "Connection failed"},
		{errors.New("profile credentials are missing or expired. Log in or add client credentials SECRET"), "Connection failed"},
		{errors.New("raw token SECRET \x1b]52;c;SECRET\a"), "Connection failed"},
	}
	for _, tc := range cases {
		got := connectionError(tc.err)
		require.Contains(t, got, tc.want)
		require.NotContains(t, got, "SECRET")
		require.NotContains(t, got, "\x1b")
	}
	require.Contains(t, profileListError(console.ConnectionError("Check migration settings")), "migration settings")
	require.NotContains(t, profileListError(errors.New("SECRET")), "SECRET")
}

func TestProfileStoreFailureIsNotPresentedAsEmptyInventory(t *testing.T) {
	c := fakeConnector{profiles: func(context.Context) ([]string, string, error) {
		return nil, "", console.ConnectionError("could not open profiles. Check the profile store and migration settings")
	}}
	m := newModel(context.Background(), c, dependencies{closeSession: func(*console.Session) {}})
	defer m.shutdown()
	run(t, m, m.Init())
	view := ansi.Strip(m.View())
	require.Contains(t, view, "PROFILES UNAVAILABLE")
	require.NotContains(t, view, "NO PROFILES")
	require.Contains(t, m.status, "migration settings")
}

func TestDecisionInputLabels(t *testing.T) {
	m, _ := setupModel(t)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 24})
	chars(m, "t")
	view := ansi.Strip(m.View())
	require.Contains(t, view, "Username or email")
	require.Contains(t, view, "Action name")
	require.Contains(t, view, "Value FQNs")
	require.NotContains(t, view, "Entity (email or username)")
}

func TestDetailsLongIDScrollWithAndWithoutLinks(t *testing.T) {
	for _, withLinks := range []bool{false, true} {
		t.Run(map[bool]string{false: "without links", true: "with links"}[withLinks], func(t *testing.T) {
			m, _ := setupModel(t)
			n := m.snapshot.Nodes["n"]
			n.ID = "0123456789abcdefghijABCDEFGHIJ-end-of-long-identifier"
			if !withLinks {
				n.Links = nil
				n.Children = nil
				m.snapshot.Nodes["a"].Parent = ""
				m.snapshot.Nodes["k"].Links = nil
			}
			m.Update(tea.WindowSizeMsg{Width: 20, Height: 8})
			m.focus = focusDetails
			if withLinks {
				selectRelationship(t, m, "k")
			} else {
				require.Empty(t, m.links())
			}
			_ = m.View()
			for range 60 {
				key(m, tea.KeyCtrlU)
			}
			require.Zero(t, m.detailOffset)
			var observed strings.Builder
			for range 60 {
				observed.WriteString(ansi.Strip(m.View()))
				key(m, tea.KeyCtrlD)
			}
			require.Contains(t, observed.String(), "0123456789abcdef")
			require.Contains(t, observed.String(), "identifier")
			last := m.detailOffset
			key(m, tea.KeyCtrlD)
			require.Equal(t, last, m.detailOffset)
			key(m, tea.KeyCtrlU)
			require.Equal(t, last-1, m.detailOffset)
			if withLinks {
				for range 60 {
					key(m, tea.KeyCtrlD)
				}
				key(m, tea.KeyEnter)
				require.Equal(t, "n", m.selectedNode().Ref, "manual scrolling cleared the offscreen key")
				selectRelationship(t, m, "k")
				require.Contains(t, ansi.Strip(m.View()), "› Direct key")
				key(m, tea.KeyEnter)
				require.Equal(t, "k", m.selectedNode().Ref)
			}
		})
	}
}

func TestPendingApplyBlocksProfileSwitch(t *testing.T) {
	m, s := setupModel(t)
	e := &fakeEditor{}
	m.deps.newEditor = func(string, *console.Node, *console.Snapshot) (editor, error) { return e, nil }
	chars(m, "u")
	cmd := key(m, tea.KeyEnter)
	require.True(t, m.applying)
	gen := m.gen
	require.Nil(t, key(m, tea.KeyCtrlP))
	require.True(t, m.applying)
	require.Equal(t, gen, m.gen)
	require.Same(t, s, m.lease.session)
	require.Contains(t, m.status, "Wait for the operation")
	run(t, m, cmd)
	require.Equal(t, 1, e.applied)
	run(t, m, key(m, tea.KeyCtrlP))
	require.Equal(t, modeProfiles, m.mode)
}

type reviewingEditor struct {
	preview  string
	selected bool
	ready    bool
	applied  int
}

func (*reviewingEditor) Init() tea.Cmd { return nil }
func (e *reviewingEditor) Update(msg tea.Msg) tea.Cmd {
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "right":
			e.selected = true
		case "y":
			e.selected = true
			e.ready = true
		case "enter":
			if e.selected {
				e.ready = true
			}
		}
	}
	return nil
}
func (e *reviewingEditor) PreviewText() string { return e.preview }
func (e *reviewingEditor) Controls() string {
	choice := "Cancel"
	if e.selected {
		choice = "Apply"
	}
	return "Apply this change?\nSelected: " + choice
}
func (e *reviewingEditor) View() string                                   { return e.preview + "\n" + e.Controls() }
func (e *reviewingEditor) Ready() bool                                    { return e.ready }
func (e *reviewingEditor) Apply(context.Context, *handlers.Handler) error { e.applied++; return nil }

func TestConfirmationReviewOuterView(t *testing.T) {
	m, _ := setupModel(t)
	m.Update(tea.WindowSizeMsg{Width: 48, Height: 14})
	var preview strings.Builder
	for i := range 18 {
		fmt.Fprintf(&preview, "Item-%02d: changed resource\n", i)
	}
	preview.WriteString("Long-ID: " + strings.Repeat("ABCDEFGH", 16) + "ID-END-9876")
	e := &reviewingEditor{preview: preview.String()}
	m.deps.newEditor = func(string, *console.Node, *console.Snapshot) (editor, error) { return e, nil }
	chars(m, "u")
	frame := ansi.Strip(m.View())
	require.Contains(t, frame, "Item-00")
	require.Contains(t, frame, "Selected: Cancel")
	require.NotContains(t, frame, "ID-END-9876")
	require.Nil(t, chars(m, "y"))
	require.False(t, e.ready)
	require.Contains(t, ansi.Strip(m.View()), "Review the entire preview")

	// Jumping across unseen pages without rendering them is not a review.
	key(m, tea.KeyPgDown)
	key(m, tea.KeyPgDown)
	frame = ansi.Strip(m.View())
	require.Contains(t, frame, "Selected: Cancel")
	require.Nil(t, chars(m, "y"))
	require.False(t, e.ready)

	for range 30 {
		key(m, tea.KeyPgUp)
		_ = m.View()
	}
	var seen strings.Builder
	for range 100 {
		frame = ansi.Strip(m.View())
		require.Contains(t, frame, "Selected: Cancel")
		seen.WriteString(frame)
		key(m, tea.KeyCtrlD)
	}
	require.Contains(t, strings.ReplaceAll(seen.String(), "\n", ""), "ID-END-9876")
	for i := range 18 {
		require.Contains(t, seen.String(), fmt.Sprintf("Item-%02d", i))
	}

	// Buffered View calls alone cannot acknowledge a multi-page preview.
	require.Nil(t, chars(m, "y"))
	require.False(t, e.ready)
	acknowledge := func() {
		t.Helper()
		for range 100 {
			_ = m.View()
			layout, ok := m.confirmation()
			require.True(t, ok)
			if m.reviewComplete(layout) {
				return
			}
			key(m, tea.KeySpace)
			require.False(t, e.ready)
		}
		t.Fatal("could not acknowledge all preview pages")
	}
	acknowledge()

	// Tiny terminals fail closed and do not allow the confirmation to proceed.
	m.Update(tea.WindowSizeMsg{Width: 35, Height: 8})
	require.Contains(t, ansi.Strip(m.View()), "Resize")
	require.Nil(t, chars(m, "y"))
	require.False(t, e.ready)
	// A new width changes the wrapping and starts the review over.
	m.Update(tea.WindowSizeMsg{Width: 49, Height: 14})
	_ = m.View()
	require.Nil(t, chars(m, "y"))
	require.False(t, e.ready)
	acknowledge()
	key(m, tea.KeyRight)
	// The selected action must be rendered before confirmation.
	require.Nil(t, key(m, tea.KeyEnter))
	require.False(t, e.ready)
	require.Contains(t, ansi.Strip(m.View()), "Selected: Apply")
	run(t, m, key(m, tea.KeyEnter))
	require.Equal(t, 1, e.applied)
}

func TestReloadPreservesReferenceAndBlocksMissingTarget(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n2"] = &console.Node{Ref: "n2", Kind: "namespace", ID: "id2", Label: "Other"}
	m.snapshot.Roots["namespace"] = []string{"n", "n2"}
	key(m, tea.KeyLeft)
	key(m, tea.KeyDown)
	require.Equal(t, "n2", m.selectedNode().Ref)
	next := fixture()
	next.Nodes["n2"] = &console.Node{Ref: "n2", Kind: "namespace", ID: "id2", Label: "Other"}
	next.Roots["namespace"] = []string{"n2", "n"}
	m.deps.load = func(context.Context, *handlers.Handler) (*console.Snapshot, error) { return next, nil }
	run(t, m, m.reload())
	require.Equal(t, "n2", m.selectedNode().Ref)
	require.Contains(t, ansi.Strip(m.View()), "Other")
	m.deps.load = func(context.Context, *handlers.Handler) (*console.Snapshot, error) { return fixture(), nil }
	run(t, m, m.reload())
	require.Nil(t, m.selectedNode())
	require.Contains(t, ansi.Strip(m.View()), "no longer available")
	called := false
	m.deps.newEditor = func(string, *console.Node, *console.Snapshot) (editor, error) {
		called = true
		return &fakeEditor{}, nil
	}
	require.NotNil(t, chars(m, "u"), "blocked edits schedule notice expiry")
	require.False(t, called)
	require.NotNil(t, chars(m, "c"), "blocked creation schedules notice expiry")
	require.False(t, called)
	key(m, tea.KeyDown)
	require.Equal(t, "n", m.selectedNode().Ref)
	chars(m, "u")
	require.True(t, called)
}

func TestReloadRestoresMovedAndRenamedChild(t *testing.T) {
	m, _ := setupModel(t)
	key(m, tea.KeyDown)
	require.Equal(t, "a", m.selectedNode().Ref)
	m.query = "Clearance"
	next := fixture()
	next.Nodes["n2"] = &console.Node{Ref: "n2", Kind: "namespace", ID: "id2", Label: "New parent", Children: []string{"a"}}
	next.Nodes["a"].Parent = "n2"
	next.Nodes["a"].Label = "Renamed"
	next.Nodes["a"].Children = nil
	next.Nodes["n"].Children = nil
	next.Roots["namespace"] = []string{"n2", "n"}
	m.deps.load = func(context.Context, *handlers.Handler) (*console.Snapshot, error) { return next, nil }
	run(t, m, m.reload())
	require.Equal(t, "a", m.selectedNode().Ref)
	require.Empty(t, m.query)
	require.Contains(t, ansi.Strip(m.View()), "Renamed")
}

func TestReloadAfterFailureRestoresReference(t *testing.T) {
	m, _ := setupModel(t)
	key(m, tea.KeyDown)
	require.Equal(t, "a", m.selectedNode().Ref)
	m.deps.load = func(context.Context, *handlers.Handler) (*console.Snapshot, error) { return nil, errors.New("private") }
	run(t, m, m.reload())
	require.Nil(t, m.snapshot)
	m.deps.load = func(context.Context, *handlers.Handler) (*console.Snapshot, error) { return fixture(), nil }
	run(t, m, m.reload())
	require.Equal(t, "a", m.selectedNode().Ref)
}

func TestDecisionInvalidFQNDisplaysSafeGuidance(t *testing.T) {
	m, _ := setupModel(t)
	m.mode = modeDecision
	m.decisionFields = [3]string{"user", "read", "not-a-fqn"}
	m.deps.evaluate = func(context.Context, *handlers.Handler, string, string, []string, *console.Snapshot) ([]string, error) {
		return nil, fmt.Errorf("private: %w", decision.ErrInvalidFQN)
	}
	run(t, m, m.evaluate())
	require.Contains(t, ansi.Strip(m.View()), "Invalid value FQN")
	require.NotContains(t, ansi.Strip(m.View()), "private")
	m.decisionFields[2] = "valid, ,valid"
	require.Nil(t, m.evaluate())
	require.Contains(t, m.status, "Invalid value FQN")
}

func TestResultPagingKeepsVerdictAndEveryRow(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.width, m.height = modeResults, 64, 12
	m.results = []string{"Decision: DENY"}
	for i := range 17 {
		m.results = append(m.results, fmt.Sprintf("  Value: row-%02d", i))
	}
	for _, first := range []int{0, 5, 10, 12} {
		frame := ansi.Strip(m.View())
		require.Contains(t, frame, "✗ DENY")
		require.Contains(t, frame, fmt.Sprintf("row-%02d", first))
		require.Contains(t, frame, fmt.Sprintf("row-%02d", first+4))
		key(m, tea.KeyPgDown)
	}
	require.Equal(t, 12, m.resultOffset)
	key(m, tea.KeyPgUp)
	require.Equal(t, 7, m.resultOffset)
}
