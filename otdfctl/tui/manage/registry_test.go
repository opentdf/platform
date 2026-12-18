package manage

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
)

type fakeRegistry struct {
	kind, name, uri, scope, manager, config string
	metadata                                *common.MetadataMutable
	err                                     error
}

func (f *fakeRegistry) CreateKasRegistryEntry(_ context.Context, uri, name string, md *common.MetadataMutable) (*policy.KeyAccessServer, error) {
	f.kind, f.uri, f.name, f.metadata = "kas", uri, name, md
	return nil, f.err
}
func (f *fakeRegistry) CreateAction(_ context.Context, name, scope string, md *common.MetadataMutable) (*policy.Action, error) {
	f.kind, f.name, f.scope, f.metadata = "action", name, scope, md
	return nil, f.err
}
func (f *fakeRegistry) CreateProviderConfig(_ context.Context, name, manager string, config []byte, md *common.MetadataMutable) (*policy.KeyProviderConfig, error) {
	f.kind, f.name, f.manager, f.config, f.metadata = "provider", name, manager, string(config), md
	return nil, f.err
}

func registryFixture(t *testing.T, op string, target *console.Node, s *console.Snapshot) *registryPlan {
	t.Helper()
	p, err := newRegistryPlan(op, target, s)
	if err != nil || p.Form() == nil {
		t.Fatal("missing registry form", err)
	}
	return p.(*registryPlan)
}

func registryEditor(t *testing.T, op string) *Editor {
	t.Helper()
	e, err := New(op, nil, &console.Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	_ = e.Init()
	e.Update(tea.WindowSizeMsg{Width: 80, Height: 18})
	return e
}

func enterRegistryField(e *Editor, value string) {
	if value != "" {
		// Rune input updates synchronously; only drain navigation, not cursor timers.
		e.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(value)})
	}
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyEnter}))
}

func approveRegistry(t *testing.T, e *Editor) *registryPlan {
	t.Helper()
	if e.Ready() || !strings.Contains(e.Controls(), "Selected: Cancel") {
		t.Fatal("expected default-negative confirmation")
	}
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")}))
	if !e.Ready() {
		t.Fatal("approval failed")
	}
	return e.plan.(*registryPlan)
}

func TestRegistryKAS(t *testing.T) {
	const uri = "https://example.org:1234/kas"
	for _, tc := range []struct{ name, key, value string }{
		{}, {name: "West_1"}, {key: "owner", value: "team A"}, {"West_1", "owner", "team A"},
	} {
		e := registryEditor(t, "create:kas")
		for _, value := range []string{uri, tc.name, tc.key, tc.value} {
			enterRegistryField(e, value)
		}
		text := e.PreviewText()
		if !strings.Contains(text, uri) || !strings.Contains(text, tc.name) || !strings.Contains(text, tc.key) || !strings.Contains(text, tc.value) {
			t.Fatal("incomplete review")
		}
		p := approveRegistry(t, e)
		f := &fakeRegistry{}
		if p.apply(t.Context(), f) != nil || f.kind != "kas" || f.uri != uri || f.name != tc.name {
			t.Fatal("wrong KAS request")
		}
		if tc.key != "" && f.metadata.GetLabels()[tc.key] != tc.value || tc.key == "" && f.metadata != nil {
			t.Fatal("wrong labels")
		}
		if p.apply(t.Context(), f) == nil {
			t.Fatal("approval reused")
		}
	}
}

func TestRegistryAction(t *testing.T) {
	s := policySnapshot()
	for _, target := range []*console.Node{nil, s.Nodes["namespace"], s.Nodes["action"]} {
		p := registryFixture(t, "create:action", target, s)
		p.name = "share-data"
		id, scope := "", globalOption
		if target != nil {
			id = s.Nodes["namespace"].ID
			scope = id
		}
		text, err := p.Preview()
		if err != nil || !strings.Contains(text, scope) || !strings.Contains(text, p.name) {
			t.Fatal("incorrect action review")
		}
		f := &fakeRegistry{}
		if p.apply(t.Context(), f) != nil || f.kind != "action" || f.name != p.name || f.scope != id || f.metadata != nil {
			t.Fatal("wrong action request")
		}
	}
}

func TestRegistryProviderMasked(t *testing.T) {
	const config = `{"token":"hidden-test-value"}`
	for _, backendErr := range []error{nil, errors.New(config)} {
		e := registryEditor(t, "create:provider")
		enterRegistryField(e, "Provider One")
		enterRegistryField(e, "opentdf.io/basic")
		// Submit incomplete JSON, then correct it without leaving the masked input.
		e.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(strings.TrimSuffix(config, "}")), Paste: true})
		assertPrivate := func() {
			t.Helper()
			for _, view := range []string{e.View(), e.Controls(), e.PreviewText()} {
				if strings.Contains(view, "hidden-test-value") || strings.Contains(view, "token") {
					t.Fatal("configuration exposed")
				}
			}
		}
		assertPrivate()
		enterRegistryField(e, "")
		assertPrivate()
		if e.confirming || !strings.Contains(e.View(), "enter a JSON object") {
			t.Fatal("expected safe JSON validation error")
		}
		enterRegistryField(e, "}")
		assertPrivate()
		text := e.PreviewText()
		if !strings.Contains(text, "redacted") || !strings.Contains(text, "opentdf.io/basic") || !strings.Contains(text, "Provider One") {
			t.Fatal("incomplete provider review")
		}
		p := approveRegistry(t, e)
		f := &fakeRegistry{err: backendErr}
		err := p.apply(t.Context(), f)
		if backendErr == nil && err != nil || backendErr != nil && err != errFailed {
			t.Fatal("unsafe provider result")
		}
		if f.kind != "provider" || f.name != "Provider One" || f.manager != "opentdf.io/basic" || f.config != config || f.metadata != nil {
			t.Fatal("wrong provider request")
		}
	}
}

func TestRegistryManager(t *testing.T) {
	for _, valid := range []string{"aws", "opentdf.io/basic", "my-manager.io/kms_v2"} {
		if validateProviderManager(valid) != nil {
			t.Fatal("rejected manager identifier")
		}
	}
	for _, bad := range []string{"https://user:secret@host", "user@host", "aws?token=secret", "aws#secret", `{"token":"secret"}`, "aws secret", "../secret", "a//b", "token=secret"} {
		e := registryEditor(t, "create:provider")
		enterRegistryField(e, "Cloud")
		enterRegistryField(e, bad)
		if !strings.Contains(e.Controls(), "enter a manager identifier") || e.PreviewText() != "" {
			t.Fatal("expected manager validation error")
		}
		p := e.plan.(*registryPlan)
		p.config = "{}"
		if text, err := p.Preview(); text != "" || !errors.Is(err, errInvalid) {
			t.Fatal("unsafe manager review")
		}
	}
}

func TestRegistryValidation(t *testing.T) {
	s := policySnapshot()
	if _, err := newRegistryPlan("create:unknown", nil, s); err == nil {
		t.Fatal("unknown operation")
	}
	if _, err := newRegistryPlan("create:action", &console.Node{Ref: "unknown"}, s); err == nil {
		t.Fatal("unknown target")
	}
	if _, err := newRegistryPlan("create:kas", nil, &console.Snapshot{Warnings: []string{"partial"}}); err == nil {
		t.Fatal("partial inventory")
	}
	reject := func(p *registryPlan) {
		t.Helper()
		text, err := p.Preview()
		if text != "" || !errors.Is(err, errInvalid) || p.approved != nil {
			t.Fatal("invalid review")
		}
		f := &fakeRegistry{}
		if p.apply(t.Context(), f) == nil || f.kind != "" {
			t.Fatal("invalid write")
		}
	}
	p := registryFixture(t, "create:kas", nil, s)
	for _, uri := range []string{"", "/path", "file:///config", "https://", "https://user:secret@example.org", "https://example.org?", "https://example.org?token=secret", "https://example.org#", "https://example.org#secret", "http://host:65536", "https://host/a b"} {
		p.uri = uri
		reject(p)
	}
	p.uri = "http://localhost:8080/kas"
	p.labelKey = "key"
	reject(p)
	p.labelKey, p.labelValue = "", "value"
	reject(p)
	p.labelValue = ""
	for _, op := range []string{"create:action", "create:kas"} {
		p = registryFixture(t, op, nil, s)
		p.uri = "https://example.org"
		for _, name := range []string{"-bad", "bad_", "bad.name", strings.Repeat("a", 254)} {
			p.name = name
			reject(p)
		}
	}
	p = registryFixture(t, "create:action", nil, s)
	for _, name := range []string{"", "create", "Read", "UPDATE", "delete"} {
		p.name = name
		reject(p)
	}
	p.name = "share"
	p.namespace = "key"
	reject(p)
	p = registryFixture(t, "create:provider", nil, s)
	p.name, p.manager = "Cloud", "aws"
	for _, cfg := range []string{"", "@file.json", "null", "[]", `{"token":"secret"`, `{} {}`} {
		p.config = cfg
		reject(p)
	}
	p.config = "{}"
	for _, bad := range []string{"", " test", "a\nb", strings.Repeat("x", 256)} {
		p.name, p.manager = bad, "aws"
		reject(p)
		p.name, p.manager = "Cloud", bad
		reject(p)
	}
}

func TestRegistryApprovalBinding(t *testing.T) {
	for _, tc := range []struct {
		op     string
		change func(*registryPlan)
	}{
		{"create:provider", func(p *registryPlan) { p.config = `{"v":2}` }},
		{"create:provider", func(p *registryPlan) { p.manager = "other" }},
		{"create:kas", func(p *registryPlan) { p.uri = "https://other.org" }},
		{"create:kas", func(p *registryPlan) { p.labelKey, p.labelValue = "owner", "other" }},
		{"create:action", func(p *registryPlan) { p.snapshot.Nodes["namespace"].ID = "other" }},
		{"create:action", func(p *registryPlan) { p.namespace = "" }},
		{"create:action", func(p *registryPlan) { p.snapshot.Warnings = []string{"partial"} }},
	} {
		s := policySnapshot()
		p := registryFixture(t, tc.op, s.Nodes["namespace"], s)
		p.name = "custom"
		if tc.op == "create:provider" {
			p.manager, p.config = "aws", `{"v":1}`
		}
		if tc.op == "create:kas" {
			p.uri = "https://example.org"
		}
		f := &fakeRegistry{}
		if p.apply(t.Context(), f) == nil || f.kind != "" {
			t.Fatal("write before review")
		}
		if _, err := p.Preview(); err != nil {
			t.Fatal(err)
		}
		tc.change(p)
		if p.apply(t.Context(), f) == nil || f.kind != "" {
			t.Fatal("changed request accepted", tc.op)
		}
	}
}
