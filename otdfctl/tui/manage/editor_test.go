package manage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

type fakePlan struct {
	form                 *huh.Form
	preview              string
	previewErr, applyErr error
	previews, applies    int
}

func (f *fakePlan) Form() *huh.Form                                { return f.form }
func (f *fakePlan) Preview() (string, error)                       { f.previews++; return f.preview, f.previewErr }
func (f *fakePlan) Apply(context.Context, *handlers.Handler) error { f.applies++; return f.applyErr }
func newFakeEditor() (*Editor, *fakePlan) {
	f := &fakePlan{form: huh.NewForm(huh.NewGroup(huh.NewInput().Title("Fields"))), preview: "impact: three mappings"}
	return &Editor{plan: f, form: f.form}, f
}
func finishFields(e *Editor) { e.form.State = huh.StateCompleted; e.Update(nil) }
func finishConfirmation(e *Editor, yes bool) {
	e.confirmed = yes
	e.form.State = huh.StateCompleted
	e.Update(nil)
}

func TestConfirmationAndOneShotApply(t *testing.T) {
	e, f := newFakeEditor()
	if err := e.Apply(context.Background(), &handlers.Handler{}); !errors.Is(err, errUnconfirmed) {
		t.Fatal(err)
	}
	if f.applies != 0 {
		t.Fatal("unconfirmed write")
	}
	finishFields(e)
	if e.Ready() || !strings.Contains(e.View(), "impact: three mappings") {
		t.Fatal("preview must precede confirmation")
	}
	finishConfirmation(e, true)
	if !e.Ready() {
		t.Fatal("explicit approval not recognized")
	}
	if err := e.Apply(context.Background(), &handlers.Handler{}); err != nil {
		t.Fatal(err)
	}
	if f.applies != 1 || f.previews != 1 || e.Ready() {
		t.Fatalf("unexpected counts/state: %+v", f)
	}
	if err := e.Apply(context.Background(), &handlers.Handler{}); !errors.Is(err, errUnconfirmed) || f.applies != 1 {
		t.Fatal("duplicate apply permitted")
	}
}

func TestCancellationAndKIDApprovalGate(t *testing.T) {
	for _, tc := range []struct {
		name              string
		kid, typed        string
		yes, escape, want bool
	}{
		{"no", "", "", false, false, false},
		{"escape", "", "", true, true, false},
		{"wrong kid", "kid-a", "KID-a", true, false, false},
		{"matching kid", "kid-a", "kid-a", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, f := newFakeEditor()
			e.expectedKID = tc.kid
			finishFields(e)
			e.typedKID = tc.typed
			if tc.escape {
				e.Update(tea.KeyMsg{Type: tea.KeyEsc})
			} else {
				finishConfirmation(e, tc.yes)
			}
			if e.Ready() != tc.want {
				t.Fatalf("Ready=%t", e.Ready())
			}
			err := e.Apply(context.Background(), &handlers.Handler{})
			if tc.want && (err != nil || f.applies != 1) {
				t.Fatalf("apply: %v", err)
			}
			if !tc.want && (!errors.Is(err, errUnconfirmed) || f.applies != 0) {
				t.Fatal("cancelled or mismatched write")
			}
		})
	}
	e, _ := newFakeEditor()
	finishFields(e)
	finishConfirmation(e, true)
	e.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if e.Ready() {
		t.Fatal("escape must revoke readiness")
	}
}

func TestBackendAndPreviewErrorsAreRedacted(t *testing.T) {
	e, f := newFakeEditor()
	f.previewErr = errors.New("sensitive backend details")
	finishFields(e)
	if strings.Contains(e.View(), "sensitive") || e.Ready() {
		t.Fatal("preview error leaked")
	}
	e, f = newFakeEditor()
	f.applyErr = errors.New("sensitive backend details")
	finishFields(e)
	finishConfirmation(e, true)
	err := e.Apply(context.Background(), &handlers.Handler{})
	if err == nil || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("backend error leaked: %v", err)
	}
}

// drainForm advances the form's own navigation commands while ignoring cursor timers.
func drainForm(e *Editor, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, c := range batch {
			drainForm(e, c)
		}
		return
	}
	typ := fmt.Sprintf("%T", msg)
	if typ == "huh.nextFieldMsg" || typ == "huh.nextGroupMsg" || typ == "huh.prevFieldMsg" || typ == "huh.prevGroupMsg" {
		drainForm(e, e.Update(msg))
	}
}

func TestKeyConfirmationThroughRealFormInput(t *testing.T) {
	kas := &console.Node{Ref: "kas", Kind: "kas", ID: "kas-id", KASURI: "https://kas.example"}
	key := &console.Node{Ref: "key", Kind: "key", ID: "key-id", KID: "old-kid", KASURI: kas.KASURI, Status: "active"}
	snapshot := &console.Snapshot{Nodes: map[string]*console.Node{kas.Ref: kas, key.Ref: key}, Roots: map[string][]string{"kas": {kas.Ref}}}
	publicPEM := testPublicPEM(t)
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	down := tea.KeyMsg{Type: tea.KeyDown}
	typeText := func(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }
	for _, tc := range []struct {
		name, operation, typed string
		approve, want          bool
	}{
		{"create without KID", "create:key", "", true, false},
		{"create with wrong case", "create:key", "NEW-kid", true, false},
		{"create with extra space", "create:key", "new-kid ", true, false},
		{"create with exact KID but no approval", "create:key", "new-kid", false, false},
		{"create with exact new KID", "create:key", "new-kid", true, true},
		{"rotate with wrong case", "rotate", "OLD-kid", true, false},
		{"rotate with replacement KID", "rotate", "new-kid", true, false},
		{"rotate with exact current KID", "rotate", "old-kid", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, prompt := kas, "Type the new KID exactly to create"
			if tc.operation == "rotate" {
				target, prompt = key, "Type the current KID exactly to rotate"
			}
			e, err := New(tc.operation, target, snapshot)
			if err != nil {
				t.Fatal(err)
			}
			_ = e.Init()
			size := tea.WindowSizeMsg{Width: 48, Height: 6}
			if tc.operation == "rotate" {
				size = tea.WindowSizeMsg{Width: 62, Height: 14}
			}
			e.Update(size)
			for _, msg := range []tea.KeyMsg{
				typeText("new-kid"), enter,
				down, down, enter, // EC P-256
				down, down, enter, // Public key only
				typeText(publicPEM), enter,
			} {
				drainForm(e, e.Update(msg))
			}
			if !strings.Contains(e.PreviewText(), `New KID: "new-kid"`) || !strings.Contains(e.Controls(), prompt) || e.Ready() {
				t.Fatalf("expected a separate KID confirmation for the reviewed key: %q", e.View())
			}
			// The replacement form must be sized before another resize arrives.
			controls := e.Controls()
			// Controls adds a help separator and the selected-action line.
			wantHeight := max(10, size.Height) + 2
			if lipgloss.Width(controls) != size.Width || lipgloss.Height(controls) != wantHeight || !strings.Contains(controls, "Apply this change?") {
				t.Fatalf("expected %dx%d confirmation controls, got %q", size.Width, wantHeight, controls)
			}
			if tc.typed != "" {
				drainForm(e, e.Update(typeText(tc.typed)))
				drainForm(e, e.Update(enter))
			}
			if tc.approve {
				drainForm(e, e.Update(typeText("y")))
			} else {
				drainForm(e, e.Update(enter)) // Cancel is selected by default.
			}
			if e.Ready() != tc.want {
				t.Fatalf("Ready=%t, want %t; form=%s", e.Ready(), tc.want, e.View())
			}
			wantErr := errUnconfirmed
			if tc.want {
				wantErr = errFailed // Approval passed, but no backend is configured.
			}
			if err := e.Apply(context.Background(), nil); !errors.Is(err, wantErr) {
				t.Fatalf("Apply error = %v, want %v", err, wantErr)
			}
		})
	}
}

func TestConditionReplacementFormSkipsLabelFields(t *testing.T) {
	s := policySnapshot()
	p, err := newPolicyPlan("update", s.Nodes["condition"], s)
	if err != nil {
		t.Fatal(err)
	}
	e := &Editor{plan: p, form: p.Form()}
	_ = e.Init()
	for _, key := range []tea.KeyMsg{
		{Type: tea.KeyDown}, {Type: tea.KeyEnter},
		{Type: tea.KeyRunes, Runes: []rune(".group")}, {Type: tea.KeyEnter},
		{Type: tea.KeyEnter},
		{Type: tea.KeyRunes, Runes: []rune("admin")}, {Type: tea.KeyEnter},
	} {
		drainForm(e, e.Update(key))
	}
	if !e.confirming || !strings.Contains(e.View(), "Replace ALL conditions") || !strings.Contains(e.View(), ".group") {
		t.Fatalf("replacement did not reach preview: %q", e.View())
	}
	if e.Ready() {
		t.Fatal("preview is not approval")
	}
}

func TestSeparatePreviewAndUncoloredConfirmationControls(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	e, _ := newFakeEditor()
	_ = e.Init()
	if e.PreviewText() != "" || strings.Contains(e.Controls(), "Selected:") {
		t.Fatal("initial form exposed confirmation state")
	}
	drainForm(e, e.Update(huh.NextField()))
	if e.PreviewText() != "impact: three mappings" {
		t.Fatalf("preview: %q", e.PreviewText())
	}
	controls := e.Controls()
	if strings.Contains(controls, "impact: three mappings") || !strings.Contains(controls, "Selected: Cancel") {
		t.Fatalf("default controls: %q", controls)
	}
	if !strings.Contains(e.View(), "impact: three mappings") || strings.Contains(e.View(), "Selected:") {
		t.Fatal("legacy View changed")
	}
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyRight}))
	if !strings.Contains(e.Controls(), "Selected: Apply") {
		t.Fatalf("selection not updated: %q", e.Controls())
	}
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyLeft}))
	if !strings.Contains(e.Controls(), "Selected: Cancel") {
		t.Fatal("cancel selection not restored")
	}
	e.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if e.PreviewText() != "" || e.Controls() != "Cancelled" {
		t.Fatal("cancelled editor still exposes active controls")
	}
}

func TestMappingFormNamespaceFirstAndScopedUpdateOptions(t *testing.T) {
	s := scopedPolicySnapshot()
	s.Nodes["value"].FQN = "https://namespace.example/attr/role/value/test"
	create, err := newPolicyPlan("create:mapping", nil, s)
	if err != nil {
		t.Fatal(err)
	}
	e := &Editor{plan: create, form: create.Form()}
	_ = e.Init()
	view := e.View()
	if !strings.Contains(view, "Namespace") {
		t.Fatalf("namespace not shown on first form: %q", view)
	}
	if a, b := strings.Index(view, "Namespace"), strings.Index(view, "Attribute value"); b >= 0 && a > b {
		t.Fatalf("namespace is not first: %q", view)
	}

	for _, tc := range []struct {
		name      string
		down      int
		good, bad string
	}{
		{"condition", 1, "condition (condition-id)", "condition-other"},
		{"actions", 2, "action (action-id)", "action-other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newPolicyPlan("update", s.Nodes["mapping"], s)
			if err != nil {
				t.Fatal(err)
			}
			editor := &Editor{plan: p, form: p.Form()}
			_ = editor.Init()
			for range tc.down {
				drainForm(editor, editor.Update(tea.KeyMsg{Type: tea.KeyDown}))
			}
			drainForm(editor, editor.Update(tea.KeyMsg{Type: tea.KeyEnter}))
			displayed := editor.View()
			if !strings.Contains(displayed, tc.good) || strings.Contains(displayed, tc.bad) {
				t.Fatalf("unscoped options: %q", displayed)
			}
		})
	}
}
