// Package manage provides confirmed policy changes for the console.
package manage

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

var errInvalid = errors.New("invalid or unavailable operation")
var errUnconfirmed = errors.New("operation was not confirmed")
var errFailed = errors.New("operation failed; refresh and try again")

type plan interface {
	Form() *huh.Form
	Preview() (string, error)
	Apply(context.Context, *handlers.Handler) error
}

// Editor manages a form followed by a separate, default-negative confirmation.
type Editor struct {
	plan        plan
	form        *huh.Form
	size        tea.WindowSizeMsg
	expectedKID string
	typedKID    string
	confirmed   bool
	ready       bool
	used        bool
	cancelled   bool
	confirming  bool
	preview     string
	message     string
}

// New constructs an editor without performing any writes.
func New(operation string, target *console.Node, s *console.Snapshot) (*Editor, error) {
	if s == nil || len(s.Warnings) != 0 {
		return nil, errInvalid
	}
	var p plan
	var err error
	switch operation {
	case "create:kas", "create:provider", "create:action":
		p, err = newRegistryPlan(operation, target, s)
	case "create:key-mapping":
		p, err = newKeyMappingPlan(target, s)
	case "create:key", "rotate":
		p, err = newKeyPlan(operation, target, s)
	default:
		p, err = newPolicyPlan(operation, target, s)
	}
	if err != nil {
		return nil, errInvalid
	}
	e := &Editor{plan: p, form: p.Form()}
	if e.form == nil {
		return nil, errInvalid
	}
	return e, nil
}

func (e *Editor) Init() tea.Cmd { return e.form.Init() }

// Update forwards input to the current form. Escape always invalidates confirmation.
func (e *Editor) Update(msg tea.Msg) tea.Cmd {
	if e.cancelled || e.used {
		return nil
	}
	// The textinput Ctrl+V command reads the host clipboard asynchronously;
	// its reply can arrive after focus leaves a masked field. Terminal paste
	// arrives synchronously as KeyRunes and stays bound to the current field.
	if k, ok := msg.(tea.KeyMsg); ok && k.Type == tea.KeyCtrlV {
		return nil
	}
	if k, ok := msg.(tea.KeyMsg); ok && k.Type == tea.KeyEsc {
		e.cancelled = true
		e.confirmed = false
		return nil
	}
	if e.ready {
		return nil
	}
	if size, ok := msg.(tea.WindowSizeMsg); ok {
		e.resize(size)
	}
	_, cmd := e.form.Update(msg)
	if e.form.State == huh.StateAborted {
		e.cancelled = true
		return nil
	}
	if e.form.State != huh.StateCompleted {
		return cmd
	}
	if e.confirming {
		e.ready = e.hasApproval()
		if !e.ready {
			e.cancelled = true
		}
		return nil
	}
	preview, err := e.plan.Preview()
	if err != nil {
		e.message = "Unable to prepare this operation. Cancel and try again."
		e.cancelled = true
		return nil
	}
	e.preview = preview
	e.confirming = true
	fields := []huh.Field{}
	if p, ok := e.plan.(*keyPlan); ok {
		prompt := "Type the current KID exactly to rotate"
		e.expectedKID = p.target.KID
		if p.operation == "create:key" {
			prompt = "Type the new KID exactly to create"
			// Use the KID captured by the successful preview, not the editable input.
			e.expectedKID = p.approved.kid
		}
		fields = append(fields, huh.NewInput().Title(prompt).Value(&e.typedKID).Validate(func(value string) error {
			if value != e.expectedKID {
				return errors.New("KID does not match")
			}
			return nil
		}))
	}
	fields = append(fields, huh.NewConfirm().Title("Apply this change?").Affirmative("Apply").Negative("Cancel").Value(&e.confirmed))
	e.form = huh.NewForm(huh.NewGroup(fields...))
	e.resize(e.size)
	return e.form.Init()
}

func (e *Editor) resize(size tea.WindowSizeMsg) {
	if size.Width > 0 {
		e.size.Width = size.Width
		e.form.WithWidth(size.Width)
	}
	if size.Height > 0 {
		// Match dialog.editorSize even when confirmation starts without a resize.
		if e.confirming {
			size.Height = max(10, size.Height)
		}
		e.size.Height = size.Height
		e.form.WithHeight(size.Height)
	}
}

func (e *Editor) View() string {
	if e.message != "" {
		return e.message
	}
	if e.cancelled {
		return "Cancelled"
	}
	if e.confirming {
		return e.preview + "\n\n" + e.form.View()
	}
	return e.form.View()
}

// PreviewText exposes only the review text to layouts with a separate preview pane.
func (e *Editor) PreviewText() string {
	if !e.confirming || e.cancelled || e.message != "" {
		return ""
	}
	return e.preview
}

// Controls exposes the form without its preview and identifies the selected action without color.
func (e *Editor) Controls() string {
	if e.message != "" {
		return e.message
	}
	if e.cancelled {
		return "Cancelled"
	}
	if !e.confirming {
		return e.form.View()
	}
	selected := "Cancel"
	if e.confirmed {
		selected = "Apply"
	}
	return e.form.View() + "\nSelected: " + selected
}

// Ready reports whether the user explicitly approved the exact operation.
func (e *Editor) Ready() bool { return e.ready && !e.cancelled && !e.used }

func (e *Editor) hasApproval() bool {
	return e.confirmed && (e.expectedKID == "" || e.typedKID == e.expectedKID)
}

// Apply is one-shot and never exposes backend errors to the terminal.
func (e *Editor) Apply(ctx context.Context, h *handlers.Handler) error {
	if !e.Ready() || !e.hasApproval() {
		return errUnconfirmed
	}
	e.used = true
	e.ready = false
	if h == nil {
		return errFailed
	}
	if err := e.plan.Apply(ctx, h); err != nil {
		return errFailed
	}
	return nil
}

func clean(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
		return false
	}
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}
