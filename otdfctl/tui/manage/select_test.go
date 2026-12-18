package manage

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

func TestInventoryMappingDefaultAndPreview(t *testing.T) {
	s := policySnapshot()
	delete(s.Nodes, "value")
	for i := range 20 {
		name := fmt.Sprintf("account%02d", i)
		s.Nodes[name] = &console.Node{Ref: name, Kind: "value", Label: name, ID: fmt.Sprintf("12345678-0000-0000-0000-%012d", i), FQN: "https://example.org/attr/user/value/" + name}
	}
	target := &console.Node{Ref: "opaque", Kind: "value", Label: "jack", ID: "12345678-0000-0000-0000-111122223333", FQN: "https://example.org/attr/user/value/jack"}
	s.Nodes[target.Ref] = target
	c := s.Nodes["condition"]
	c.NamespaceID = ""
	c.ID = "deadbeef-1234-5678-abcd-123456789abc"
	c.Label = "global / " + c.ID
	s.Nodes["action"].NamespaceID = ""
	p, err := newPolicyPlan("create:mapping", target, s)
	if err != nil {
		t.Fatal(err)
	}
	p.form.WithWidth(70).WithHeight(22).Init()
	view := ansi.Strip(p.form.View())
	if p.value != target.Ref || !strings.Contains(view, "example.org / user / jack") || strings.Count(view, "example.org") > 3 || !strings.Contains(view, "global / deadbeef") || strings.Contains(view, c.ID) || strings.Contains(view, target.ID) {
		t.Fatalf("wrong mapping selection %q:\n%s", p.value, view)
	}
	preview, err := p.Preview()
	if err != nil || !strings.Contains(preview, target.ID) || !strings.Contains(preview, c.ID) {
		t.Fatalf("incomplete preview %q: %v", preview, err)
	}
}

func TestInventoryNamespaceScrollAndFilter(t *testing.T) {
	s := policySnapshot()
	for i := range 30 {
		ref := fmt.Sprintf("ref-%02d", i)
		s.Nodes[ref] = &console.Node{Ref: ref, Kind: "namespace", Label: fmt.Sprintf("team%02d.example", i), ID: "id-" + ref}
	}
	p, err := newPolicyPlan("create:condition", s.Nodes["ref-22"], s)
	if err != nil {
		t.Fatal(err)
	}
	p.form.WithWidth(70).WithHeight(20).Init()
	view := ansi.Strip(p.form.View())
	if !strings.Contains(view, "team22.example") || strings.Count(view, ".example") > 3 {
		t.Fatal(view)
	}
	for range 5 {
		p.form.Update(tea.KeyMsg{Type: tea.KeyDown})
	}
	if p.namespace != "ref-27" || !strings.Contains(p.form.View(), "team27.example") {
		t.Fatal(p.namespace, p.form.View())
	}
	for _, r := range "/team04" {
		p.form.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	p.form.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if p.namespace != "ref-04" || !strings.Contains(p.form.View(), "team04.example") {
		t.Fatal(p.namespace, p.form.View())
	}
}

func TestInventoryDuplicateLabels(t *testing.T) {
	nodes := []*console.Node{
		{Ref: "first", Label: "read", ID: "12345678-1111-0000-0000-123456789abc"},
		{Ref: "second", Label: "read", ID: "12345678-2222-0000-0000-123456789abc"},
		{Ref: "third", Label: "read (…56789abc)", ID: "other"},
	}
	dest := "first"
	field := inventorySelect("Action", nodes, &dest, false)
	field.WithWidth(70)
	lines := strings.Split(strings.TrimSpace(ansi.Strip(field.View())), "\n")
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		_, tail, ok := strings.Cut(strings.TrimSpace(line), "read")
		if !ok || seen[tail] {
			t.Fatal(lines)
		}
		seen[tail] = true
	}
	if len(seen) != 3 || dest != "first" {
		t.Fatal(lines, dest)
	}
}
