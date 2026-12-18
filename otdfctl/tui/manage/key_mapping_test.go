package manage

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

func mappingInventory() *console.Snapshot {
	s := policySnapshot()
	s.Nodes["kas"] = &console.Node{Kind: "kas", ID: "server-id", Ref: "kas"}
	s.Nodes["key"].Label = "same"
	s.Nodes["other"] = &console.Node{Kind: "key", ID: "z-key-id", Label: "same", Ref: "other", Parent: "kas", Status: "active", KASURI: "https://user:secret@kas.example/secret?secret"}
	return s
}

func TestKeyMappingTargets(t *testing.T) {
	for _, kind := range []string{"namespace", "attribute", "value"} {
		t.Run(kind, func(t *testing.T) {
			s := policySnapshot()
			raw, err := newKeyMappingPlan(s.Nodes[kind], s)
			if err != nil {
				t.Fatal(err)
			}
			p := raw.(*keyMappingPlan)
			f := &fakePolicy{}
			if p.apply(context.Background(), f) == nil || f.call != "" {
				t.Fatal("unreviewed write")
			}
			preview, err := p.Preview()
			if err != nil || !strings.Contains(preview, kind+"-id") || !strings.Contains(preview, "key-id") {
				t.Fatal(preview, err)
			}
			if err = p.apply(context.Background(), f); err != nil || f.call != "assign:"+kind+":"+kind+"-id:key-id" {
				t.Fatal(err, f.call)
			}
		})
	}
}

func TestKeyMappingPicker(t *testing.T) {
	for _, ref := range []string{"kas", "other"} {
		s := mappingInventory()
		s.Nodes["other"].Links = []string{"namespace", "attribute"}
		s.Nodes["value"].Links = []string{"key"}
		raw, err := newKeyMappingPlan(s.Nodes[ref], s)
		if err != nil {
			t.Fatal(err)
		}
		p := raw.(*keyMappingPlan)
		e := &Editor{plan: p, form: p.Form()}
		e.resize(tea.WindowSizeMsg{Width: 68, Height: 20})
		drainForm(e, e.Init())
		view := e.View()
		if p.key != "other" || p.target != "value" || strings.Contains(view, "secret") || !strings.Contains(view, "same · kas.example") || strings.Contains(view, "z-key-id") || strings.Contains(view, "namespace: ") {
			t.Fatal(p.key, p.target, view)
		}
		preview, err := p.Preview()
		if err != nil || strings.Contains(preview, "secret") || !strings.Contains(preview, "kas.example") {
			t.Fatal(preview, err)
		}
		drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyUp}))
		if p.key != "key" || p.target != "attribute" || strings.Contains(e.View(), "value: ") {
			t.Fatal(p.key, p.target, e.View())
		}
		drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyEnter}))
		drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyDown}))
		if p.target != "namespace" || !strings.Contains(e.View(), "> namespace: namespace") {
			t.Fatal(p.target, e.View())
		}
		drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyEnter}))
		if !strings.Contains(e.PreviewText(), "(key-id)") || !strings.Contains(e.PreviewText(), "namespace: namespace (namespace-id)") || e.Ready() {
			t.Fatal(e.View())
		}
		f := &fakePolicy{}
		if err = p.apply(context.Background(), f); err != nil || f.call != "assign:namespace:namespace-id:key-id" {
			t.Fatal(f.call, err)
		}
	}
}

func TestKeyMappingFailsClosed(t *testing.T) {
	for _, change := range []func(*keyMappingPlan, *console.Snapshot){
		func(p *keyMappingPlan, _ *console.Snapshot) { p.key = "other" },
		func(p *keyMappingPlan, _ *console.Snapshot) { p.target = "namespace" },
		func(_ *keyMappingPlan, s *console.Snapshot) { s.Nodes["key"].Status = "rotated" },
		func(_ *keyMappingPlan, s *console.Snapshot) { s.Nodes["value"].ID = "changed" },
		func(_ *keyMappingPlan, s *console.Snapshot) { s.Nodes["key"].Links = []string{"value"} },
		func(_ *keyMappingPlan, s *console.Snapshot) { s.Nodes["value"].Links = []string{"key"} },
		func(_ *keyMappingPlan, s *console.Snapshot) { s.Warnings = []string{"partial"} },
	} {
		s := mappingInventory()
		raw, err := newKeyMappingPlan(s.Nodes["value"], s)
		if err != nil {
			t.Fatal(err)
		}
		p := raw.(*keyMappingPlan)
		if _, err = p.Preview(); err != nil {
			t.Fatal(err)
		}
		change(p, s)
		f := &fakePolicy{}
		if p.apply(context.Background(), f) == nil || f.call != "" {
			t.Fatal("changed write", f.call)
		}
	}
	s := mappingInventory()
	s.Nodes["other"].Status = "rotated"
	s.Nodes["key"].Links = []string{"namespace", "attribute", "value"}
	if _, err := newKeyMappingPlan(nil, s); err == nil {
		t.Fatal("no valid assignments")
	}
}

func TestPolicyParentContext(t *testing.T) {
	s := scopedPolicySnapshot()
	s.Nodes["attr2"] = &console.Node{Kind: "attribute", ID: "a2", Ref: "attr2", Label: "zzz", Parent: "other-namespace", NamespaceID: "other-namespace-id"}
	s.Nodes["value-other"].Parent = "attr2"
	for _, tc := range []struct{ op, ref, want string }{
		{"create:attribute", "value-other", "other-namespace"},
		{"create:attribute", "attr2", "other-namespace"},
		{"create:value", "value-other", "attr2"},
		{"create:value", "other-namespace", "attr2"},
	} {
		p, err := newPolicyPlan(tc.op, s.Nodes[tc.ref], s)
		if err != nil || p.parent != tc.want {
			t.Fatal(tc, err, p)
		}
	}
	for _, ref := range []string{"value-other", "attr2", "other-namespace", "condition-other", "action-other"} {
		p, err := newPolicyPlan("create:mapping", s.Nodes[ref], s)
		if err != nil || p.namespace != "other-namespace" || p.value != "value-other" || p.condition != "condition-other" || p.action != "action-other" {
			t.Fatal(ref, err, p)
		}
	}
	delete(s.Nodes, "action-other")
	p, err := newPolicyPlan("create:mapping", s.Nodes["value-other"], s)
	if err != nil || p.namespace != "" || p.value != "value-other" || p.condition != "condition-global" || p.action != "action-global" {
		t.Fatal(err, p)
	}
}

func TestKeyMappingCompactOptions(t *testing.T) {
	s := mappingInventory()
	k, v := s.Nodes["other"], s.Nodes["value"]
	k.ID = "11111111-2222-3333-4444-555566667777"
	k.KID = "default-2026-very-long-key-identifier"
	k.KASURI = "https://user:secret@very-long-hostname.kas.example:8443/secret?secret#secret"
	v.ID = "11111111-2222-3333-4444-555588889999"
	v.FQN = "https://example.com/attr/very-long-attribute-name/value/very-long-value-name"
	s.Nodes["attribute"].FQN = "https://example.com/attr/cards"
	k2, v2 := *k, *v
	k2.Ref, k2.ID = "dup-key", "11111111-2222-3333-4444-555500001111"
	v2.Ref, v2.ID = "dup-value", "11111111-2222-3333-4444-555522223333"
	s.Nodes[k2.Ref], s.Nodes[v2.Ref] = &k2, &v2
	e, err := New("create:key-mapping", s.Nodes["dup-key"], s)
	if err != nil {
		t.Fatal(err)
	}
	e.resize(tea.WindowSizeMsg{Width: 68, Height: 20})
	drainForm(e, e.Init())
	view := e.View()
	for _, want := range []string{mappingKeyLabel(k) + " (…00001111)", mappingKeyLabel(k) + " (…66667777)", "attribute: example.com / cards", mappingTargetLabel(v) + " (…22223333)"} {
		if !strings.Contains(view, want) {
			t.Fatal(want, view)
		}
	}
	if strings.Contains(view, "11111111-") || strings.Contains(view, "secret") {
		t.Fatal(view)
	}
	for _, key := range []tea.KeyType{tea.KeyEnter, tea.KeyDown, tea.KeyDown, tea.KeyEnter} {
		drainForm(e, e.Update(tea.KeyMsg{Type: key}))
	}
	preview := e.PreviewText()
	for _, want := range []string{k2.ID, k2.KID, "very-long-hostname.kas.example:8443", v2.ID, v2.FQN} {
		if !strings.Contains(preview, want) || strings.Contains(preview, "secret") {
			t.Fatal(want, preview)
		}
	}
}

func TestKeyMappingRejectsUnavailableContext(t *testing.T) {
	for _, tc := range []struct {
		name, ref string
		change    func(*console.Node)
	}{
		{"rotated key", "other", func(n *console.Node) { n.Status = "rotated" }},
		{"fully linked key", "other", func(n *console.Node) { n.Links = []string{"namespace", "attribute", "value"} }},
		{"empty KAS", "kas", func(n *console.Node) { n.Parent = "different" }},
		{"KAS with only rotated keys", "kas", func(n *console.Node) { n.Status = "rotated" }},
		{"KAS with no unlinked targets", "kas", func(n *console.Node) { n.Links = []string{"namespace", "attribute", "value"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mappingInventory()
			tc.change(s.Nodes["other"])
			if _, err := newKeyMappingPlan(s.Nodes[tc.ref], s); err == nil {
				t.Fatal("silently selected unrelated key")
			}
			if _, err := newKeyMappingPlan(nil, s); err != nil {
				t.Fatal("unrelated key should still be available", err)
			}
		})
	}
}

func TestPolicyUnsafeFQNs(t *testing.T) {
	for _, fqn := range []string{"https://secret:password@example.org/attr/secret/value/test", "https://example.org/attr/role/value/test?secret", "https://example.org/attr/role/value/test#secret", "invalid-secret"} {
		s := policySnapshot()
		v := s.Nodes["value"]
		v.Label = "safe-name"
		v.FQN = fqn
		if got := inventoryLabel(v); got != "safe-name" {
			t.Fatalf("unsafe picker label: %q", got)
		}
		s.Nodes["mapping"].Links = []string{v.Ref}
		for _, operation := range []string{"create:key-mapping", "create:mapping", "delete"} {
			target := v
			if operation == "delete" {
				target = s.Nodes["mapping"]
			}
			e, err := New(operation, target, s)
			if err != nil {
				t.Fatal(err)
			}
			if operation == "delete" {
				e.plan.(*policyPlan).deleteID = target.ID
			}
			preview, err := e.plan.Preview()
			if err != nil || !strings.Contains(preview, "safe-name") || strings.Contains(preview, "secret") || strings.Contains(e.View(), "secret") {
				t.Fatal(operation, err, preview, e.View())
			}
		}
	}
}
