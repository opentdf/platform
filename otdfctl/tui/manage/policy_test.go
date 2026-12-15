package manage

import (
	"context"
	"fmt"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type fakePolicy struct {
	deletePolicyHandler
	call      string
	metadata  *common.MetadataMutable
	behavior  common.MetadataUpdateEnum
	sets      []*policy.SubjectSet
	actions   []*policy.Action
	condition string
}

func (f *fakePolicy) CreateNamespace(_ context.Context, n string, _ *common.MetadataMutable) (*policy.Namespace, error) {
	f.call = "namespace:" + n
	return nil, nil
}
func (f *fakePolicy) CreateAttribute(_ context.Context, n, r, ns string, v []string, m *common.MetadataMutable, b *wrapperspb.BoolValue) (*policy.Attribute, error) {
	f.call = fmt.Sprint("attribute:", ns, ":", n, ":", r)
	if len(v) != 0 || m != nil || b != nil {
		panic("unexpected create defaults")
	}
	return nil, nil
}
func (f *fakePolicy) CreateAttributeValue(_ context.Context, id, v string, _ *common.MetadataMutable) (*policy.Value, error) {
	f.call = "value:" + id + ":" + v
	return nil, nil
}
func (f *fakePolicy) CreateSubjectConditionSet(_ context.Context, sets []*policy.SubjectSet, _ *common.MetadataMutable, ns string) (*policy.SubjectConditionSet, error) {
	f.call = "condition:" + ns
	f.sets = sets
	return nil, nil
}
func (f *fakePolicy) CreateNewSubjectMapping(_ context.Context, v string, a []*policy.Action, c string, newSet *subjectmapping.SubjectConditionSetCreate, _ *common.MetadataMutable, ns string) (*policy.SubjectMapping, error) {
	f.call = "mapping:" + v + ":" + ns
	f.actions = a
	f.condition = c
	if newSet != nil {
		panic("unexpected condition replacement")
	}
	return nil, nil
}
func (f *fakePolicy) recordUpdate(k, id string, m *common.MetadataMutable, b common.MetadataUpdateEnum) {
	f.call = k + ":" + id
	f.metadata = m
	f.behavior = b
}
func (f *fakePolicy) UpdateNamespace(_ context.Context, id string, m *common.MetadataMutable, b common.MetadataUpdateEnum) (*policy.Namespace, error) {
	f.recordUpdate("namespace", id, m, b)
	return nil, nil
}
func (f *fakePolicy) UpdateAttribute(_ context.Context, id string, m *common.MetadataMutable, b common.MetadataUpdateEnum) (*policy.Attribute, error) {
	f.recordUpdate("attribute", id, m, b)
	return nil, nil
}
func (f *fakePolicy) UpdateAttributeValue(_ context.Context, id string, m *common.MetadataMutable, b common.MetadataUpdateEnum) (*policy.Value, error) {
	f.recordUpdate("value", id, m, b)
	return nil, nil
}
func (f *fakePolicy) UpdateSubjectMapping(_ context.Context, id, c string, a []*policy.Action, m *common.MetadataMutable, b common.MetadataUpdateEnum) (*policy.SubjectMapping, error) {
	f.recordUpdate("mapping", id, m, b)
	f.actions = a
	f.condition = c
	return nil, nil
}
func (f *fakePolicy) UpdateSubjectConditionSet(_ context.Context, id string, sets []*policy.SubjectSet, m *common.MetadataMutable, b common.MetadataUpdateEnum) (*policy.SubjectConditionSet, error) {
	f.recordUpdate("condition", id, m, b)
	f.sets = sets
	return nil, nil
}
func (f *fakePolicy) AssignKeyToAttributeNamespace(_ context.Context, id, k string) (*namespaces.NamespaceKey, error) {
	f.call = "assign:namespace:" + id + ":" + k
	return nil, nil
}
func (f *fakePolicy) RemoveKeyFromAttributeNamespace(_ context.Context, id, k string) error {
	f.call = "remove:namespace:" + id + ":" + k
	return nil
}
func (f *fakePolicy) AssignKeyToAttribute(_ context.Context, id, k string) (*attributes.AttributeKey, error) {
	f.call = "assign:attribute:" + id + ":" + k
	return nil, nil
}
func (f *fakePolicy) RemoveKeyFromAttribute(_ context.Context, id, k string) error {
	f.call = "remove:attribute:" + id + ":" + k
	return nil
}
func (f *fakePolicy) AssignKeyToAttributeValue(_ context.Context, id, k string) (*attributes.ValueKey, error) {
	f.call = "assign:value:" + id + ":" + k
	return nil, nil
}
func (f *fakePolicy) RemoveKeyFromAttributeValue(_ context.Context, id, k string) error {
	f.call = "remove:value:" + id + ":" + k
	return nil
}

func policySnapshot() *console.Snapshot {
	s := &console.Snapshot{Nodes: map[string]*console.Node{}}
	for _, k := range []string{"namespace", "attribute", "value", "mapping", "condition", "action", "key"} {
		s.Nodes[k] = &console.Node{Ref: k, Kind: k, ID: k + "-id", Label: k, Status: "active"}
	}
	for _, kind := range []string{"value", "mapping", "condition", "action"} {
		s.Nodes[kind].NamespaceID = "namespace-id"
	}
	return s
}
func TestPolicyCreateMutations(t *testing.T) {
	s := policySnapshot()
	for _, tc := range []struct {
		op, expected string
		set          func(*policyPlan)
	}{
		{"create:namespace", "namespace:example.test", func(p *policyPlan) { p.name = "example.test" }},
		{"create:attribute", "attribute:namespace-id:role:ALL_OF", func(p *policyPlan) { p.parent = "namespace"; p.name = "role" }},
		{"create:value", "value:attribute-id:analyst", func(p *policyPlan) { p.parent = "attribute"; p.name = "analyst" }},
		{"create:condition", "condition:namespace-id", func(p *policyPlan) { p.namespace = "namespace"; p.selector = ".email"; p.values = "alice, bob" }},
		{"create:mapping", "mapping:value-id:namespace-id", func(p *policyPlan) {
			p.namespace = "namespace"
			p.value = "value"
			p.condition = "condition"
			p.action = "action"
		}},
	} {
		t.Run(tc.op, func(t *testing.T) {
			p, err := newPolicyPlan(tc.op, nil, s)
			if err != nil {
				t.Fatal(err)
			}
			tc.set(p)
			if _, err = p.Preview(); err != nil {
				t.Fatal(err)
			}
			f := &fakePolicy{}
			if err = p.apply(context.Background(), f); err != nil {
				t.Fatal(err)
			}
			if f.call != tc.expected {
				t.Fatalf("got %q want %q", f.call, tc.expected)
			}
			if tc.op == "create:condition" {
				c := f.sets[0].GetConditionGroups()[0].GetConditions()[0]
				if c.GetSubjectExternalSelectorValue() != ".email" || len(c.GetSubjectExternalValues()) != 2 || c.GetSubjectExternalValues()[1] != "bob" || c.GetOperator() != policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN {
					t.Fatal(c)
				}
			}
			if tc.op == "create:mapping" && (f.condition != "condition-id" || len(f.actions) != 1 || f.actions[0].GetId() != "action-id") {
				t.Fatalf("bad mapping %+v", f)
			}
		})
	}
}
func TestMetadataUpdatesPreserveOtherFields(t *testing.T) {
	s := policySnapshot()
	for _, kind := range []string{"namespace", "attribute", "value", "mapping", "condition"} {
		t.Run(kind, func(t *testing.T) {
			p, err := newPolicyPlan("update", s.Nodes[kind], s)
			if err != nil {
				t.Fatal(err)
			}
			p.labelKey = "owner"
			p.labelValue = "team"
			if _, err = p.Preview(); err != nil {
				t.Fatal(err)
			}
			f := &fakePolicy{}
			if err = p.apply(context.Background(), f); err != nil {
				t.Fatal(err)
			}
			if f.call != kind+":"+kind+"-id" || f.behavior != common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_EXTEND || f.metadata.GetLabels()["owner"] != "team" {
				t.Fatalf("bad update %+v", f)
			}
			if f.sets != nil || f.actions != nil || f.condition != "" {
				t.Fatal("metadata-only update replaced policy")
			}
		})
	}
}
func TestKeyAssignmentsAndRemovals(t *testing.T) {
	for _, kind := range []string{"namespace", "attribute", "value"} {
		for _, op := range []string{"assign", "remove"} {
			t.Run(kind+":"+op, func(t *testing.T) {
				s := policySnapshot()
				target := s.Nodes[kind]
				if op == "remove" {
					target.Links = []string{"key"}
				}
				p, err := newPolicyPlan(op, target, s)
				if err != nil {
					t.Fatal(err)
				}
				p.key = "key"
				if _, err = p.Preview(); err != nil {
					t.Fatal(err)
				}
				f := &fakePolicy{}
				if err = p.apply(context.Background(), f); err != nil {
					t.Fatal(err)
				}
				if want := op + ":" + kind + ":" + kind + "-id:key-id"; f.call != want {
					t.Fatalf("got %q want %q", f.call, want)
				}
				if op == "assign" {
					s.Nodes["key"].Status = "rotated"
				} else {
					target.Links = nil
				}
				if err = p.apply(context.Background(), f); err == nil {
					t.Fatal("invalid key assignment was allowed")
				}
			})
		}
	}
}
func TestPolicyValidationFailsClosed(t *testing.T) {
	s := policySnapshot()
	p, err := newPolicyPlan("create:condition", nil, s)
	if err != nil {
		t.Fatal(err)
	}
	p.namespace = "namespace"
	p.selector = ".group"
	p.values = "one, ,two"
	f := &fakePolicy{}
	if err = p.apply(context.Background(), f); err == nil || f.call != "" {
		t.Fatal("invalid condition must not write")
	}
	p.values = "one"
	s.Warnings = []string{"incomplete"}
	if err = p.apply(context.Background(), f); err == nil {
		t.Fatal("incomplete inventory must block writes")
	}
	if _, err = New("create:namespace", nil, s); err == nil {
		t.Fatal("incomplete inventory accepted")
	}
	s.Warnings = nil
	foreign := &console.Node{Ref: "value", Kind: "value", ID: "other"}
	if _, err = newPolicyPlan("update", foreign, s); err == nil {
		t.Fatal("foreign target accepted")
	}
}

func TestExplicitMappingAndConditionUpdates(t *testing.T) {
	s := policySnapshot()
	s.Nodes["condition"].Links = []string{"mapping"}
	for _, tc := range []struct {
		name, kind, change string
		setup              func(*policyPlan)
		check              func(*testing.T, *fakePolicy)
	}{
		{"replace conditions", "condition", "sets", func(p *policyPlan) { p.selector = ".group"; p.values = "admin" }, func(t *testing.T, f *fakePolicy) {
			if f.sets == nil || f.metadata != nil || f.sets[0].GetConditionGroups()[0].GetConditions()[0].GetSubjectExternalValues()[0] != "admin" {
				t.Fatalf("bad condition update %+v", f)
			}
		}},
		{"change mapping condition", "mapping", "condition", func(p *policyPlan) { p.condition = "condition" }, func(t *testing.T, f *fakePolicy) {
			if f.condition != "condition-id" || f.actions != nil || f.metadata != nil {
				t.Fatalf("bad mapping update %+v", f)
			}
		}},
		{"replace mapping actions", "mapping", "actions", func(p *policyPlan) { p.actionRefs = []string{"action"} }, func(t *testing.T, f *fakePolicy) {
			if f.condition != "" || f.metadata != nil || len(f.actions) != 1 || f.actions[0].GetId() != "action-id" {
				t.Fatalf("bad action update %+v", f)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newPolicyPlan("update", s.Nodes[tc.kind], s)
			if err != nil {
				t.Fatal(err)
			}
			p.change = tc.change
			tc.setup(p)
			preview, err := p.Preview()
			if err != nil || preview == "" {
				t.Fatalf("preview %q: %v", preview, err)
			}
			f := &fakePolicy{}
			if err = p.apply(context.Background(), f); err != nil {
				t.Fatal(err)
			}
			tc.check(t, f)
		})
	}
	p, err := newPolicyPlan("update", s.Nodes["mapping"], s)
	if err != nil {
		t.Fatal(err)
	}
	p.change = "actions"
	f := &fakePolicy{}
	if err = p.apply(context.Background(), f); err == nil || f.call != "" {
		t.Fatal("empty action replacement must not write")
	}
}

func TestGlobalMappingCreation(t *testing.T) {
	s := policySnapshot()
	s.Nodes["condition"].NamespaceID = ""
	s.Nodes["action"].NamespaceID = ""
	p, err := newPolicyPlan("create:mapping", nil, s)
	if err != nil {
		t.Fatal(err)
	}
	p.value = "value"
	p.condition = "condition"
	p.action = "action"
	p.namespace = ""
	if _, err = p.Preview(); err != nil {
		t.Fatal(err)
	}
	f := &fakePolicy{}
	if err = p.apply(context.Background(), f); err != nil || f.call != "mapping:value-id:" {
		t.Fatalf("global mapping: %s %v", f.call, err)
	}
}

func scopedPolicySnapshot() *console.Snapshot {
	s := policySnapshot()
	s.Nodes["other-namespace"] = &console.Node{Ref: "other-namespace", Kind: "namespace", ID: "other-namespace-id", Label: "other"}
	for _, kind := range []string{"value", "condition", "action"} {
		other := kind + "-other"
		s.Nodes[other] = &console.Node{Ref: other, Kind: kind, ID: other + "-id", Label: other, NamespaceID: "other-namespace-id"}
		if kind != "value" {
			global := kind + "-global"
			s.Nodes[global] = &console.Node{Ref: global, Kind: kind, ID: global + "-id", Label: global}
		}
	}
	return s
}

func TestMappingCreationNamespaceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, namespace, value, condition, action string
		allowed                                   bool
	}{
		{"namespaced match", "namespace", "value", "condition", "action", true},
		{"wrong value namespace", "namespace", "value-other", "condition", "action", false},
		{"wrong condition namespace", "namespace", "value", "condition-other", "action", false},
		{"global condition is not namespaced", "namespace", "value", "condition-global", "action", false},
		{"wrong action namespace", "namespace", "value", "condition", "action-other", false},
		{"global action is not namespaced", "namespace", "value", "condition", "action-global", false},
		{"global mapping uses any value namespace", "", "value-other", "condition-global", "action-global", true},
		{"global mapping rejects scoped condition", "", "value", "condition", "action-global", false},
		{"global mapping rejects scoped action", "", "value", "condition-global", "action", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newPolicyPlan("create:mapping", nil, scopedPolicySnapshot())
			if err != nil {
				t.Fatal(err)
			}
			p.namespace, p.value, p.condition, p.action = tc.namespace, tc.value, tc.condition, tc.action
			_, previewErr := p.Preview()
			f := &fakePolicy{}
			applyErr := p.apply(context.Background(), f)
			if tc.allowed {
				if previewErr != nil || applyErr != nil || f.call == "" {
					t.Fatalf("valid scope rejected: preview=%v apply=%v", previewErr, applyErr)
				}
			} else if previewErr == nil || applyErr == nil || f.call != "" {
				t.Fatalf("scope mismatch allowed: preview=%v apply=%v call=%q", previewErr, applyErr, f.call)
			}
		})
	}
}

func TestMappingUpdateNamespaceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, targetNamespace, change, condition string
		actions                                  []string
		allowed                                  bool
	}{
		{"condition match", "namespace-id", "condition", "condition", nil, true},
		{"condition mismatch", "namespace-id", "condition", "condition-other", nil, false},
		{"global condition mismatch", "namespace-id", "condition", "condition-global", nil, false},
		{"action match", "namespace-id", "actions", "", []string{"action"}, true},
		{"mixed actions rejected", "namespace-id", "actions", "", []string{"action", "action-other"}, false},
		{"global action rejected", "namespace-id", "actions", "", []string{"action-global"}, false},
		{"global mapping global condition", "", "condition", "condition-global", nil, true},
		{"global mapping scoped condition rejected", "", "condition", "condition", nil, false},
		{"global mapping global action", "", "actions", "", []string{"action-global"}, true},
		{"global mapping scoped action rejected", "", "actions", "", []string{"action"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scopedPolicySnapshot()
			s.Nodes["mapping"].NamespaceID = tc.targetNamespace
			p, err := newPolicyPlan("update", s.Nodes["mapping"], s)
			if err != nil {
				t.Fatal(err)
			}
			p.change, p.condition, p.actionRefs = tc.change, tc.condition, tc.actions
			_, previewErr := p.Preview()
			f := &fakePolicy{}
			applyErr := p.apply(context.Background(), f)
			if tc.allowed {
				if previewErr != nil || applyErr != nil || f.call == "" {
					t.Fatalf("valid scope rejected: %v %v", previewErr, applyErr)
				}
			} else if previewErr == nil || applyErr == nil || f.call != "" {
				t.Fatalf("scope mismatch allowed: %v %v %q", previewErr, applyErr, f.call)
			}
		})
	}
}

func TestMappingScopeRecheckedAfterPreview(t *testing.T) {
	s := scopedPolicySnapshot()
	p, err := newPolicyPlan("update", s.Nodes["mapping"], s)
	if err != nil {
		t.Fatal(err)
	}
	p.change = "condition"
	p.condition = "condition"
	if _, err = p.Preview(); err != nil {
		t.Fatal(err)
	}
	p.condition = "condition-other"
	f := &fakePolicy{}
	if err = p.apply(context.Background(), f); err == nil || f.call != "" {
		t.Fatal("changed cross-namespace update wrote after preview")
	}

	create, err := newPolicyPlan("create:mapping", nil, s)
	if err != nil {
		t.Fatal(err)
	}
	create.namespace = "namespace"
	create.value = "value"
	create.condition = "condition"
	create.action = "action"
	if _, err = create.Preview(); err != nil {
		t.Fatal(err)
	}
	create.action = "action-other"
	if err = create.apply(context.Background(), f); err == nil || f.call != "" {
		t.Fatal("changed cross-namespace creation wrote after preview")
	}
}

func TestMappingUpdateWithoutCompatibleOptionsStillAllowsMetadata(t *testing.T) {
	s := scopedPolicySnapshot()
	s.Nodes["mapping"].NamespaceID = "missing-scope"
	p, err := newPolicyPlan("update", s.Nodes["mapping"], s)
	if err != nil {
		t.Fatal(err)
	}
	p.labelKey = "owner"
	p.labelValue = "team"
	if _, err = p.Preview(); err != nil {
		t.Fatal(err)
	}
	f := &fakePolicy{}
	if err = p.apply(context.Background(), f); err != nil || f.call != "mapping:mapping-id" {
		t.Fatalf("metadata update failed: %v", err)
	}
}

func TestPolicyReviewBindsInputs(t *testing.T) {
	for _, tc := range []struct {
		name, operation, target string
		change                  func(*policyPlan)
	}{
		{"namespace name", "create:namespace", "", func(p *policyPlan) { p.name = "another.example" }},
		{"attribute namespace", "create:attribute", "namespace", func(p *policyPlan) { p.snapshot.Nodes[p.parent].ID = "new-namespace" }},
		{"attribute rule", "create:attribute", "namespace", func(p *policyPlan) { p.rule = "ANY_OF" }},
		{"value attribute", "create:value", "attribute", func(p *policyPlan) { p.snapshot.Nodes[p.parent].ID = "new-attribute" }},
		{"value name", "create:value", "attribute", func(p *policyPlan) { p.name = "changed" }},
		{"condition values", "create:condition", "namespace", func(p *policyPlan) { p.values = "other" }},
		{"mapping action", "create:mapping", "value", func(p *policyPlan) { p.snapshot.Nodes[p.action].ID = "new-action" }},
		{"mapping condition", "create:mapping", "value", func(p *policyPlan) { p.snapshot.Nodes[p.condition].ID = "new-condition" }},
		{"mapping value", "create:mapping", "value", func(p *policyPlan) { p.snapshot.Nodes[p.value].ID = "new-value" }},
		{"same ID alternate ref", "create:mapping", "value", func(p *policyPlan) {
			v := *p.snapshot.Nodes[p.value]
			v.Ref = "alternate"
			p.snapshot.Nodes[v.Ref] = &v
			p.value = v.Ref
		}},
		{"metadata", "update", "value", func(p *policyPlan) { p.labelValue = "changed" }},
		{"action slice", "update", "mapping", func(p *policyPlan) { p.actionRefs[0] = "another-action" }},
		{"assignment key", "assign", "namespace", func(p *policyPlan) { p.snapshot.Nodes[p.key].ID = "new-key" }},
		{"assignment target", "assign", "attribute", func(p *policyPlan) { p.target.ID = "new-target" }},
		{"replacement target", "assign", "value", func(p *policyPlan) { n := *p.target; n.ID = "new-id"; p.snapshot.Nodes[n.Ref] = &n }},
		{"removal key", "remove", "value", func(p *policyPlan) { p.snapshot.Nodes[p.key].ID = "new-key" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := policySnapshot()
			if tc.operation == "remove" {
				s.Nodes[tc.target].Links = []string{"key"}
			}
			p, err := newPolicyPlan(tc.operation, s.Nodes[tc.target], s)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.operation {
			case "create:namespace":
				p.name = "domain.example"
			case "create:attribute", "create:value":
				p.name = "role"
			case "create:condition":
				p.selector = ".email"
				p.values = "alice"
			case "update":
				if tc.target == "mapping" {
					p.change = "actions"
					p.actionRefs = []string{"action"}
					other := *s.Nodes["action"]
					other.Ref = "another-action"
					s.Nodes[other.Ref] = &other
				} else {
					p.labelKey = "owner"
					p.labelValue = "team"
				}
			}
			f := &fakePolicy{}
			if err = p.apply(context.Background(), f); err == nil || f.call != "" {
				t.Fatal("write before review")
			}
			if _, err = p.Preview(); err != nil {
				t.Fatal(err)
			}
			tc.change(p)
			if err = p.validate(); err != nil {
				t.Fatalf("test must exercise a still-valid change: %v", err)
			}
			if err = p.apply(context.Background(), f); err == nil || f.call != "" {
				t.Fatal("changed request reached handler", f.call)
			}
		})
	}
}

func TestPolicyFailedReviewRevokesApproval(t *testing.T) {
	p, err := newPolicyPlan("create:value", nil, policySnapshot())
	if err != nil {
		t.Fatal(err)
	}
	p.name = "first"
	if _, err = p.Preview(); err != nil {
		t.Fatal(err)
	}
	p.name = ""
	if _, err = p.Preview(); err == nil {
		t.Fatal("bad review accepted")
	}
	p.name = "first"
	f := &fakePolicy{}
	if err = p.apply(context.Background(), f); err == nil || f.call != "" {
		t.Fatal("reused old review")
	}
}

// Exercise the Editor approval boundary without using a live Handler.
type mockPolicyEditorPlan struct {
	*policyPlan
	fake *fakePolicy
}

func (p mockPolicyEditorPlan) Apply(ctx context.Context, _ *handlers.Handler) error {
	return p.apply(ctx, p.fake)
}

func TestPolicyEditorRejectsChangedAssignment(t *testing.T) {
	s := policySnapshot()
	e, err := New("assign", s.Nodes["value"], s)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePolicy{}
	e.plan = mockPolicyEditorPlan{e.plan.(*policyPlan), f}
	drainForm(e, e.Init())
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyEnter}))
	if e.PreviewText() == "" || e.Ready() {
		t.Fatal("missing negative confirmation", e.View())
	}
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyRight}))
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyEnter}))
	if !e.Ready() {
		t.Fatal("confirmation did not complete", e.View())
	}
	s.Nodes["key"].ID = "changed-key-id"
	if err = e.Apply(context.Background(), &handlers.Handler{}); err != errFailed || f.call != "" || e.Ready() {
		t.Fatal(err, f.call, e.Ready())
	}
}
