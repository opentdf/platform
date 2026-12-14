package manage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/dynamicvaluemapping"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
)

type fakeDeletePolicy struct {
	policyHandler
	dynamic   map[int32]*dynamicvaluemapping.ListDynamicValueMappingsResponse
	static    map[int32]*subjectmapping.ListSubjectMappingsResponse
	calls     []string
	readErr   error
	deleteErr error
}

func (f *fakeDeletePolicy) DeleteSubjectMapping(_ context.Context, id string) (*policy.SubjectMapping, error) {
	f.calls = append(f.calls, "delete mapping:"+id)
	return nil, f.deleteErr
}

func (f *fakeDeletePolicy) DeleteSubjectConditionSet(_ context.Context, id string) error {
	f.calls = append(f.calls, "delete condition:"+id)
	return f.deleteErr
}

func (f *fakeDeletePolicy) ListDynamicValueMappings(_ context.Context, _, offset int32, namespace, attribute string, _ handlers.SortOption) (*dynamicvaluemapping.ListDynamicValueMappingsResponse, error) {
	if namespace != "" || attribute != "" {
		return nil, errors.New("unexpected dynamic mapping filter")
	}
	f.calls = append(f.calls, fmt.Sprintf("list dynamic:%d", offset))
	return f.dynamic[offset], f.readErr
}

func (f *fakeDeletePolicy) ListSubjectMappings(_ context.Context, _, offset int32, namespace, search string, _ handlers.SortOption) (*subjectmapping.ListSubjectMappingsResponse, error) {
	if namespace != "" || search != "" {
		return nil, errors.New("unexpected subject mapping filter")
	}
	f.calls = append(f.calls, fmt.Sprintf("list static:%d", offset))
	return f.static[offset], f.readErr
}

func TestDeleteRejectsInvalidSnapshotTargets(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*console.Snapshot) *console.Node
	}{
		{"no target", func(*console.Snapshot) *console.Node { return nil }},
		{"namespace is unsupported", func(s *console.Snapshot) *console.Node { return s.Nodes["namespace"] }},
		{"incomplete inventory", func(s *console.Snapshot) *console.Node {
			s.Warnings = []string{"mappings incomplete"}
			return s.Nodes["mapping"]
		}},
		{"unlisted target", func(*console.Snapshot) *console.Node {
			return &console.Node{Ref: "unlisted", Kind: "mapping", ID: "mapping-id"}
		}},
		{"wrong ID at ref", func(*console.Snapshot) *console.Node {
			return &console.Node{Ref: "mapping", Kind: "mapping", ID: "wrong-id"}
		}},
		{"wrong kind at ref", func(*console.Snapshot) *console.Node {
			return &console.Node{Ref: "mapping", Kind: "condition", ID: "mapping-id"}
		}},
		{"condition backlink", func(s *console.Snapshot) *console.Node {
			s.Nodes["condition"].Links = []string{"mapping"}
			return s.Nodes["condition"]
		}},
		{"condition in dynamic use", func(s *console.Snapshot) *console.Node {
			s.Nodes["condition"].DynamicUse = true
			return &console.Node{Ref: "condition", Kind: "condition", ID: "condition-id"}
		}},
		{"mapping link without backlink", func(s *console.Snapshot) *console.Node {
			s.Nodes["mapping"].Links = []string{"condition"}
			return s.Nodes["condition"]
		}},
		{"unresolved mapping link", func(s *console.Snapshot) *console.Node {
			s.Nodes["mapping"].Links = []string{"unlisted condition"}
			return s.Nodes["mapping"]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := policySnapshot()
			if _, err := newPolicyPlan("delete", tc.set(s), s); err == nil {
				t.Fatal("created delete plan for an invalid target")
			}
		})
	}
	if _, err := newPolicyPlan("delete", policySnapshot().Nodes["mapping"], nil); err == nil {
		t.Fatal("created a delete plan without a snapshot")
	}
}

func TestDeleteMappingPreviewAndMutation(t *testing.T) {
	s := policySnapshot()
	s.Nodes["value"].FQN = "https://example.test/attr/role/value/member"
	s.Nodes["mapping"].Links = []string{"value", "condition", "action"}
	p, err := newPolicyPlan("delete", s.Nodes["mapping"], s)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDeletePolicy{}
	for _, id := range []string{"", "MAPPING-id", "mapping-id ", "condition-id"} {
		p.deleteID = id
		if _, err := p.Preview(); err == nil {
			t.Fatalf("preview accepted wrong ID %q", id)
		}
		if err := p.apply(context.Background(), f); err == nil || len(f.calls) != 0 {
			t.Fatalf("wrong ID %q reached handler: err=%v calls=%v", id, err, f.calls)
		}
	}
	p.deleteID = "mapping-id"
	preview, err := p.Preview()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mapping-id", "namespace-id", "may lose access", "not deleted", s.Nodes["value"].FQN, "condition-id", "action-id"} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview %q does not include %q", preview, want)
		}
	}
	f.deleteErr = errors.New("delete rejected")
	if err := p.apply(context.Background(), f); !errors.Is(err, f.deleteErr) || !slices.Equal(f.calls, []string{"delete mapping:mapping-id"}) {
		t.Fatalf("mapping deletion err=%v calls=%v", err, f.calls)
	}
}

func TestDeleteConditionChecksLiveReferencesBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*fakeDeletePolicy)
		want   error
	}{
		{"orphan", func(*fakeDeletePolicy) {}, nil},
		{"new dynamic reference on second page", func(f *fakeDeletePolicy) {
			f.dynamic[1].DynamicValueMappings[0].SubjectConditionSet = &policy.SubjectConditionSet{Id: "condition-id"}
		}, errLinkedCondition},
		{"new static reference", func(f *fakeDeletePolicy) {
			f.static[0].SubjectMappings[0].SubjectConditionSet.Id = "condition-id"
		}, errLinkedCondition},
		{"duplicate instead of second page", func(f *fakeDeletePolicy) {
			f.dynamic[1].DynamicValueMappings[0].Id = "first"
		}, errMappingInventory},
		{"truncated dynamic inventory", func(f *fakeDeletePolicy) {
			f.dynamic[0].Pagination.NextOffset = 0
		}, errMappingInventory},
		{"missing static pagination", func(f *fakeDeletePolicy) {
			f.static[0].Pagination = nil
		}, errMappingInventory},
		{"inventory unavailable", func(f *fakeDeletePolicy) {
			f.readErr = errors.New("list unavailable")
		}, errMappingInventory},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := policySnapshot()
			p, err := newPolicyPlan("delete", s.Nodes["condition"], s)
			if err != nil {
				t.Fatal(err)
			}
			p.deleteID = "condition-id"
			preview, err := p.Preview()
			if err != nil || !strings.Contains(preview, "condition-id") || !strings.Contains(preview, "No subject mappings") || !strings.Contains(preview, "All conditions") {
				t.Fatalf("bad condition preview %q: %v", preview, err)
			}
			f := &fakeDeletePolicy{
				dynamic: map[int32]*dynamicvaluemapping.ListDynamicValueMappingsResponse{
					0: {Pagination: &policy.PageResponse{Total: 2, NextOffset: 1}, DynamicValueMappings: []*policy.DynamicValueMapping{{Id: "first"}}},
					1: {Pagination: &policy.PageResponse{Total: 2, CurrentOffset: 1}, DynamicValueMappings: []*policy.DynamicValueMapping{{Id: "second"}}},
				},
				static: map[int32]*subjectmapping.ListSubjectMappingsResponse{
					0: {Pagination: &policy.PageResponse{Total: 1}, SubjectMappings: []*policy.SubjectMapping{{Id: "unrelated", SubjectConditionSet: &policy.SubjectConditionSet{Id: "other-id"}}}},
				},
			}
			tc.change(f)
			if err := p.apply(context.Background(), f); !errors.Is(err, tc.want) {
				t.Fatalf("delete err=%v want=%v calls=%v", err, tc.want, f.calls)
			}
			if tc.want == nil {
				if want := []string{"list dynamic:0", "list dynamic:1", "list static:0", "delete condition:condition-id"}; !slices.Equal(f.calls, want) {
					t.Fatalf("calls=%v want=%v", f.calls, want)
				}
			} else {
				for _, call := range f.calls {
					if strings.HasPrefix(call, "delete ") {
						t.Fatalf("unverified condition deletion reached handler: %v", f.calls)
					}
				}
			}
		})
	}
}

func TestDeleteRechecksSnapshotAtApply(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		change     func(*console.Snapshot)
	}{
		{"target identity changes", "mapping", func(s *console.Snapshot) { s.Nodes["mapping"].ID = "another-id" }},
		{"new warning", "mapping", func(s *console.Snapshot) { s.Warnings = []string{"incomplete"} }},
		{"new condition link", "condition", func(s *console.Snapshot) { s.Nodes["condition"].Links = []string{"mapping"} }},
		{"new dynamic use", "condition", func(s *console.Snapshot) { s.Nodes["condition"].DynamicUse = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := policySnapshot()
			p, err := newPolicyPlan("delete", s.Nodes[tc.kind], s)
			if err != nil {
				t.Fatal(err)
			}
			p.deleteID = s.Nodes[tc.kind].ID
			if _, err := p.Preview(); err != nil {
				t.Fatal(err)
			}
			tc.change(s)
			f := &fakeDeletePolicy{}
			if err := p.apply(context.Background(), f); err == nil || len(f.calls) != 0 {
				t.Fatalf("changed snapshot reached handler: err=%v calls=%v", err, f.calls)
			}
		})
	}
}

func TestDeleteGuidedFormBeforeExplicitConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, typed string
		confirm     tea.KeyMsg
		wantPreview bool
		wantReady   bool
	}{
		{"wrong case", "Mapping-id", tea.KeyMsg{}, false, false},
		{"trailing space", "mapping-id ", tea.KeyMsg{}, false, false},
		{"default cancel", "mapping-id", tea.KeyMsg{Type: tea.KeyEnter}, true, false},
		{"explicit approval", "mapping-id", tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := policySnapshot()
			e, err := New("delete", s.Nodes["mapping"], s)
			if err != nil {
				t.Fatal(err)
			}
			e.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
			_ = e.Init()
			if controls := e.Controls(); !strings.Contains(controls, "ID exactly") || !strings.Contains(controls, "mapping-id") {
				t.Fatalf("guided form did not show the target ID: %q", controls)
			}
			drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(tc.typed)}))
			drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyEnter}))
			if e.Ready() || (e.PreviewText() != "") != tc.wantPreview {
				t.Fatalf("wrong pre-confirmation state: ready=%t preview=%q", e.Ready(), e.PreviewText())
			}
			if tc.wantPreview {
				if !strings.Contains(e.Controls(), "Selected: Cancel") {
					t.Fatalf("default action must be Cancel: %q", e.Controls())
				}
				drainForm(e, e.Update(tc.confirm))
			} else if !strings.Contains(e.Controls(), "ID does not match") {
				t.Fatalf("unmatched ID did not get field feedback: %q", e.Controls())
			}
			if e.Ready() != tc.wantReady {
				t.Fatalf("Ready()=%t want=%t", e.Ready(), tc.wantReady)
			}
		})
	}
}
