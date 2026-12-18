package data

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/actions"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/dynamicvaluemapping"
	"github.com/opentdf/platform/protocol/go/policy/kasregistry"
	"github.com/opentdf/platform/protocol/go/policy/keymanagement"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeInventory struct {
	ns              []*policy.Namespace
	attrs           []*policy.Attribute
	mappings        []*policy.SubjectMapping
	conditions      []*policy.SubjectConditionSet
	dynamicMappings []*policy.DynamicValueMapping
	actions         []*policy.Action
	kas             []*policy.KeyAccessServer
	keys            []*policy.KasKey
	keymaps         []*kasregistry.KeyMapping
	providers       []*policy.KeyProviderConfig
	base            *policy.SimpleKasKey
	baseErr         error
	fail            string
	calls           map[string][]int32
}

func fakePage[T any](f *fakeInventory, kind string, offset int32, values []T) ([]T, *policy.PageResponse, error) {
	f.calls[kind] = append(f.calls[kind], offset)
	if f.fail == kind && offset > 0 {
		return nil, nil, errors.New("credential-secret")
	}
	if int(offset) >= len(values) {
		return nil, &policy.PageResponse{CurrentOffset: offset, Total: int32(len(values))}, nil
	}
	next := offset + 1
	if int(next) >= len(values) {
		next = 0
	}
	return values[offset : offset+1], &policy.PageResponse{CurrentOffset: offset, NextOffset: next, Total: int32(len(values))}, nil
}
func (f *fakeInventory) ListNamespaces(_ context.Context, _ common.ActiveStateEnum, _, o int32, _ string, _ handlers.SortOption) (*namespaces.ListNamespacesResponse, error) {
	a, p, e := fakePage(f, "namespace", o, f.ns)
	return &namespaces.ListNamespacesResponse{Namespaces: a, Pagination: p}, e
}
func (f *fakeInventory) ListAttributes(_ context.Context, _ common.ActiveStateEnum, _, o int32, _ string, _ handlers.SortOption) (*attributes.ListAttributesResponse, error) {
	a, p, e := fakePage(f, "attribute", o, f.attrs)
	return &attributes.ListAttributesResponse{Attributes: a, Pagination: p}, e
}
func (f *fakeInventory) ListSubjectMappings(_ context.Context, _, o int32, _, _ string, _ handlers.SortOption) (*subjectmapping.ListSubjectMappingsResponse, error) {
	a, p, e := fakePage(f, "mapping", o, f.mappings)
	return &subjectmapping.ListSubjectMappingsResponse{SubjectMappings: a, Pagination: p}, e
}
func (f *fakeInventory) ListSubjectConditionSets(_ context.Context, _, o int32, _, _ string, _ handlers.SortOption) (*subjectmapping.ListSubjectConditionSetsResponse, error) {
	a, p, e := fakePage(f, "condition", o, f.conditions)
	return &subjectmapping.ListSubjectConditionSetsResponse{SubjectConditionSets: a, Pagination: p}, e
}
func (f *fakeInventory) ListDynamicValueMappings(_ context.Context, _, o int32, _, _ string, _ handlers.SortOption) (*dynamicvaluemapping.ListDynamicValueMappingsResponse, error) {
	a, p, e := fakePage(f, "dynamic value mapping", o, f.dynamicMappings)
	return &dynamicvaluemapping.ListDynamicValueMappingsResponse{DynamicValueMappings: a, Pagination: p}, e
}
func (f *fakeInventory) ListActions(_ context.Context, _, o int32, _ string) (*actions.ListActionsResponse, error) {
	a, p, e := fakePage(f, "action", o, f.actions)
	return &actions.ListActionsResponse{ActionsCustom: a, Pagination: p}, e
}
func (f *fakeInventory) ListKasRegistryEntries(_ context.Context, _, o int32, _ string, _ handlers.SortOption) (*kasregistry.ListKeyAccessServersResponse, error) {
	a, p, e := fakePage(f, "kas", o, f.kas)
	return &kasregistry.ListKeyAccessServersResponse{KeyAccessServers: a, Pagination: p}, e
}
func (f *fakeInventory) ListKasKeys(_ context.Context, _, o int32, _ policy.Algorithm, _ handlers.KasIdentifier, _ *bool, _ string, _ handlers.SortOption) (*kasregistry.ListKeysResponse, error) {
	a, p, e := fakePage(f, "key", o, f.keys)
	return &kasregistry.ListKeysResponse{KasKeys: a, Pagination: p}, e
}
func (f *fakeInventory) ListKeyMappings(_ context.Context, _, o int32, _ string, _ *kasregistry.KasKeyIdentifier) (*kasregistry.ListKeyMappingsResponse, error) {
	a, p, e := fakePage(f, "key mapping", o, f.keymaps)
	return &kasregistry.ListKeyMappingsResponse{KeyMappings: a, Pagination: p}, e
}
func (f *fakeInventory) ListProviderConfigs(_ context.Context, _, o int32) (*keymanagement.ListProviderConfigsResponse, error) {
	a, p, e := fakePage(f, "provider", o, f.providers)
	return &keymanagement.ListProviderConfigsResponse{ProviderConfigs: a, Pagination: p}, e
}
func (f *fakeInventory) GetBaseKey(context.Context) (*policy.SimpleKasKey, error) {
	return f.base, f.baseErr
}

func fixture() *fakeInventory {
	ns := &policy.Namespace{Id: "n", Name: "ns", Fqn: "https://ns"}
	v := &policy.Value{Id: "v", Value: "mapped", Fqn: "https://ns/attr/a/value/mapped"}
	missing := &policy.Value{Id: "v2", Value: "unmapped", Fqn: "https://ns/attr/a/value/unmapped"}
	cond := &policy.SubjectConditionSet{Id: "c", SubjectSets: []*policy.SubjectSet{{ConditionGroups: []*policy.ConditionGroup{{Conditions: []*policy.Condition{{SubjectExternalSelectorValue: ".email", Operator: policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN, SubjectExternalValues: []string{"alice"}}}}}}}}
	act := &policy.Action{Id: "a1", Name: "read"}
	key := func(id, kas, kid string, status policy.KeyStatus) *policy.KasKey {
		return &policy.KasKey{KasId: kas, KasUri: "https://" + kas, Key: &policy.AsymmetricKey{Id: id, KeyId: kid, KeyStatus: status}}
	}
	return &fakeInventory{calls: map[string][]int32{}, ns: []*policy.Namespace{ns}, attrs: []*policy.Attribute{{Id: "a", Name: "a", Namespace: ns, Values: []*policy.Value{v, missing}}}, mappings: []*policy.SubjectMapping{{Id: "m", AttributeValue: v, SubjectConditionSet: cond, Actions: []*policy.Action{act}}}, conditions: []*policy.SubjectConditionSet{cond, {Id: "orphan"}}, actions: []*policy.Action{act}, kas: []*policy.KeyAccessServer{{Id: "kas1", Uri: "https://kas1"}, {Id: "kas2", Uri: "https://kas2"}}, keys: []*policy.KasKey{key("k1", "kas1", "same", policy.KeyStatus_KEY_STATUS_ACTIVE), key("k2", "kas2", "same", policy.KeyStatus_KEY_STATUS_ACTIVE), key("old", "kas1", "old", policy.KeyStatus_KEY_STATUS_ROTATED)}, keymaps: []*kasregistry.KeyMapping{{Kid: "same", KasUri: "https://kas1", NamespaceMappings: []*kasregistry.MappedPolicyObject{{Id: "n"}}, ValueMappings: []*kasregistry.MappedPolicyObject{{Id: "v"}}}}, providers: []*policy.KeyProviderConfig{{Id: "p", Name: "provider", Manager: "aws", ConfigJson: []byte(`{"secret":"dont-show"}`)}}, base: &policy.SimpleKasKey{KasUri: "https://kas1", PublicKey: &policy.SimpleKasPublicKey{Kid: "same"}}}
}

func refs(s *console.Snapshot, ref string) *console.Node { return s.Nodes[ref] }
func TestGlobalBaseKeyIsInUseWithoutDirectMappings(t *testing.T) {
	f := fixture()
	f.keymaps = nil
	s, err := load(t.Context(), f)
	require.NoError(t, err)
	require.Empty(t, s.Warnings)
	require.NotContains(t, s.Roots["audit"], "key:k1")
	require.Contains(t, s.Roots["audit"], "key:k2")
}

func TestLoadInventoryJoinsAndAudit(t *testing.T) {
	f := fixture()
	f.keymaps = append(f.keymaps, &kasregistry.KeyMapping{Kid: "old", KasUri: "https://kas1", AttributeMappings: []*kasregistry.MappedPolicyObject{{Id: "a"}}})
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	require.Empty(t, s.Warnings)
	require.Equal(t, []int32{0, 1, 2}, f.calls["key"])
	require.Equal(t, []int32{0, 1}, f.calls["condition"])
	require.Equal(t, []int32{0, 1}, f.calls["key mapping"])
	require.Equal(t, "namespace:n", refs(s, "attribute:a").Parent)
	require.Equal(t, "attribute:a", refs(s, "value:v").Parent)
	require.Equal(t, "kas:kas1", refs(s, "key:k1").Parent)
	require.Equal(t, "https://ns/attr/a/value/mapped", refs(s, "value:v").FQN)
	for _, pair := range [][2]string{{"mapping:m", "value:v"}, {"mapping:m", "condition:c"}, {"mapping:m", "action:a1"}, {"key:k1", "namespace:n"}, {"key:k1", "value:v"}, {"key:old", "attribute:a"}} {
		require.Contains(t, refs(s, pair[0]).Links, pair[1])
		require.Contains(t, refs(s, pair[1]).Links, pair[0])
	}
	require.NotContains(t, refs(s, "key:k2").Links, "value:v")
	require.NotContains(t, refs(s, "attribute:a").Links, "key:k1")
	require.True(t, refs(s, "key:k1").Base)
	require.False(t, refs(s, "key:k2").Base)
	require.Equal(t, "rotated", refs(s, "key:old").Status)
	require.Equal(t, []string{"value:v2", "condition:orphan", "key:k2"}, s.Roots["audit"])
	require.Contains(t, strings.Join(refs(s, "mapping:m").Details, " "), ".email IN [alice]")
	require.NotContains(t, fmt.Sprintf("%+v", refs(s, "provider:p")), "dont-show")
	for _, kind := range []string{"namespace", "attribute", "value", "mapping", "condition", "action", "kas", "key", "provider"} {
		require.NotEmpty(t, s.Roots[kind])
	}
}

func TestPartialReadSuppressesAuditsAndErrorText(t *testing.T) {
	f := fixture()
	f.fail = "key"
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	require.Contains(t, s.Warnings, "key inventory incomplete")
	require.Empty(t, s.Roots["audit"])
	require.NotContains(t, fmt.Sprint(s.Warnings), "credential-secret")
}

func TestPartialKeyMappingDoesNotProduceUnmappedAudits(t *testing.T) {
	f := fixture()
	f.keymaps = append(f.keymaps, &kasregistry.KeyMapping{Kid: "same", KasUri: "https://kas2", ValueMappings: []*kasregistry.MappedPolicyObject{{Id: "v2"}}})
	f.fail = "key mapping"
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	require.Contains(t, s.Warnings, "key mapping inventory incomplete")
	require.Empty(t, s.Roots["audit"])
}

func TestKeyMappingIdentityAcrossPages(t *testing.T) {
	for _, tc := range []struct {
		name, kasURI string
		duplicate    bool
	}{
		{"same KAS and KID", "https://kas1", true},
		{"same KID on different KAS", "https://kas2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixture()
			f.keymaps = append(f.keymaps, &kasregistry.KeyMapping{
				Kid: "same", KasUri: tc.kasURI,
				NamespaceMappings: []*kasregistry.MappedPolicyObject{{Id: "n"}},
				ValueMappings:     []*kasregistry.MappedPolicyObject{{Id: "v"}},
			})
			s, err := load(t.Context(), f)
			require.NoError(t, err)
			require.Equal(t, []int32{0, 1}, f.calls["key mapping"])
			if tc.duplicate {
				require.Equal(t, []string{"key mapping inventory incomplete"}, s.Warnings)
				require.Empty(t, s.Roots["audit"])
			} else {
				require.Empty(t, s.Warnings)
				require.ElementsMatch(t, []string{"value:v2", "condition:orphan"}, s.Roots["audit"])
			}
		})
	}
}

func TestDynamicValueMappingPagesProtectConditionSetsFromOrphanAudit(t *testing.T) {
	f := fixture()
	dynamicOnly := &policy.SubjectConditionSet{Id: "dynamic-only"}
	f.conditions = append(f.conditions, dynamicOnly)
	f.dynamicMappings = []*policy.DynamicValueMapping{
		{Id: "resolver-only"},
		{Id: "dynamic-first", SubjectConditionSet: &policy.SubjectConditionSet{Id: "dynamic-only"}},
		{Id: "dynamic-second", SubjectConditionSet: &policy.SubjectConditionSet{Id: "dynamic-only"}},
	}

	s, err := load(t.Context(), f)
	require.NoError(t, err)
	require.Empty(t, s.Warnings)
	require.Equal(t, []int32{0, 1, 2}, f.calls["dynamic value mapping"])
	n := refs(s, "condition:dynamic-only")
	require.True(t, n.DynamicUse)
	require.Equal(t, []string{"Used by dynamic value mappings"}, n.Details)
	require.False(t, refs(s, "condition:c").DynamicUse)
	require.ElementsMatch(t, []string{"value:v2", "condition:orphan", "key:k2"}, s.Roots["audit"])
}

func TestPartialDynamicValueMappingInventorySuppressesAudit(t *testing.T) {
	f := fixture()
	f.dynamicMappings = []*policy.DynamicValueMapping{
		{Id: "known", SubjectConditionSet: f.conditions[0]},
		{Id: "unread", SubjectConditionSet: f.conditions[1]},
	}
	f.fail = "dynamic value mapping"

	s, err := load(t.Context(), f)
	require.NoError(t, err)
	require.Equal(t, []string{"dynamic value mapping inventory incomplete"}, s.Warnings)
	require.Empty(t, s.Roots["audit"])
	require.True(t, refs(s, "condition:c").DynamicUse)
}

func TestMalformedDynamicValueMappingInventorySuppressesAudit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mappings []*policy.DynamicValueMapping
	}{
		{"nil mapping", []*policy.DynamicValueMapping{nil}},
		{"duplicate mapping across pages", []*policy.DynamicValueMapping{{Id: "d"}, {Id: "d"}}},
		{"missing condition ID", []*policy.DynamicValueMapping{{Id: "d", SubjectConditionSet: &policy.SubjectConditionSet{}}}},
		{"unknown condition", []*policy.DynamicValueMapping{{Id: "d", SubjectConditionSet: &policy.SubjectConditionSet{Id: "unknown"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixture()
			f.dynamicMappings = tc.mappings
			s, err := load(t.Context(), f)
			require.NoError(t, err)
			require.NotEmpty(t, s.Warnings)
			require.Empty(t, s.Roots["audit"])
		})
	}
}

func TestTerminalSafetyAndInvalidIdentifiers(t *testing.T) {
	f := fixture()
	f.ns[0].Name = "abc\x1b]52;c;evil\x07\u202e"
	f.conditions[0].SubjectSets[0].ConditionGroups[0].Conditions[0].SubjectExternalValues = []string{"evil\n\x1b[2J"}
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	for _, n := range s.Nodes {
		for _, v := range append([]string{n.Ref, n.ID, n.Label, n.FQN, n.KID, n.KASURI, n.NamespaceID}, n.Details...) {
			require.Equal(t, safe(v), v)
		}
	}
	f = fixture()
	f.keys[0].KasUri = "https://user:password@kas1"
	s, err = load(context.Background(), f)
	require.NoError(t, err)
	require.NotContains(t, s.Nodes, "key:k1")
	require.NotEmpty(t, s.Warnings)
	require.Empty(t, s.Roots["audit"])
}

func TestBrokenPaginationIsIncomplete(t *testing.T) {
	calls := 0
	items, ok := collect(context.Background(), func(o int32) (page[int], error) {
		calls++
		return page[int]{items: []int{1}, pagination: &policy.PageResponse{CurrentOffset: o, NextOffset: 1, Total: 4}}, nil
	})
	require.False(t, ok)
	require.Equal(t, 2, calls)
	require.Equal(t, []int{1}, items)
}

func TestNamespaceScopeAndLabels(t *testing.T) {
	f := fixture()
	alpha := f.ns[0]
	beta := &policy.Namespace{Id: "n2", Name: "second", Fqn: "https://second"}
	f.ns = append(f.ns, beta)
	f.conditions[0].Namespace = alpha
	f.actions[0].Namespace = alpha
	f.mappings[0].Namespace = alpha
	f.actions = append(f.actions, &policy.Action{Id: "a2", Name: "read", Namespace: beta}, &policy.Action{Id: "a3", Name: "read"})
	f.conditions = append(f.conditions, &policy.SubjectConditionSet{Id: "c2", Namespace: beta})
	f.mappings = append(f.mappings, &policy.SubjectMapping{Id: "m2", AttributeValue: f.attrs[0].Values[0], SubjectConditionSet: f.conditions[0], Actions: []*policy.Action{f.actions[0]}, Namespace: beta}, &policy.SubjectMapping{Id: "legacy", AttributeValue: f.attrs[0].Values[0], SubjectConditionSet: f.conditions[0], Actions: []*policy.Action{f.actions[0]}})
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	require.Empty(t, s.Warnings)
	cases := []struct{ ref, id, namespace, label string }{
		{"attribute:a", "a", "n", "a"}, {"value:v", "v", "n", "mapped"},
		{"mapping:m", "m", "n", "ns / m"}, {"mapping:m2", "m2", "n2", "second / m2"}, {"mapping:legacy", "legacy", "", "global / legacy"},
		{"condition:c", "c", "n", "ns / c"}, {"condition:c2", "c2", "n2", "second / c2"}, {"condition:orphan", "orphan", "", "global / orphan"},
		{"action:a1", "a1", "n", "ns / read"}, {"action:a2", "a2", "n2", "second / read"}, {"action:a3", "a3", "", "global / read"},
	}
	for _, tc := range cases {
		n := refs(s, tc.ref)
		require.NotNil(t, n, tc.ref)
		require.Equal(t, tc.id, n.ID, tc.ref)
		require.Equal(t, tc.namespace, n.NamespaceID, tc.ref)
		require.Equal(t, tc.label, n.Label, tc.ref)
	}
}

func TestInvalidNamespaceIdentityWarnsAndSuppressesAudit(t *testing.T) {
	f := fixture()
	f.actions[0].Namespace = &policy.Namespace{Id: "unsafe\x1b", Name: "bad"}
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	require.Contains(t, s.Warnings, "namespace reference inventory incomplete")
	require.Empty(t, refs(s, "action:a1").NamespaceID)
	require.Empty(t, s.Roots["audit"])
}

func TestBaseKeyErrorsAreIncomplete(t *testing.T) {
	f := fixture()
	f.baseErr = status.Error(codes.NotFound, "private detail")
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	require.Contains(t, s.Warnings, "base key inventory incomplete")
	require.Empty(t, s.Roots["audit"])
	require.NotContains(t, fmt.Sprint(s.Warnings), "private detail")
	require.False(t, refs(s, "key:k1").Base)
	f = fixture()
	f.base = &policy.SimpleKasKey{}
	s, err = load(context.Background(), f)
	require.NoError(t, err)
	require.Empty(t, s.Warnings)
	require.False(t, refs(s, "key:k1").Base)
	f = fixture()
	f.base = &policy.SimpleKasKey{KasId: "kas1"}
	s, err = load(context.Background(), f)
	require.NoError(t, err)
	require.Contains(t, s.Warnings, "base key inventory incomplete")
	require.Empty(t, s.Roots["audit"])
}

func TestLoadStructuredConditionSets(t *testing.T) {
	f := fixture()
	first := f.conditions[0].SubjectSets[0].ConditionGroups[0]
	first.BooleanOperator = policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_OR
	first.Conditions[0].SubjectExternalValues = []string{"a, b", " [x] "}
	first.Conditions = append(first.Conditions, &policy.Condition{SubjectExternalSelectorValue: ".role", Operator: policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_NOT_IN, SubjectExternalValues: []string{"guest"}})
	f.conditions[0].SubjectSets = append(f.conditions[0].SubjectSets, &policy.SubjectSet{ConditionGroups: []*policy.ConditionGroup{
		{BooleanOperator: 88, Conditions: []*policy.Condition{{SubjectExternalSelectorValue: ".x\x1b", Operator: 89, SubjectExternalValues: []string{"v\n\u202e"}}}},
	}})
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	n := refs(s, "condition:c")
	first.Conditions[0].SubjectExternalValues[0] = "changed"
	require.Equal(t, [][]console.ConditionGroup{
		{{Operator: "OR", Clauses: []console.Clause{
			{Selector: ".email", Operator: "IN", Values: []string{"a, b", " [x] "}},
			{Selector: ".role", Operator: "NOT_IN", Values: []string{"guest"}},
		}}},
		{{Operator: "88", Clauses: []console.Clause{console.NewClause(".x ", "89", []string{"v\n\u202e"})}}},
	}, n.SubjectSets)
	require.Contains(t, n.Details, "Subject set 1, group 1 (OR)")
	require.Contains(t, n.Details, ".role NOT_IN [guest]")
}

func TestLoadConditionLiteralDisplay(t *testing.T) {
	f := fixture()
	f.conditions[0].SubjectSets[0].ConditionGroups[0].Conditions[0].SubjectExternalValues = []string{"a\nb", "a b", `a\nb`, "a\u202eb", "a\x1bb", `"quoted"`}
	s, err := load(context.Background(), f)
	require.NoError(t, err)
	n := refs(s, "condition:c")
	clause := n.SubjectSets[0][0].Clauses[0]
	for _, value := range clause.Values {
		require.Equal(t, safe(value), value)
	}
	require.Equal(t, []string{`"a\nb"`, `"a b"`, `"a\\nb"`, `"a\u202eb"`, `"a\x1bb"`, `"\"quoted\""`}, clause.QuotedValues())
	require.Contains(t, n.Details, `.email IN ["a\nb", "a b", "a\\nb", "a\u202eb", "a\x1bb", "\"quoted\""]`)
}

func TestCheckResourceIDsRejectsLookupFallback(t *testing.T) {
	n := &console.Node{Kind: "value", ID: "408af0e6-c327-45de-a371-7522d8d8dbf1"}
	s := &console.Snapshot{Nodes: map[string]*console.Node{"v": n}, Roots: map[string][]string{"audit": {"v"}}}
	checkResourceIDs(s)
	require.Empty(t, s.Warnings)
	require.NotEmpty(t, s.Roots["audit"])
	n.ID = "https://example.com/attr/color/value/red"
	checkResourceIDs(s)
	require.NotEmpty(t, s.Warnings)
	require.Empty(t, s.Roots["audit"])
}
