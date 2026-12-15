package data

import (
	"fmt"
	"sort"
	"strings"

	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/kasregistry"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func active(v *wrapperspb.BoolValue) string {
	if v == nil {
		return ""
	}
	if v.GetValue() {
		return "active"
	}
	return "inactive"
}

func conditionData(c *policy.SubjectConditionSet) ([][]console.ConditionGroup, []string) {
	var sets [][]console.ConditionGroup
	var lines []string
	for i, set := range c.GetSubjectSets() {
		var groups []console.ConditionGroup
		for j, group := range set.GetConditionGroups() {
			g := console.ConditionGroup{Operator: strings.TrimPrefix(group.GetBooleanOperator().String(), "CONDITION_BOOLEAN_TYPE_ENUM_")}
			lines = append(lines, fmt.Sprintf("Subject set %d, group %d (%s)", i+1, j+1, g.Operator))
			for _, condition := range group.GetConditions() {
				clause := console.NewClause(
					safe(condition.GetSubjectExternalSelectorValue()),
					strings.TrimPrefix(condition.GetOperator().String(), "SUBJECT_MAPPING_OPERATOR_ENUM_"),
					condition.GetSubjectExternalValues(),
				)
				g.Clauses = append(g.Clauses, clause)
				lines = append(lines, fmt.Sprintf("%s %s [%s]", clause.Selector, clause.Operator, strings.Join(clause.Values, ", ")))
			}
			groups = append(groups, g)
		}
		sets = append(sets, groups)
	}
	return sets, lines
}

// setNamespace uses only the object's own namespace. Global legacy objects are
// intentionally not inferred from related values or condition sets.
func (b *builder) setNamespace(n *console.Node, ns *policy.Namespace, qualify bool) {
	if n == nil {
		return
	}
	scope := "global"
	id := ns.GetId()
	if id == "" {
		if ns.GetName() != "" || ns.GetFqn() != "" {
			b.warn("namespace reference")
			scope = "unknown namespace"
		}
	} else if !validID(id) {
		b.warn("namespace reference")
		scope = "unknown namespace"
	} else {
		n.NamespaceID = id
		if parent := b.node("namespace", id); parent != nil {
			scope = parent.Label
		} else {
			b.warn("namespace reference")
			scope = safe(ns.GetName())
			if scope == "" {
				scope = id
			}
		}
	}
	if qualify {
		n.Label = scope + " / " + n.Label
	}
}

func (b *builder) build(namespaces []*policy.Namespace, attrs []*policy.Attribute, mappings []*policy.SubjectMapping, conditions []*policy.SubjectConditionSet, actions []*policy.Action, servers []*policy.KeyAccessServer, keys []*policy.KasKey, keymaps []*kasregistry.KeyMapping, providers []*policy.KeyProviderConfig, base *policy.SimpleKasKey) {
	for _, ns := range namespaces {
		n := b.add("namespace", ns.GetId(), ns.GetName(), ns.GetFqn())
		if n != nil {
			n.Status = active(ns.GetActive())
		}
	}
	for _, attr := range attrs {
		n := b.add("attribute", attr.GetId(), attr.GetName(), attr.GetFqn())
		if n == nil {
			continue
		}
		b.setNamespace(n, attr.GetNamespace(), false)
		n.Status = active(attr.GetActive())
		n.Details = append(n.Details, "Rule: "+safe(handlers.GetAttributeRuleFromAttributeType(attr.GetRule())))
		b.parent(n, b.node("namespace", attr.GetNamespace().GetId()), "attribute hierarchy")
		for _, val := range attr.GetValues() {
			v := b.add("value", val.GetId(), val.GetValue(), val.GetFqn())
			if v == nil {
				continue
			}
			v.NamespaceID = n.NamespaceID
			v.Status = active(val.GetActive())
			if v.FQN == "" || v.FQN != val.GetFqn() {
				b.warn("value FQN")
			}
			b.parent(v, n, "value hierarchy")
		}
	}
	for _, c := range conditions {
		n := b.add("condition", c.GetId(), c.GetId(), "")
		b.setNamespace(n, c.GetNamespace(), true)
		if n != nil {
			n.SubjectSets, n.Details = conditionData(c)
		}
	}
	for _, a := range actions {
		n := b.add("action", a.GetId(), a.GetName(), "")
		b.setNamespace(n, a.GetNamespace(), true)
	}
	for _, p := range providers {
		n := b.add("provider", p.GetId(), p.GetName(), "")
		// Explicit allowlist: never display config JSON, metadata, or key contexts.
		if n != nil {
			n.Details = []string{"Manager: " + safe(p.GetManager()), "Configuration: [redacted]"}
		}
	}
	for _, k := range servers {
		n := b.add("kas", k.GetId(), k.GetName(), "")
		if n == nil {
			continue
		}
		if !validURI(k.GetUri()) {
			b.warn("kas URI")
			continue
		}
		n.KASURI = k.GetUri()
		if n.Label == n.ID {
			n.Label = safe(k.GetUri())
		}
	}
	for _, k := range keys {
		key := k.GetKey()
		if !validURI(k.GetKasUri()) || !validID(key.GetKeyId()) {
			b.warn("key identity")
			continue
		}
		n := b.add("key", key.GetId(), key.GetKeyId(), "")
		if n == nil {
			continue
		}
		n.KID = key.GetKeyId()
		n.KASURI = k.GetKasUri()
		switch key.GetKeyStatus() {
		case policy.KeyStatus_KEY_STATUS_ACTIVE:
			n.Status = "active"
		case policy.KeyStatus_KEY_STATUS_ROTATED:
			n.Status = "rotated"
		default:
			b.warn("key status")
		}
		n.KeyMode = safe(key.GetKeyMode().String())
		n.Details = []string{"Algorithm: " + strings.TrimPrefix(key.GetKeyAlgorithm().String(), "ALGORITHM_"), "Mode: " + strings.TrimPrefix(n.KeyMode, "KEY_MODE_")}
		parent := b.node("kas", k.GetKasId())
		b.parent(n, parent, "key hierarchy")
		if parent != nil && parent.KASURI != n.KASURI {
			b.warn("key hierarchy")
		}
		ident := keyIdentity(k.GetKasUri(), key.GetKeyId())
		if b.byKey[ident] != "" || b.ambiguousKeys[ident] {
			delete(b.byKey, ident)
			b.ambiguousKeys[ident] = true
			b.warn("key identity")
		} else {
			b.byKey[ident] = n.Ref
		}
		if id := key.GetProviderConfig().GetId(); id != "" {
			b.link(n, b.node("provider", id), "key provider")
		}
	}
	if base != nil && (base.GetKasUri() != "" || base.GetKasId() != "" || base.GetPublicKey().GetKid() != "" || base.GetPublicKey().GetPem() != "" || base.GetPublicKey().GetAlgorithm() != policy.Algorithm_ALGORITHM_UNSPECIFIED) {
		n := b.s.Nodes[b.byKey[keyIdentity(base.GetKasUri(), base.GetPublicKey().GetKid())]]
		if n == nil || (base.GetKasId() != "" && n.Parent != "kas:"+base.GetKasId()) {
			b.warn("base key")
		} else {
			n.Base = true
		}
	}
	for _, m := range mappings {
		n := b.add("mapping", m.GetId(), m.GetId(), "")
		b.setNamespace(n, m.GetNamespace(), true)
		if n == nil {
			continue
		}
		b.link(n, b.node("value", m.GetAttributeValue().GetId()), "mapping value")
		c := b.node("condition", m.GetSubjectConditionSet().GetId())
		b.link(n, c, "mapping condition")
		if c != nil {
			n.Details = append(n.Details, c.Details...)
		}
		for _, a := range m.GetActions() {
			action := b.node("action", a.GetId())
			b.link(n, action, "mapping action")
			if action != nil {
				n.Details = append(n.Details, "Action: "+action.Label)
			}
		}
	}
	seenKeyMappings := make(map[string]bool, len(keymaps))
	for _, m := range keymaps {
		ident := keyIdentity(m.GetKasUri(), m.GetKid())
		if seenKeyMappings[ident] {
			b.warn("key mapping")
			continue
		}
		seenKeyMappings[ident] = true
		n := b.s.Nodes[b.byKey[ident]]
		if n == nil {
			b.warn("key mapping")
			continue
		}
		for _, object := range m.GetNamespaceMappings() {
			b.link(n, b.node("namespace", object.GetId()), "key mapping")
		}
		for _, object := range m.GetAttributeMappings() {
			b.link(n, b.node("attribute", object.GetId()), "key mapping")
		}
		for _, object := range m.GetValueMappings() {
			b.link(n, b.node("value", object.GetId()), "key mapping")
		}
	}
}

// Dynamic mappings are not browsable nodes; only show their condition-set usage.
func (b *builder) markDynamicConditionUse(mappings []*policy.DynamicValueMapping) {
	seen := make(map[string]bool, len(mappings))
	for _, m := range mappings {
		id := m.GetId()
		if !validID(id) || seen[id] {
			b.warn("dynamic value mapping")
			continue
		}
		seen[id] = true
		set := m.GetSubjectConditionSet()
		if set == nil {
			continue // A dynamic mapping's condition gate is optional.
		}
		n := b.node("condition", set.GetId())
		if n == nil {
			b.warn("dynamic value mapping condition")
			continue
		}
		if !n.DynamicUse {
			n.DynamicUse = true
			n.Details = append(n.Details, "Used by dynamic value mappings")
		}
	}
}

func (b *builder) finish() *console.Snapshot {
	// Sort each resource kind before collecting findings so Audit keeps its
	// category order, with stable alphabetical rows inside each category.
	less := func(a, c string) bool {
		x, y := b.s.Nodes[a], b.s.Nodes[c]
		if x.Label != y.Label {
			return x.Label < y.Label
		}
		return a < c
	}
	for kind := range b.s.Roots {
		sort.Slice(b.s.Roots[kind], func(i, j int) bool { return less(b.s.Roots[kind][i], b.s.Roots[kind][j]) })
	}
	// Suppress all absence-based findings if any part of the snapshot is incomplete.
	if len(b.s.Warnings) == 0 {
		for _, kind := range []string{"value", "condition", "key"} {
			for _, ref := range b.s.Roots[kind] {
				n := b.s.Nodes[ref]
				hasRelation := false
				for _, link := range n.Links {
					other := b.s.Nodes[link]
					if (kind == "value" || kind == "condition") && other.Kind == "mapping" {
						hasRelation = true
					}
					if kind == "key" && (other.Kind == "namespace" || other.Kind == "attribute" || other.Kind == "value") {
						hasRelation = true
					}
				}
				if hasRelation || (kind == "condition" && n.DynamicUse) || (kind == "key" && (n.Status != "active" || n.Base)) {
					continue
				}
				switch kind {
				case "value":
					n.Details = append(n.Details, "Audit: no subject mapping")
				case "condition":
					n.Details = append(n.Details, "Audit: no subject mapping or dynamic value mapping uses this condition set")
				case "key":
					n.Details = append(n.Details, "Audit: active key has no direct policy mappings")
				}
				b.s.Roots["audit"] = append(b.s.Roots["audit"], ref)
			}
		}
	}
	for _, n := range b.s.Nodes {
		sort.Slice(n.Children, func(i, j int) bool { return less(n.Children[i], n.Children[j]) })
		sort.Slice(n.Links, func(i, j int) bool { return less(n.Links[i], n.Links[j]) })
	}
	sort.Strings(b.s.Warnings)
	return b.s
}
