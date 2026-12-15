// Package data loads a display-safe inventory for the console.
package data

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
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
)

// A zero limit selects the server-configured default on every page.
const pageSize int32 = 0

type inventory interface {
	ListNamespaces(context.Context, common.ActiveStateEnum, int32, int32, string, handlers.SortOption) (*namespaces.ListNamespacesResponse, error)
	ListAttributes(context.Context, common.ActiveStateEnum, int32, int32, string, handlers.SortOption) (*attributes.ListAttributesResponse, error)
	ListSubjectMappings(context.Context, int32, int32, string, string, handlers.SortOption) (*subjectmapping.ListSubjectMappingsResponse, error)
	ListSubjectConditionSets(context.Context, int32, int32, string, string, handlers.SortOption) (*subjectmapping.ListSubjectConditionSetsResponse, error)
	ListDynamicValueMappings(context.Context, int32, int32, string, string, handlers.SortOption) (*dynamicvaluemapping.ListDynamicValueMappingsResponse, error)
	ListActions(context.Context, int32, int32, string) (*actions.ListActionsResponse, error)
	ListKasRegistryEntries(context.Context, int32, int32, string, handlers.SortOption) (*kasregistry.ListKeyAccessServersResponse, error)
	ListKasKeys(context.Context, int32, int32, policy.Algorithm, handlers.KasIdentifier, *bool, string, handlers.SortOption) (*kasregistry.ListKeysResponse, error)
	ListKeyMappings(context.Context, int32, int32, string, *kasregistry.KasKeyIdentifier) (*kasregistry.ListKeyMappingsResponse, error)
	ListProviderConfigs(context.Context, int32, int32) (*keymanagement.ListProviderConfigsResponse, error)
	GetBaseKey(context.Context) (*policy.SimpleKasKey, error)
}

// Load returns a snapshot even when individual inventories fail. Warnings indicate
// that it is incomplete and must not be used for mutations or absence audits.
func Load(ctx context.Context, h *handlers.Handler) (*console.Snapshot, error) {
	if h == nil || h.Direct() == nil {
		return nil, errors.New("inventory connection unavailable")
	}
	s, err := load(ctx, h)
	if err == nil {
		checkResourceIDs(s)
	}
	return s, err
}

// Some handlers interpret a non-UUID identifier as a name or FQN. Never
// authorize writes or report absence from ambiguous server identities.
func checkResourceIDs(s *console.Snapshot) {
	for _, n := range s.Nodes {
		if _, err := uuid.Parse(n.ID); err != nil {
			s.Warnings = append(s.Warnings, "Invalid resource ID in inventory")
			delete(s.Roots, "audit")
			return
		}
	}
}

type page[T any] struct {
	items      []T
	pagination *policy.PageResponse
}

// Pages use the server-provided cursor, rather than assuming full pages.
func collect[T any](ctx context.Context, fetch func(int32) (page[T], error)) ([]T, bool) {
	var all []T
	var offset int32
	var total int32 = -1
	for {
		if ctx.Err() != nil {
			return all, false
		}
		p, err := fetch(offset)
		if err != nil || p.pagination == nil {
			return all, false
		}
		currentTotal := p.pagination.GetTotal()
		end := int64(offset) + int64(len(p.items))
		if p.pagination.GetCurrentOffset() != offset || currentTotal < 0 || end > int64(currentTotal) || (total >= 0 && total != currentTotal) {
			return all, false
		}
		total = currentTotal
		next := p.pagination.GetNextOffset()
		if next == 0 {
			all = append(all, p.items...)
			return all, end == int64(total)
		}
		if len(p.items) == 0 || int64(next) != end || next >= total {
			return all, false
		}
		all = append(all, p.items...)
		offset = next
	}
}

func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
}

// Identifiers are used for subsequent mutations. Never silently change them.
func validID(s string) bool { return s != "" && utf8.ValidString(s) && safe(s) == s }
func validURI(s string) bool {
	if !validID(s) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

type builder struct {
	s             *console.Snapshot
	byID          map[string]string
	byKey         map[string]string
	ambiguousKeys map[string]bool
}

func newBuilder() *builder {
	b := &builder{s: &console.Snapshot{Nodes: map[string]*console.Node{}, Roots: map[string][]string{}}, byID: map[string]string{}, byKey: map[string]string{}, ambiguousKeys: map[string]bool{}}
	for _, k := range []string{"namespace", "attribute", "value", "mapping", "condition", "action", "kas", "key", "provider", "audit"} {
		b.s.Roots[k] = []string{}
	}
	return b
}
func (b *builder) warn(what string) {
	msg := what + " inventory incomplete"
	for _, w := range b.s.Warnings {
		if w == msg {
			return
		}
	}
	b.s.Warnings = append(b.s.Warnings, msg)
}
func (b *builder) add(kind, id, label, fqn string) *console.Node {
	if !validID(id) {
		b.warn(kind)
		return nil
	}
	ref := kind + ":" + id
	if b.s.Nodes[ref] != nil {
		b.warn(kind)
		return nil
	}
	if safe(fqn) != fqn {
		b.warn(kind + " FQN")
	}
	n := &console.Node{Ref: ref, Kind: kind, ID: id, Label: safe(label), FQN: safe(fqn)}
	if n.Label == "" {
		n.Label = id
	}
	b.s.Nodes[ref] = n
	b.s.Roots[kind] = append(b.s.Roots[kind], ref)
	b.byID[ref] = ref
	return n
}
func (b *builder) node(kind, id string) *console.Node { return b.s.Nodes[b.byID[kind+":"+id]] }
func appendUnique(items []string, s string) []string {
	for _, i := range items {
		if i == s {
			return items
		}
	}
	return append(items, s)
}
func (b *builder) parent(child, parent *console.Node, kind string) {
	if child == nil {
		return
	}
	if parent == nil {
		b.warn(kind)
		return
	}
	child.Parent = parent.Ref
	parent.Children = appendUnique(parent.Children, child.Ref)
}
func (b *builder) link(a, c *console.Node, kind string) {
	if a == nil || c == nil {
		b.warn(kind)
		return
	}
	a.Links = appendUnique(a.Links, c.Ref)
	c.Links = appendUnique(c.Links, a.Ref)
}
func keyIdentity(uri, kid string) string { return fmt.Sprintf("%d:%s%s", len(uri), uri, kid) }

func load(ctx context.Context, h inventory) (*console.Snapshot, error) {
	b := newBuilder()
	ns, ok := collect(ctx, func(o int32) (page[*policy.Namespace], error) {
		r, e := h.ListNamespaces(ctx, common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY, pageSize, o, "", handlers.SortOption{})
		if r == nil {
			return page[*policy.Namespace]{}, e
		}
		return page[*policy.Namespace]{r.GetNamespaces(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("namespace")
	}
	attrs, ok := collect(ctx, func(o int32) (page[*policy.Attribute], error) {
		r, e := h.ListAttributes(ctx, common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY, pageSize, o, "", handlers.SortOption{})
		if r == nil {
			return page[*policy.Attribute]{}, e
		}
		return page[*policy.Attribute]{r.GetAttributes(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("attribute")
	}
	mappings, ok := collect(ctx, func(o int32) (page[*policy.SubjectMapping], error) {
		r, e := h.ListSubjectMappings(ctx, pageSize, o, "", "", handlers.SortOption{})
		if r == nil {
			return page[*policy.SubjectMapping]{}, e
		}
		return page[*policy.SubjectMapping]{r.GetSubjectMappings(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("mapping")
	}
	conditions, ok := collect(ctx, func(o int32) (page[*policy.SubjectConditionSet], error) {
		r, e := h.ListSubjectConditionSets(ctx, pageSize, o, "", "", handlers.SortOption{})
		if r == nil {
			return page[*policy.SubjectConditionSet]{}, e
		}
		return page[*policy.SubjectConditionSet]{r.GetSubjectConditionSets(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("condition")
	}
	dynamicMappings, ok := collect(ctx, func(o int32) (page[*policy.DynamicValueMapping], error) {
		r, e := h.ListDynamicValueMappings(ctx, pageSize, o, "", "", handlers.SortOption{})
		if r == nil {
			return page[*policy.DynamicValueMapping]{}, e
		}
		return page[*policy.DynamicValueMapping]{r.GetDynamicValueMappings(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("dynamic value mapping")
	}
	acts, ok := collect(ctx, func(o int32) (page[*policy.Action], error) {
		r, e := h.ListActions(ctx, pageSize, o, "")
		if r == nil {
			return page[*policy.Action]{}, e
		}
		a := append([]*policy.Action{}, r.GetActionsStandard()...)
		a = append(a, r.GetActionsCustom()...)
		return page[*policy.Action]{a, r.GetPagination()}, e
	})
	if !ok {
		b.warn("action")
	}
	kas, ok := collect(ctx, func(o int32) (page[*policy.KeyAccessServer], error) {
		r, e := h.ListKasRegistryEntries(ctx, pageSize, o, "", handlers.SortOption{})
		if r == nil {
			return page[*policy.KeyAccessServer]{}, e
		}
		return page[*policy.KeyAccessServer]{r.GetKeyAccessServers(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("kas")
	}
	keys, ok := collect(ctx, func(o int32) (page[*policy.KasKey], error) {
		r, e := h.ListKasKeys(ctx, pageSize, o, policy.Algorithm_ALGORITHM_UNSPECIFIED, handlers.KasIdentifier{}, nil, "", handlers.SortOption{})
		if r == nil {
			return page[*policy.KasKey]{}, e
		}
		return page[*policy.KasKey]{r.GetKasKeys(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("key")
	}
	keymaps, ok := collect(ctx, func(o int32) (page[*kasregistry.KeyMapping], error) {
		r, e := h.ListKeyMappings(ctx, pageSize, o, "", nil)
		if r == nil {
			return page[*kasregistry.KeyMapping]{}, e
		}
		return page[*kasregistry.KeyMapping]{r.GetKeyMappings(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("key mapping")
	}
	providers, ok := collect(ctx, func(o int32) (page[*policy.KeyProviderConfig], error) {
		r, e := h.ListProviderConfigs(ctx, pageSize, o)
		if r == nil {
			return page[*policy.KeyProviderConfig]{}, e
		}
		return page[*policy.KeyProviderConfig]{r.GetProviderConfigs(), r.GetPagination()}, e
	})
	if !ok {
		b.warn("provider")
	}
	base, err := h.GetBaseKey(ctx)
	if err != nil {
		b.warn("base key")
		base = nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	b.build(ns, attrs, mappings, conditions, acts, kas, keys, keymaps, providers, base)
	b.markDynamicConditionUse(dynamicMappings)
	return b.finish(), nil
}
