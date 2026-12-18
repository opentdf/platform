package manage

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

type keyMappingPlan struct {
	snapshot    *console.Snapshot
	form        *huh.Form
	key, target string
	approved    *mappingReview
}

type mappingReview struct{ key, target, keyID, targetID, kind, preview string }

// Never include URI credentials, paths, queries or fragments in a selection or review.
func mappingKeyIdentity(n *console.Node) (string, string, string) {
	name := n.KID
	if name == "" {
		name = n.Label
	}
	if strings.Contains(name, "://") {
		name = "Key"
	}
	host, origin := "", ""
	if u, err := url.Parse(n.KASURI); err == nil && u.Hostname() != "" && u.Scheme != "" {
		host = console.SafeText(u.Host)
		origin = u.Scheme + "://" + host
	}
	return console.SafeText(name), host, origin
}

// Leave space for the selection marker and a short collision suffix.
func mappingKeyLabel(n *console.Node) string {
	name, host, _ := mappingKeyIdentity(n)
	if host == "" {
		return ansi.Truncate(name, 48, "…")
	}
	return ansi.Truncate(name, 21, "…") + " · " + ansi.Truncate(host, 24, "…")
}

func mappingTargetLabel(n *console.Node) string {
	prefix := n.Kind + ": "
	return prefix + console.SafeText(inventoryLabelWidth(n, 48-len(prefix)))
}

func mappingTarget(n *console.Node) bool {
	return n != nil && oneOf(n.Kind, "namespace", "attribute", "value") && oneOf(n.Status, "", "active") && clean(n.ID)
}

// Refresh synchronously on selection changes so the second picker never
// offers an assignment belonging to the previous key.
type mappingKeyAccessor struct {
	plan    *keyMappingPlan
	targets []huh.Option[string]
	linked  map[string]map[string]bool
	field   *huh.Select[string]
}

func (a *mappingKeyAccessor) Get() string { return a.plan.key }
func (a *mappingKeyAccessor) Set(ref string) {
	if ref == a.plan.key {
		return
	}
	a.plan.key = ref
	var opts []huh.Option[string]
	for _, opt := range a.targets {
		if !a.linked[ref][opt.Value] {
			opts = append(opts, opt)
		}
	}
	if a.linked[ref][a.plan.target] {
		a.plan.target = opts[0].Value
	}
	disambiguateOptions(opts, 0, func(i int) string { return a.plan.snapshot.Nodes[opts[i].Value].ID })
	a.field.Options(opts...)
}

func newKeyMappingPlan(target *console.Node, s *console.Snapshot) (plan, error) {
	if s == nil || len(s.Warnings) != 0 {
		return nil, errInvalid
	}
	if target != nil {
		n := s.Nodes[target.Ref]
		if n == nil || n.Ref == "" || n.Ref != target.Ref || n.ID != target.ID || n.Kind != target.Kind ||
			n.Kind == "key" && (n.Status != target.Status || n.KID != target.KID || n.KASURI != target.KASURI) {
			return nil, errInvalid
		}
		target = n
	}
	p := &keyMappingPlan{snapshot: s}
	var keys, targets []huh.Option[string]
	linked := make(map[string]map[string]bool)
	addLink := func(key, target string) {
		if linked[key] == nil {
			linked[key] = map[string]bool{}
		}
		linked[key][target] = true
	}
	for ref, n := range s.Nodes {
		if n == nil || n.Ref != ref || ref == "" || !clean(n.ID) {
			continue
		}
		if mappingTarget(n) {
			targets = append(targets, huh.NewOption(mappingTargetLabel(n), ref))
			for _, k := range n.Links {
				if key := s.Nodes[k]; key != nil && key.Kind == "key" {
					addLink(k, ref)
				}
			}
		}
		if n.Kind == "key" && n.Status == "active" {
			keys = append(keys, huh.NewOption(mappingKeyLabel(n), ref))
			for _, t := range n.Links {
				if node := s.Nodes[t]; mappingTarget(node) && node.Ref == t && t != "" {
					addLink(ref, t)
				}
			}
		}
	}
	for _, choices := range [][]huh.Option[string]{targets, keys} {
		sort.Slice(choices, func(i, j int) bool {
			if choices[i].Key == choices[j].Key {
				return choices[i].Value < choices[j].Value
			}
			return choices[i].Key < choices[j].Key
		})
	}
	var opts []huh.Option[string]
	first := ""
	for _, opt := range keys {
		if len(linked[opt.Value]) >= len(targets) {
			continue
		}
		opts = append(opts, opt)
		if target == nil || first != "" {
			continue
		}
		k := s.Nodes[opt.Value]
		switch {
		case k.Ref == target.Ref, target.Kind == "kas" && k.Parent == target.Ref, mappingTarget(target) && !linked[k.Ref][target.Ref]:
			first = k.Ref
		}
	}
	if len(opts) == 0 || first == "" && target != nil && oneOf(target.Kind, "key", "kas") {
		return nil, errInvalid
	}
	if first == "" {
		first = opts[0].Value
	}

	if mappingTarget(target) {
		p.target = target.Ref
	}
	field := huh.NewSelect[string]().Title("Namespace, attribute or value").Value(&p.target).Height(4)
	accessor := &mappingKeyAccessor{plan: p, targets: targets, linked: linked, field: field}
	accessor.Set(first)
	disambiguateOptions(opts, 0, func(i int) string { return s.Nodes[opts[i].Value].ID })
	key := huh.NewSelect[string]().Title("Active key · KAS").Options(opts...).Accessor(accessor).Height(1 + min(3, len(opts)))
	p.form = huh.NewForm(huh.NewGroup(key, field))
	return p, nil
}

func (p *keyMappingPlan) Form() *huh.Form { return p.form }

func (p *keyMappingPlan) assignment() (*policyPlan, mappingReview, error) {
	t := p.snapshot.Nodes[p.target]
	a := &policyPlan{operation: "assign", snapshot: p.snapshot, target: t, key: p.key}
	if !mappingTarget(t) || t.Ref != p.target || p.target == "" || p.key == "" || a.validate() != nil {
		return nil, mappingReview{}, errInvalid
	}
	k := a.node(p.key, "key")
	if !clean(k.ID) || slices.Contains(k.Links, t.Ref) {
		return nil, mappingReview{}, errInvalid
	}
	name, _, origin := mappingKeyIdentity(k)
	if origin != "" {
		name += " · " + origin
	}
	path := policyFQN(t)
	if path == "" {
		path = policyDisplayName(t)
	}
	preview := fmt.Sprintf("Assign key %s (%s)\nto %s: %s (%s)", name, k.ID, t.Kind, console.SafeText(path), t.ID)
	return a, mappingReview{p.key, p.target, k.ID, t.ID, t.Kind, preview}, nil
}

func (p *keyMappingPlan) Preview() (string, error) {
	p.approved = nil
	_, r, err := p.assignment()
	if err != nil {
		return "", err
	}
	p.approved = &r
	return r.preview, nil
}

func (p *keyMappingPlan) Apply(ctx context.Context, h *handlers.Handler) error {
	return p.apply(ctx, h)
}

func (p *keyMappingPlan) apply(ctx context.Context, h policyHandler) error {
	a, r, err := p.assignment()
	if err != nil || p.approved == nil || *p.approved != r {
		return errInvalid
	}
	return a.execute(ctx, h)
}
