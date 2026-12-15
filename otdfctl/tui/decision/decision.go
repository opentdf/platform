// Package decision evaluates a single resource through Authorization V2.
package decision

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/opentdf/platform/lib/identifier"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	authorizationv2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	"github.com/opentdf/platform/protocol/go/policy"
)

// ErrInvalidFQN indicates that a resource value FQN is missing or invalid.
var ErrInvalidFQN = errors.New("at least one valid attribute value FQN is required")

type authorizationHandler interface {
	AuthorizationGetDecision(context.Context, *authorizationv2.GetDecisionRequest) (*authorizationv2.GetDecisionResponse, error)
	AuthorizationGetEntitlements(context.Context, *authorizationv2.GetEntitlementsRequest) (*authorizationv2.GetEntitlementsResponse, error)
}

// Evaluate uses an email (containing @) or username (without @), an action
// name, and one or more attribute value FQNs. Tokens are not supported.
// ALLOW and DENY are reported only for explicit server decisions. Inventory
// mappings are context, not a claim about how the server reached its decision.
// If entitlements are unavailable, the decision and mapping context are still
// returned. Invalid value FQNs return ErrInvalidFQN before any authorization call.
func Evaluate(ctx context.Context, h *handlers.Handler, actor, action string, fqns []string, s *console.Snapshot) ([]string, error) {
	if h == nil {
		return nil, errors.New("authorization service unavailable")
	}
	return evaluate(ctx, h, actor, action, fqns, s)
}

func evaluate(ctx context.Context, h authorizationHandler, actor, action string, fqns []string, s *console.Snapshot) ([]string, error) {
	actor = strings.TrimSpace(actor)
	action = strings.TrimSpace(action)
	if actor == "" || action == "" {
		return nil, errors.New("email or username and action name are required")
	}
	if len(fqns) == 0 {
		return nil, ErrInvalidFQN
	}
	values := make([]string, len(fqns))
	for i, fqn := range fqns {
		values[i] = strings.TrimSpace(fqn)
		parsed, err := identifier.Parse[*identifier.FullyQualifiedAttribute](values[i])
		if err != nil || parsed.Value == "" || len(parsed.Namespace) > 253 {
			return nil, ErrInvalidFQN
		}
	}

	person := &entity.Entity{EphemeralId: "subject", Category: entity.Entity_CATEGORY_SUBJECT}
	if strings.Contains(actor, "@") {
		person.EntityType = &entity.Entity_EmailAddress{EmailAddress: actor}
	} else {
		person.EntityType = &entity.Entity_UserName{UserName: actor}
	}
	entityIdentifier := &authorizationv2.EntityIdentifier{Identifier: &authorizationv2.EntityIdentifier_EntityChain{
		EntityChain: &entity.EntityChain{EphemeralId: "chain", Entities: []*entity.Entity{person}},
	}}
	req := &authorizationv2.GetDecisionRequest{
		EntityIdentifier: entityIdentifier,
		Action:           &policy.Action{Name: action},
		Resource: &authorizationv2.Resource{EphemeralId: "resource", Resource: &authorizationv2.Resource_AttributeValues_{
			AttributeValues: &authorizationv2.Resource_AttributeValues{Fqns: values},
		}},
	}
	response, err := h.AuthorizationGetDecision(ctx, req)
	if err != nil {
		return nil, errors.New("authorization decision request failed")
	}
	if id := response.GetDecision().GetEphemeralResourceId(); id != "" && id != req.GetResource().GetEphemeralId() {
		return nil, errors.New("authorization server returned a decision for a different resource")
	}
	var result, verb string
	switch response.GetDecision().GetDecision() {
	case authorizationv2.Decision_DECISION_PERMIT:
		result, verb = "ALLOW", "allowed"
	case authorizationv2.Decision_DECISION_DENY:
		result, verb = "DENY", "denied"
	default:
		return nil, errors.New("authorization server returned no recognized decision")
	}
	entitlements, err := h.AuthorizationGetEntitlements(ctx, &authorizationv2.GetEntitlementsRequest{EntityIdentifier: entityIdentifier})

	quotedValues := make([]string, len(values))
	for i, fqn := range values {
		quotedValues[i] = safe(fqn)
	}
	lines := []string{"Decision: " + result,
		"The server " + verb + " " + safe(action) + " for " + safe(actor) + " on " + strings.Join(quotedValues, ", ") + ".",
	}
	obligations := append([]string(nil), response.GetDecision().GetRequiredObligations()...)
	slices.Sort(obligations)
	lines = append(lines, "  Fulfillable obligations: (none supplied)", "Required obligations")
	if len(obligations) == 0 {
		lines = append(lines, "  (none returned)")
	}
	for _, obligation := range obligations {
		lines = append(lines, "  "+safe(obligation))
	}
	lines = append(lines, "Entitlements")
	contextValues := append([]string(nil), values...)
	if err != nil || entitlements == nil {
		lines = append(lines, "  (unavailable)")
		return appendPolicyContext(lines, s, contextValues), nil
	}
	lines = append(lines, "  Values and actions the server returned for each entity:")
	count := 0
	for _, entitlement := range entitlements.GetEntitlements() {
		if entitlement == nil {
			continue
		}
		count++
		lines = append(lines, "  "+entityLabel(entitlement))
		byValue := entitlement.GetActionsPerAttributeValueFqn()
		keys := slices.Sorted(maps.Keys(byValue))
		if len(keys) == 0 {
			lines = append(lines, "    (no values returned)")
		}
		for _, fqn := range keys {
			contextValues = append(contextValues, fqn)
			actions := byValue[fqn].GetActions()
			names := make(actionList)
			for _, a := range actions {
				if a == nil {
					continue
				}
				ns := a.GetNamespace()
				var scope string
				if label := cmp.Or(ns.GetName(), ns.GetFqn()); label != "" {
					scope = safe(label)
				} else if ns.GetId() != "" {
					scope = quotedID(ns.GetId())
				}
				name := safe(a.GetName())
				if a.GetName() == "" {
					name = quotedID(a.GetId())
				}
				names.add(scope, name, cmp.Or(ns.GetId(), ns.GetFqn(), ns.GetName()))
			}
			lines = append(lines, "    Value: "+safe(fqn), "      Actions: "+names.render("(none returned)"))
		}
	}
	if count == 0 {
		lines = append(lines, "  (none returned)")
	}
	return appendPolicyContext(lines, s, contextValues), nil
}

func entityLabel(e *authorizationv2.EntityEntitlements) string {
	var category string
	switch e.GetEntityCategory() {
	case entity.Entity_CATEGORY_SUBJECT:
		category = "Subject"
	case entity.Entity_CATEGORY_ENVIRONMENT:
		category = "Environment"
	case entity.Entity_CATEGORY_UNSPECIFIED:
		category = "Unspecified entity"
	default:
		category = "Unknown entity"
	}
	if id := e.GetEphemeralId(); id != "" && !strings.EqualFold(category, id) {
		category += " " + quotedID(id)
	}
	return category
}

var uuid = regexp.MustCompile(`(?i)^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$`)

// Only the generated marker is non-ASCII. Never unescape a literal ellipsis.
func quotedID(id string) string {
	if uuid.MatchString(id) {
		return `"` + id[:8] + `…"`
	}
	return safe(id)
}

// Each label can represent more than one namespace. Retain the full scope
// identity until rendering, including when two IDs have the same short form.
type actionList map[string][]string

func (a actionList) add(scope, name, scopeID string) {
	if scope != "" {
		name = strings.TrimSuffix(scope, `"`) + " / " + strings.TrimPrefix(name, `"`)
	}
	a[name] = append(a[name], scopeID)
}

func (a actionList) render(empty string) string {
	var labels []string
	for _, name := range slices.Sorted(maps.Keys(a)) {
		scopes := a[name]
		slices.Sort(scopes)
		scopes = slices.Compact(scopes)
		if len(scopes) == 1 {
			labels = append(labels, name)
			continue
		}
		for i, id := range scopes {
			scope := "global"
			if id != "" {
				scope = quotedID(id)
			}
			if (i > 0 && quotedID(scopes[i-1]) == scope) || (i+1 < len(scopes) && quotedID(scopes[i+1]) == scope) {
				scope += " #" + strconv.Itoa(i+1)
			}
			labels = append(labels, name+" ("+scope+")")
		}
	}
	return cmp.Or(strings.Join(labels, ", "), empty)
}

func list(items []string, empty string) string {
	if len(items) == 0 {
		return empty
	}
	slices.Sort(items)
	return strings.Join(slices.Compact(items), ", ")
}

// Quote dynamic data as ASCII so controls, escape sequences and bidi marks
// cannot alter the terminal or forge lines.
func safe(value string) string { return strconv.QuoteToASCII(value) }

func appendPolicyContext(lines []string, s *console.Snapshot, fqns []string) []string {
	lines = append(lines, "Related mappings", "  Inventory only: mappings linked to requested or returned values.",
		"  These links do not show why the server made its decision.")
	if s == nil {
		return append(lines, "  (inventory unavailable)")
	}
	if len(s.Warnings) > 0 {
		lines = append(lines, "  (inventory incomplete)")
	}
	// Accept links in either direction, including incomplete inventories.
	values := make(map[string]string)
	byMapping := make(map[string][]string)
	for ref, n := range s.Nodes {
		if n == nil || n.Kind != "value" || n.FQN == "" {
			continue
		}
		for _, fqn := range fqns {
			if strings.EqualFold(fqn, n.FQN) {
				values[ref] = safe(n.FQN)
				for _, link := range n.Links {
					if m := s.Nodes[link]; m != nil && m.Kind == "mapping" {
						byMapping[link] = append(byMapping[link], values[ref])
					}
				}
				break
			}
		}
	}
	for ref, n := range s.Nodes {
		if n != nil && n.Kind == "mapping" {
			for _, link := range n.Links {
				if value, ok := values[link]; ok {
					byMapping[ref] = append(byMapping[ref], value)
				}
			}
		}
	}
	if len(byMapping) == 0 {
		return append(lines, "  (none found in inventory)")
	}
	for _, ref := range slices.Sorted(maps.Keys(byMapping)) {
		mapping := s.Nodes[ref]
		actions := make(actionList)
		var condition *console.Node
		for _, link := range mapping.Links {
			n := s.Nodes[link]
			if n == nil {
				continue
			}
			switch n.Kind {
			case "condition":
				condition = n
			case "action":
				name := cmp.Or(n.Label, n.ID)
				var scope string
				if n.NamespaceID == "" {
					name = strings.TrimPrefix(name, "global / ")
				} else if strings.HasPrefix(name, n.NamespaceID+" / ") {
					scope = quotedID(n.NamespaceID)
					name = strings.TrimPrefix(name, n.NamespaceID+" / ")
				} else if !strings.Contains(name, " / ") {
					scope = quotedID(n.NamespaceID)
				}
				actions.add(scope, quotedID(name), n.NamespaceID)
			}
		}
		lines = append(lines, "  Mapping "+quotedID(mapping.ID)+"  Value: "+list(byMapping[ref], "(unavailable)"),
			"    Actions: "+actions.render("(unavailable)"), "    Rule: "+mappingRule(condition))
	}
	return lines
}

func mappingRule(condition *console.Node) string {
	// Literal strings are already quoted. Escape printable non-ASCII without
	// re-escaping quotes, backslashes or controls inside them.
	var out strings.Builder
	for _, r := range console.CompactCondition(condition) {
		if r > 127 {
			escaped := strconv.QuoteRuneToASCII(r)
			out.WriteString(escaped[1 : len(escaped)-1])
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}
