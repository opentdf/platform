// Package decision evaluates a single resource through Authorization V2.
package decision

import (
	"context"
	"errors"
	"sort"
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
	actorKind := "username"
	if strings.Contains(actor, "@") {
		actorKind = "email"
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
	var result string
	switch response.GetDecision().GetDecision() {
	case authorizationv2.Decision_DECISION_PERMIT:
		result = "ALLOW"
	case authorizationv2.Decision_DECISION_DENY:
		result = "DENY"
	default:
		return nil, errors.New("authorization server returned no recognized decision")
	}
	entitlements, err := h.AuthorizationGetEntitlements(ctx, &authorizationv2.GetEntitlementsRequest{EntityIdentifier: entityIdentifier})

	lines := []string{"Decision: " + result, "Entity (" + actorKind + "): " + safe(actor), "Action: " + safe(action), "Fulfillable obligations: (none supplied)", "Resource values:"}
	for _, fqn := range values {
		lines = append(lines, "  "+safe(fqn))
	}
	obligations := append([]string(nil), response.GetDecision().GetRequiredObligations()...)
	sort.Strings(obligations)
	lines = append(lines, "Required obligations:")
	if len(obligations) == 0 {
		lines = append(lines, "  (none returned)")
	}
	for _, obligation := range obligations {
		lines = append(lines, "  "+safe(obligation))
	}
	contextValues := append([]string(nil), values...)
	if err != nil || entitlements == nil {
		lines = append(lines, "Entitlements: unavailable")
		return appendPolicyContext(lines, s, contextValues), nil
	}
	lines = append(lines, "Entitlements (returned by server):")
	count := 0
	for _, entitlement := range entitlements.GetEntitlements() {
		if entitlement == nil {
			continue
		}
		count++
		lines = append(lines, "  entity_id="+safe(entitlement.GetEphemeralId())+" category="+safe(entitlement.GetEntityCategory().String()))
		keys := make([]string, 0, len(entitlement.GetActionsPerAttributeValueFqn()))
		for fqn := range entitlement.GetActionsPerAttributeValueFqn() {
			keys = append(keys, fqn)
		}
		sort.Strings(keys)
		if len(keys) == 0 {
			lines = append(lines, "    (no values returned)")
		}
		for _, fqn := range keys {
			contextValues = append(contextValues, fqn)
			actions := entitlement.GetActionsPerAttributeValueFqn()[fqn].GetActions()
			names := make([]string, 0, len(actions))
			for _, a := range actions {
				if a != nil {
					name := "name=" + safe(a.GetName())
					if ns := a.GetNamespace(); ns != nil {
						name += " namespace_id=" + safe(ns.GetId()) + " namespace_fqn=" + safe(ns.GetFqn()) + " namespace_name=" + safe(ns.GetName())
					}
					names = append(names, name)
				}
			}
			sort.Strings(names)
			lines = append(lines, "    value="+safe(fqn)+" actions=["+strings.Join(names, ", ")+"]")
		}
	}
	if count == 0 {
		lines = append(lines, "  (none returned)")
	}
	return appendPolicyContext(lines, s, contextValues), nil
}

// Quote dynamic data as ASCII so controls, escape sequences and bidi marks
// cannot alter the terminal or forge lines.
func safe(value string) string { return strconv.QuoteToASCII(value) }

func appendPolicyContext(lines []string, s *console.Snapshot, fqns []string) []string {
	lines = append(lines, "Related policy mappings (inventory context only; not decision explanations):")
	if s == nil {
		return append(lines, "  (inventory unavailable)")
	}
	if len(s.Warnings) > 0 {
		lines = append(lines, "  (inventory incomplete)")
	}
	valueRefs := make(map[string]bool)
	for ref, n := range s.Nodes {
		if n == nil || n.Kind != "value" || n.FQN == "" {
			continue
		}
		for _, fqn := range fqns {
			if strings.EqualFold(fqn, n.FQN) {
				valueRefs[ref] = true
				break
			}
		}
	}
	mappingRefs := make(map[string]bool)
	for ref, n := range s.Nodes {
		if n == nil {
			continue
		}
		if n.Kind == "mapping" {
			for _, link := range n.Links {
				if valueRefs[link] {
					mappingRefs[ref] = true
				}
			}
		}
		if valueRefs[ref] {
			for _, link := range n.Links {
				if linked := s.Nodes[link]; linked != nil && linked.Kind == "mapping" {
					mappingRefs[link] = true
				}
			}
		}
	}
	refs := make([]string, 0, len(mappingRefs))
	for ref := range mappingRefs {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	if len(refs) == 0 {
		return append(lines, "  (none found in inventory)")
	}
	for _, ref := range refs {
		mapping := s.Nodes[ref]
		lines = append(lines, "  mapping id="+safe(mapping.ID)+" label="+safe(mapping.Label))
		for _, detail := range mapping.Details {
			lines = append(lines, "    detail="+safe(detail))
		}
		links := append([]string(nil), mapping.Links...)
		sort.Strings(links)
		for _, link := range links {
			n := s.Nodes[link]
			if n == nil || (n.Kind != "condition" && n.Kind != "action" && n.Kind != "value") {
				continue
			}
			lines = append(lines, "    "+n.Kind+" id="+safe(n.ID)+" label="+safe(n.Label)+" fqn="+safe(n.FQN))
			for _, detail := range n.Details {
				lines = append(lines, "      detail="+safe(detail))
			}
		}
	}
	return lines
}
