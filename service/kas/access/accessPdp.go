package access

import (
	"context"
	"errors"
	"log/slog"
	"strconv"

	"connectrpc.com/connect/v2"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/internal/connectcompat"
	"github.com/opentdf/platform/service/policy/actions"
	"github.com/opentdf/platform/service/tracing"
)

const (
	ErrPolicyDissemInvalid     = Error("policy dissem invalid")
	ErrDecisionUnexpected      = Error("authorization decision unexpected")
	ErrDecisionCountUnexpected = Error("authorization decision count unexpected")
)

// Sanitized cause-class vocabulary surfaced in client-facing rewrap error
// messages and in InfoContext log lines. Stable strings; greppable; safe to
// emit at info level (no resource attributes, no client identifiers, no FQNs).
const (
	// 4xx: routine denials. Default for any unknown access-evaluation error.
	AccessErrCategoryPDPDenied = "pdp-denied"
	// 5xx: the authorization service did not answer (transport / availability).
	AccessErrCategoryAuthServiceUnavailable = "auth-service-unavailable"
	// 5xx: our context was cancelled or timed out before we got an answer.
	AccessErrCategoryContextCancelled = "context-cancelled"
)

// classifyAccessError maps an error from canAccess / GetDecision into a
// sanitized category tag and a flag indicating whether it represents an
// internal/infrastructure failure (5xx) rather than a routine denial (4xx).
//
// Default to 403: misclassifying a denial as 500 pages oncall on every
// failed rewrap. Only mark internal for clear transport-level failures.
func classifyAccessError(ctx context.Context, err error) (string, bool) {
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		return AccessErrCategoryContextCancelled, true
	}
	switch connectcompat.CodeOf(err) { //nolint:exhaustive // transport-level codes only; everything else defaults to a denial
	case connect.CodeUnavailable,
		connect.CodeDeadlineExceeded,
		connect.CodeCanceled,
		connect.CodeResourceExhausted,
		connect.CodeAborted:
		return AccessErrCategoryAuthServiceUnavailable, true
	}
	return AccessErrCategoryPDPDenied, false
}

var decryptAction = &policy.Action{
	Name: actions.ActionNameRead,
}

type PDPAccessResult struct {
	Access              bool
	Error               error
	Policy              *Policy
	RequiredObligations []string
	Decision            *authzV2.ResourceDecision
}

func (p *Provider) canAccess(ctx context.Context, token *entity.Token, policies []*Policy, fulfillableObligationFQNs []string) ([]PDPAccessResult, error) {
	var res []PDPAccessResult
	var resources []*authzV2.Resource
	idPolicyMap := make(map[string]*Policy)
	for i, policy := range policies {
		if len(policy.Body.Dissem) > 0 {
			// TODO: Move dissems check to the getdecisions endpoint
			p.Logger.Error("dissems check is not enabled in v2 platform kas")
		}
		if len(policy.Body.DataAttributes) > 0 {
			id := "rewrap-" + strconv.Itoa(i)
			attrValueFqns := make([]string, len(policy.Body.DataAttributes))
			for idx, attr := range policy.Body.DataAttributes {
				attrValueFqns[idx] = attr.URI
			}
			resources = append(resources, &authzV2.Resource{
				EphemeralId: id,
				Resource: &authzV2.Resource_AttributeValues_{
					AttributeValues: &authzV2.Resource_AttributeValues{
						Fqns: attrValueFqns,
					},
				},
			})
			idPolicyMap[id] = policy
		} else {
			res = append(res, PDPAccessResult{
				Access: true,
				Policy: policy,
				Decision: &authzV2.ResourceDecision{
					Decision: authzV2.Decision_DECISION_PERMIT,
				},
			})
		}
	}

	// If no data attributes were found in any policies, return early with the results
	// instead of roundtripping to get a decision on no resources
	if len(resources) == 0 {
		p.Logger.DebugContext(ctx, "no resources to check")
		return res, nil
	}

	ctx, span := p.Start(ctx, "checkAttributes")
	defer span.End()

	resourceDecisions, err := p.checkAttributes(ctx, resources, token, fulfillableObligationFQNs)
	if err != nil {
		return nil, err
	}

	for _, decision := range resourceDecisions {
		policy, ok := idPolicyMap[decision.GetEphemeralResourceId()]
		if !ok { // this really should not happen
			p.Logger.WarnContext(ctx, "unexpected ephemeral resource id not mapped to a policy")
			continue
		}
		res = append(res, PDPAccessResult{
			Policy:              policy,
			Access:              decision.GetDecision() == authzV2.Decision_DECISION_PERMIT,
			RequiredObligations: decision.GetRequiredObligations(),
			Decision:            decision,
		})
	}

	return res, nil
}

// checkAttributes makes authorization service GetDecision requests to check access to resources
func (p *Provider) checkAttributes(ctx context.Context, resources []*authzV2.Resource, ent *entity.Token, fulfillableObligationFQNs []string) ([]*authzV2.ResourceDecision, error) {
	ctx = tracing.InjectTraceContext(ctx)

	// If only one resource, prefer singular endpoint
	if len(resources) == 1 {
		req := &authzV2.GetDecisionRequest{
			EntityIdentifier: &authzV2.EntityIdentifier{
				Identifier: &authzV2.EntityIdentifier_Token{Token: ent},
			},
			Action:                    decryptAction,
			Resource:                  resources[0],
			FulfillableObligationFqns: fulfillableObligationFQNs,
		}
		dr, err := p.SDK.AuthorizationV2.GetDecision(ctx, req)
		if err != nil {
			category, _ := classifyAccessError(ctx, err)
			p.Logger.InfoContext(
				ctx,
				"get decision failed",
				slog.String("category", category),
				slog.String("code", connectcompat.CodeOf(err).String()),
				slog.Int("resources", 1),
			)
			p.Logger.DebugContext(
				ctx,
				"get decision failed: details",
				slog.String("category", category),
				slog.Any("error", err),
				slog.Any("fulfillable_obligation_fqns", fulfillableObligationFQNs),
				slog.Any("resource", resources[0]),
			)
			return nil, errors.Join(ErrDecisionUnexpected, err)
		}
		return []*authzV2.ResourceDecision{dr.GetDecision()}, nil
	}

	// If more than one resource, use the optimized bulk endpoint
	req := &authzV2.GetDecisionMultiResourceRequest{
		EntityIdentifier: &authzV2.EntityIdentifier{
			Identifier: &authzV2.EntityIdentifier_Token{Token: ent},
		},
		Action:                    decryptAction,
		Resources:                 resources,
		FulfillableObligationFqns: fulfillableObligationFQNs,
	}

	dr, err := p.SDK.AuthorizationV2.GetDecisionMultiResource(ctx, req)
	if err != nil {
		category, _ := classifyAccessError(ctx, err)
		p.Logger.InfoContext(
			ctx,
			"get multi-resource decision failed",
			slog.String("category", category),
			slog.String("code", connectcompat.CodeOf(err).String()),
			slog.Int("resources", len(resources)),
		)
		p.Logger.DebugContext(
			ctx,
			"get multi-resource decision failed: details",
			slog.String("category", category),
			slog.Any("error", err),
			slog.Any("fulfillable_obligation_fqns", fulfillableObligationFQNs),
			slog.Any("resources", resources),
		)
		return nil, errors.Join(ErrDecisionUnexpected, err)
	}
	return dr.GetResourceDecisions(), nil
}
