package entityresolution

import (
	"context"
	"fmt"
	"strconv"

	"connectrpc.com/connect/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	ent "github.com/opentdf/platform/service/entity"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// WrapWithClaimsPassthrough wraps a v2 ERS Provider whose ResolveEntities cannot
// handle Entity_Claims entities (for example the keycloak provider). Claims
// entities are resolved locally: their claims become the entity representation
// as-is, the same way the claims provider resolves them. All other entities go
// to base in one batch, and the merged response keeps the request order.
//
// Chain transformers such as the delegation transformer emit actor entities as
// Entity_Claims. Wrap a provider with this when it lacks Claims support and chain
// transformers are configured.
//
// Security note: Claims entities in a caller-supplied entity chain are also
// resolved as-is. Callers that can submit entity chains directly can then assert
// claims for those entities, which is the same trust model as the claims provider.
func WrapWithClaimsPassthrough(base Provider) Provider {
	if base == nil {
		return nil
	}
	if _, already := base.(*claimsPassthroughProvider); already {
		return base
	}
	return &claimsPassthroughProvider{base: base}
}

type claimsPassthroughProvider struct {
	base Provider
}

func (p *claimsPassthroughProvider) CreateEntityChainsFromTokens(
	ctx context.Context,
	req *ersV2.CreateEntityChainsFromTokensRequest,
) (*ersV2.CreateEntityChainsFromTokensResponse, error) {
	return p.base.CreateEntityChainsFromTokens(ctx, req)
}

func (p *claimsPassthroughProvider) ResolveEntities(
	ctx context.Context,
	req *ersV2.ResolveEntitiesRequest,
) (*ersV2.ResolveEntitiesResponse, error) {
	entities := req.GetEntities()

	results := make([]*ersV2.EntityRepresentation, len(entities))
	forwarded := make([]*entity.Entity, 0, len(entities))
	forwardedIdx := make([]int, 0, len(entities))

	for idx, e := range entities {
		originalID := e.GetEphemeralId()
		if originalID == "" {
			// Keep the fallback ID the base provider would have used for this position.
			originalID = ent.EntityIDPrefix + strconv.Itoa(idx)
		}

		if _, isClaims := e.GetEntityType().(*entity.Entity_Claims); !isClaims {
			if e.GetEphemeralId() == "" {
				clone, ok := proto.Clone(e).(*entity.Entity)
				if !ok {
					return nil, connect.NewError(connect.CodeInternal, "failed to clone entity")
				}
				clone.EphemeralId = originalID
				e = clone
			}
			forwarded = append(forwarded, e)
			forwardedIdx = append(forwardedIdx, idx)
			continue
		}

		claimsStruct := &structpb.Struct{}
		if claims := e.GetClaims(); claims != nil {
			if err := claims.UnmarshalTo(claimsStruct); err != nil {
				cause := fmt.Errorf("error unpacking claims for entity %q: %w", originalID, err)
				return nil, connect.NewError(connect.CodeInvalidArgument, cause.Error()).WithCause(cause)
			}
		}
		results[idx] = &ersV2.EntityRepresentation{
			OriginalId:      originalID,
			AdditionalProps: []*structpb.Struct{claimsStruct},
		}
	}

	if len(forwarded) == 0 {
		return &ersV2.ResolveEntitiesResponse{EntityRepresentations: results}, nil
	}
	if len(forwarded) == len(entities) {
		return p.base.ResolveEntities(ctx, req)
	}

	baseResp, err := p.base.ResolveEntities(ctx, &ersV2.ResolveEntitiesRequest{Entities: forwarded})
	if err != nil {
		return nil, err
	}
	baseReps := baseResp.GetEntityRepresentations()

	if len(baseReps) == len(forwarded) {
		for i, rep := range baseReps {
			results[forwardedIdx[i]] = rep
		}
		return &ersV2.ResolveEntitiesResponse{EntityRepresentations: results}, nil
	}

	// The base provider returned a different number of representations than it
	// was sent, so positions cannot be matched. Representations are keyed by
	// OriginalId, so return the base results followed by the local ones.
	merged := make([]*ersV2.EntityRepresentation, 0, len(baseReps)+len(entities)-len(forwarded))
	merged = append(merged, baseReps...)
	for _, rep := range results {
		if rep != nil {
			merged = append(merged, rep)
		}
	}
	return &ersV2.ResolveEntitiesResponse{EntityRepresentations: merged}, nil
}
