package entityresolution_test

import (
	"context"
	"errors"
	"testing"

	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// noClaimsProvider mimics a provider (like keycloak) whose ResolveEntities fails on
// Entity_Claims entities. It echoes the user name for everything else.
type noClaimsProvider struct {
	stubERSProvider
	calls [][]*entity.Entity
}

func (p *noClaimsProvider) ResolveEntities(_ context.Context, req *ersV2.ResolveEntitiesRequest) (*ersV2.ResolveEntitiesResponse, error) {
	p.calls = append(p.calls, req.GetEntities())
	reps := make([]*ersV2.EntityRepresentation, 0, len(req.GetEntities()))
	for _, e := range req.GetEntities() {
		if e.GetClaims() != nil {
			return nil, errors.New("either email or username must be provided")
		}
		props, err := structpb.NewStruct(map[string]any{"username": e.GetUserName()})
		if err != nil {
			return nil, err
		}
		reps = append(reps, &ersV2.EntityRepresentation{
			OriginalId:      e.GetEphemeralId(),
			AdditionalProps: []*structpb.Struct{props},
		})
	}
	return &ersV2.ResolveEntitiesResponse{EntityRepresentations: reps}, nil
}

func TestWrapWithClaimsPassthrough(t *testing.T) {
	actor := makeSubjectClaimsEntity(t, map[string]any{"sub": "npe-client", "delegation_depth": 1})
	actor.EphemeralId = "tok-0-act-1"
	user := &entity.Entity{
		EphemeralId: "tok-0-user",
		EntityType:  &entity.Entity_UserName{UserName: "alice"},
		Category:    entity.Entity_CATEGORY_SUBJECT,
	}

	t.Run("base alone fails on claims entities", func(t *testing.T) {
		base := &noClaimsProvider{}
		_, err := base.ResolveEntities(t.Context(), &ersV2.ResolveEntitiesRequest{Entities: []*entity.Entity{user, actor}})
		require.Error(t, err)
	})

	t.Run("mixed request resolves claims locally and keeps order", func(t *testing.T) {
		base := &noClaimsProvider{}
		wrapped := pkgers.WrapWithClaimsPassthrough(base)

		resp, err := wrapped.ResolveEntities(t.Context(), &ersV2.ResolveEntitiesRequest{Entities: []*entity.Entity{user, actor}})
		require.NoError(t, err)
		reps := resp.GetEntityRepresentations()
		require.Len(t, reps, 2)

		assert.Equal(t, "tok-0-user", reps[0].GetOriginalId())
		assert.Equal(t, "alice", reps[0].GetAdditionalProps()[0].AsMap()["username"])

		assert.Equal(t, "tok-0-act-1", reps[1].GetOriginalId())
		actorProps := reps[1].GetAdditionalProps()[0].AsMap()
		assert.Equal(t, "npe-client", actorProps["sub"])
		assert.InDelta(t, 1, actorProps["delegation_depth"], 0)

		require.Len(t, base.calls, 1, "base gets one batched call")
		require.Len(t, base.calls[0], 1, "only the non-claims entity is forwarded")
		assert.Equal(t, "alice", base.calls[0][0].GetUserName())
	})

	t.Run("claims-only request never calls base", func(t *testing.T) {
		base := &noClaimsProvider{}
		wrapped := pkgers.WrapWithClaimsPassthrough(base)

		resp, err := wrapped.ResolveEntities(t.Context(), &ersV2.ResolveEntitiesRequest{Entities: []*entity.Entity{actor}})
		require.NoError(t, err)
		require.Len(t, resp.GetEntityRepresentations(), 1)
		assert.Empty(t, base.calls)
	})

	t.Run("empty ephemeral ids keep positional fallback ids", func(t *testing.T) {
		base := &noClaimsProvider{}
		wrapped := pkgers.WrapWithClaimsPassthrough(base)

		anonActor := makeSubjectClaimsEntity(t, map[string]any{"sub": "npe-client"})
		anonActor.EphemeralId = ""
		anonUser := &entity.Entity{EntityType: &entity.Entity_UserName{UserName: "alice"}}

		resp, err := wrapped.ResolveEntities(t.Context(), &ersV2.ResolveEntitiesRequest{Entities: []*entity.Entity{anonActor, anonUser}})
		require.NoError(t, err)
		reps := resp.GetEntityRepresentations()
		require.Len(t, reps, 2)
		assert.Equal(t, "entity_idx_0", reps[0].GetOriginalId())
		assert.Equal(t, "entity_idx_1", reps[1].GetOriginalId())
		assert.Empty(t, anonUser.GetEphemeralId(), "caller's entity must not be mutated")
	})

	t.Run("token chains and double wrapping pass through", func(t *testing.T) {
		base := &noClaimsProvider{}
		wrapped := pkgers.WrapWithClaimsPassthrough(base)
		assert.Same(t, wrapped, pkgers.WrapWithClaimsPassthrough(wrapped))

		resp, err := wrapped.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
			Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: "ignored"}},
		})
		require.NoError(t, err)
		require.Len(t, resp.GetEntityChains(), 1)
	})
}
