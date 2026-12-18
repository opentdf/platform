package handlers

import (
	"context"
	"errors"
	"testing"

	authorizationv2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/sdkconnect"
	"github.com/stretchr/testify/require"
)

type fakeAuthorizationV2 struct {
	sdkconnect.AuthorizationServiceClientV2
	checkContext    func(context.Context)
	decisionReq     *authorizationv2.GetDecisionRequest
	entitlementsReq *authorizationv2.GetEntitlementsRequest
	decision        *authorizationv2.GetDecisionResponse
	entitlements    *authorizationv2.GetEntitlementsResponse
	err             error
}

func (f *fakeAuthorizationV2) GetDecision(ctx context.Context, req *authorizationv2.GetDecisionRequest) (*authorizationv2.GetDecisionResponse, error) {
	f.checkContext(ctx)
	f.decisionReq = req
	return f.decision, f.err
}

func (f *fakeAuthorizationV2) GetEntitlements(ctx context.Context, req *authorizationv2.GetEntitlementsRequest) (*authorizationv2.GetEntitlementsResponse, error) {
	f.checkContext(ctx)
	f.entitlementsReq = req
	return f.entitlements, f.err
}

func TestAuthorizationAdapter(t *testing.T) {
	fake := &fakeAuthorizationV2{decision: &authorizationv2.GetDecisionResponse{}, entitlements: &authorizationv2.GetEntitlementsResponse{}}
	h := &Handler{sdk: &sdk.SDK{AuthorizationV2: fake}}
	ctx := t.Context()
	fake.checkContext = func(got context.Context) { require.Same(t, ctx, got) }
	decisionReq := &authorizationv2.GetDecisionRequest{}
	decision, err := h.AuthorizationGetDecision(ctx, decisionReq)
	require.NoError(t, err)
	require.Same(t, fake.decision, decision)
	require.Same(t, decisionReq, fake.decisionReq)
	entitlementsReq := &authorizationv2.GetEntitlementsRequest{}
	entitlements, err := h.AuthorizationGetEntitlements(ctx, entitlementsReq)
	require.NoError(t, err)
	require.Same(t, fake.entitlements, entitlements)
	require.Same(t, entitlementsReq, fake.entitlementsReq)

	fake.err = errors.New("bearer secret")
	decision, err = h.AuthorizationGetDecision(ctx, decisionReq)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
	require.Nil(t, decision)
	entitlements, err = h.AuthorizationGetEntitlements(ctx, entitlementsReq)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
	require.Nil(t, entitlements)
}

func TestAuthorizationAdapterUnavailable(t *testing.T) {
	for _, h := range []*Handler{nil, {}, {sdk: &sdk.SDK{}}} {
		_, err := h.AuthorizationGetDecision(t.Context(), &authorizationv2.GetDecisionRequest{})
		require.ErrorContains(t, err, "unavailable")
		_, err = h.AuthorizationGetEntitlements(t.Context(), &authorizationv2.GetEntitlementsRequest{})
		require.ErrorContains(t, err, "unavailable")
	}
}
