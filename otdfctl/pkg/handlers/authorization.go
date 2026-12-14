package handlers

import (
	"context"
	"errors"

	authorizationv2 "github.com/opentdf/platform/protocol/go/authorization/v2"
)

// AuthorizationGetDecision calls the Authorization V2 decision endpoint.
// Service errors are deliberately not exposed to terminal callers.
func (h *Handler) AuthorizationGetDecision(ctx context.Context, req *authorizationv2.GetDecisionRequest) (*authorizationv2.GetDecisionResponse, error) {
	if h == nil || h.sdk == nil || h.sdk.AuthorizationV2 == nil {
		return nil, errors.New("authorization service unavailable")
	}
	resp, err := h.sdk.AuthorizationV2.GetDecision(ctx, req)
	if err != nil {
		return nil, errors.New("authorization decision request failed")
	}
	return resp, nil
}

// AuthorizationGetEntitlements calls the Authorization V2 entitlement endpoint.
// Service errors are deliberately not exposed to terminal callers.
func (h *Handler) AuthorizationGetEntitlements(ctx context.Context, req *authorizationv2.GetEntitlementsRequest) (*authorizationv2.GetEntitlementsResponse, error) {
	if h == nil || h.sdk == nil || h.sdk.AuthorizationV2 == nil {
		return nil, errors.New("authorization service unavailable")
	}
	resp, err := h.sdk.AuthorizationV2.GetEntitlements(ctx, req)
	if err != nil {
		return nil, errors.New("authorization entitlements request failed")
	}
	return resp, nil
}
