package authz

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/service/pkg/auth"
)

// ClaimsRoleProvider extracts roles using Platform-owned claims.
type ClaimsRoleProvider interface {
	RolesFromClaims(context.Context, auth.Claims, RoleRequest) ([]string, error)
}

type claimsRoleAdapter struct{ provider ClaimsRoleProvider }

// AdaptClaimsRoleProvider connects a claims provider to the existing role-provider
// options and factories without requiring callers to import a JWT library.
func AdaptClaimsRoleProvider(provider ClaimsRoleProvider) RoleProvider {
	if provider == nil {
		return nil
	}
	return claimsRoleAdapter{provider: provider}
}

func (a claimsRoleAdapter) Roles(ctx context.Context, token jwt.Token, req RoleRequest) ([]string, error) {
	if token == nil {
		return nil, errors.New("role provider requires authenticated claims")
	}
	payload, err := json.Marshal(token)
	if err != nil {
		return nil, err
	}
	claims, err := auth.ParseClaimsJSON(payload)
	if err != nil {
		return nil, err
	}
	return a.provider.RolesFromClaims(ctx, claims, req)
}
