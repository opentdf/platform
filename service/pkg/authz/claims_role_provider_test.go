package authz_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/pkg/authz"
	"github.com/stretchr/testify/require"
)

type claimRoles struct{}

func (claimRoles) RolesFromClaims(_ context.Context, claims auth.Claims, _ authz.RoleRequest) ([]string, error) {
	raw, ok := claims.Claim("roles")
	if !ok {
		return nil, nil
	}
	var roles []string
	err := json.Unmarshal(raw, &roles)
	return roles, err
}

func TestClaimsRoleProviderCompatibility(t *testing.T) {
	token := jwt.New()
	require.NoError(t, token.Set("roles", []string{"reader"}))
	provider := authz.AdaptClaimsRoleProvider(claimRoles{})
	roles, err := provider.Roles(t.Context(), token, authz.RoleRequest{})
	require.NoError(t, err)
	require.Equal(t, []string{"reader"}, roles)
	_, err = provider.Roles(t.Context(), nil, authz.RoleRequest{})
	require.Error(t, err)
}
