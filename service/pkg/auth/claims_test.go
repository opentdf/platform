package auth_test

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/service/pkg/auth"
	"github.com/stretchr/testify/require"
)

func TestClaimsSnapshotAndLegacyContext(t *testing.T) {
	token := jwt.New()
	require.NoError(t, token.Set("sub", "alice"))
	require.NoError(t, token.Set("roles", []string{"reader"}))
	require.NoError(t, token.Set("nullable", nil))
	ctx := auth.ContextWithAuthNInfo(t.Context(), nil, token, "raw")
	claims, ok := auth.ClaimsFromContext(ctx)
	require.True(t, ok)
	require.Equal(t, "alice", claims.Subject())
	data, ok := claims.Claim("roles")
	require.True(t, ok)
	data[0] = 'x'
	again, _ := claims.Claim("roles")
	require.JSONEq(t, `["reader"]`, string(again))
	require.NoError(t, token.Set("roles", []string{"admin"}))
	again, _ = claims.Claim("roles")
	require.JSONEq(t, `["reader"]`, string(again))
	null, ok := claims.Claim("nullable")
	require.True(t, ok)
	require.JSONEq(t, "null", string(null))
	_, ok = claims.Claim("absent")
	require.False(t, ok)
	_, ok = auth.ClaimsFromContext(t.Context())
	require.False(t, ok)
}
