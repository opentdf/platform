package sdk_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/sdk"
	"github.com/stretchr/testify/require"
)

// An external caller continues to compile with the released v2 option type.
var _ func(jwk.Key) sdk.Option = sdk.WithDPoPJWK

func TestLegacyJWKOption(t *testing.T) {
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := jwk.FromRaw(raw)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.ES256))
	client, err := sdk.NewDPoPValidationHTTPClient(nil, sdk.WithDPoPJWK(key))
	require.NoError(t, err)
	require.NotNil(t, client)
}

func TestLegacyAssertionJWK(t *testing.T) {
	key, err := jwk.FromRaw([]byte("01234567890123456789012345678901"))
	require.NoError(t, err)
	assertion := sdk.Assertion{}
	require.NoError(t, assertion.Sign("hash", "signature", sdk.AssertionKey{Alg: sdk.AssertionKeyAlgHS256, Key: key}))
	hash, signature, err := assertion.Verify(sdk.AssertionKey{Alg: sdk.AssertionKeyAlgHS256, Key: key})
	require.NoError(t, err)
	require.Equal(t, "hash", hash)
	require.Equal(t, "signature", signature)
}
