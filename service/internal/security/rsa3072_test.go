package security

import (
	"encoding/hex"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/require"
)

func TestRSA3072Providers(t *testing.T) {
	pair, err := ocrypto.NewKeyPair(ocrypto.RSA3072Key)
	require.NoError(t, err)
	priv, err := pair.PrivateKeyInPemFormat()
	require.NoError(t, err)
	pub, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	enc, err := ocrypto.FromPublicPEM(pub)
	require.NoError(t, err)
	plaintext := []byte("0123456789abcdef0123456789abcdef")
	ciphertext, err := enc.Encrypt(plaintext)
	require.NoError(t, err)

	t.Run("in process", func(t *testing.T) {
		dir := t.TempDir()
		crypto, err := NewStandardCrypto(StandardConfig{Keys: []KeyPairInfo{{
			Algorithm:   AlgorithmRSA3072,
			KID:         "rsa3072",
			Private:     writeTempFile(t, dir, "private.pem", priv),
			Certificate: writeTempFile(t, dir, "public.pem", pub),
		}}})
		require.NoError(t, err)
		provider := NewSecurityProviderAdapter(crypto, []string{"rsa3072"}, nil)
		t.Cleanup(provider.Close)
		keys, err := provider.ListKeys(t.Context())
		require.NoError(t, err)
		require.Len(t, keys, 1)
		details, err := provider.FindKeyByAlgorithm(t.Context(), AlgorithmRSA3072, false)
		require.NoError(t, err)
		require.Equal(t, ocrypto.RSA3072Key, details.Algorithm())
		byID, err := provider.FindKeyByID(t.Context(), details.ID())
		require.NoError(t, err)
		require.Equal(t, ocrypto.RSA3072Key, byID.Algorithm())
		jwk, err := details.ExportPublicKey(t.Context(), trust.KeyTypeJWK)
		require.NoError(t, err)
		require.Contains(t, jwk, `"RSA"`)
		protected, err := provider.Decrypt(t.Context(), details, ciphertext, nil)
		require.NoError(t, err)
		require.Equal(t, plaintext, exportProtectedKey(t, protected))
	})

	t.Run("basic manager", func(t *testing.T) {
		log := logger.CreateTestLogger()
		rootKey := []byte("0123456789abcdef0123456789abcdef")
		wrapped, err := wrapKeyWithAESGCM([]byte(priv), rootKey)
		require.NoError(t, err)
		manager, err := NewBasicManager(log, newTestCache(t, log), hex.EncodeToString(rootKey))
		require.NoError(t, err)
		details := new(MockKeyDetails)
		details.On("ID").Return(trust.KeyIdentifier("rsa3072"))
		details.On("Algorithm").Return(AlgorithmRSA3072)
		details.On("ExportPrivateKey").Return(&trust.PrivateKey{WrappedKey: wrapped}, nil)
		protected, err := manager.Decrypt(t.Context(), details, ciphertext, nil)
		require.NoError(t, err)
		require.Equal(t, plaintext, exportProtectedKey(t, protected))
		require.Contains(t, BasicManagerSupportedAlgorithms, ocrypto.RSA3072Key)
		details.AssertExpectations(t)
	})
}
