package access

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

func TestPublicKeyRSA3072(t *testing.T) {
	pair, err := ocrypto.NewKeyPair(ocrypto.RSA3072Key)
	require.NoError(t, err)
	priv, err := pair.PrivateKeyInPemFormat()
	require.NoError(t, err)
	pub, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "public.pem")
	require.NoError(t, os.WriteFile(privatePath, []byte(priv), 0o600))
	require.NoError(t, os.WriteFile(publicPath, []byte(pub), 0o600))
	crypto, err := security.NewStandardCrypto(security.StandardConfig{Keys: []security.KeyPairInfo{{
		KID: "rsa3072", Algorithm: security.AlgorithmRSA3072, Private: privatePath, Certificate: publicPath,
	}}})
	require.NoError(t, err)
	provider := security.NewSecurityProviderAdapter(crypto, []string{"rsa3072"}, nil)
	t.Cleanup(provider.Close)
	kas := Provider{
		KeyDelegator: trust.NewDelegatingKeyService(provider, logger.CreateTestLogger(), nil),
		Logger:       logger.CreateTestLogger(),
		Tracer:       noop.NewTracerProvider().Tracer(""),
	}
	for _, format := range []string{"", "pkcs8", "jwk"} {
		t.Run(format, func(t *testing.T) {
			response, err := kas.PublicKey(t.Context(), &kaspb.PublicKeyRequest{Algorithm: security.AlgorithmRSA3072, Fmt: format})
			require.NoError(t, err)
			require.Equal(t, "rsa3072", response.GetKid())
			if format == "jwk" {
				require.Contains(t, response.GetPublicKey(), `"RSA"`)
			} else {
				require.Equal(t, pub, response.GetPublicKey())
			}
		})
	}
	legacy, err := kas.LegacyPublicKey(t.Context(), &kaspb.LegacyPublicKeyRequest{Algorithm: security.AlgorithmRSA3072})
	require.NoError(t, err)
	require.Equal(t, pub, legacy.GetValue())
}

// MockKeyDetails is a test implementation of KeyDetails
type MockKeyDetails struct {
	id        trust.KeyIdentifier
	algorithm string
	legacy    bool
	certData  string
	pemData   string
	jwkData   string
}

// Mode is a mock implementation of the Mode method required by the trust.KeyDetails interface.
func (m *MockKeyDetails) System() string {
	// Return a default or mock mode value
	return "mock-mode"
}

func (m *MockKeyDetails) ID() trust.KeyIdentifier {
	return m.id
}

func (m *MockKeyDetails) Algorithm() ocrypto.KeyType {
	return ocrypto.KeyType(m.algorithm)
}

func (m *MockKeyDetails) IsLegacy() bool {
	return m.legacy
}

func (m *MockKeyDetails) ExportPrivateKey(_ context.Context) (*trust.PrivateKey, error) {
	return nil, errors.New("not implemented for tests")
}

func (m *MockKeyDetails) ExportPublicKey(_ context.Context, format trust.KeyType) (string, error) {
	switch format {
	case trust.KeyTypeJWK:
		if m.jwkData == "" {
			return "", errors.New("JWK data not available")
		}
		return m.jwkData, nil
	case trust.KeyTypePKCS8:
		if m.pemData == "" {
			return "", errors.New("PEM data not available")
		}
		return m.pemData, nil
	default:
		return "", errors.New("unsupported format")
	}
}

func (m *MockKeyDetails) ExportCertificate(_ context.Context) (string, error) {
	if m.certData == "" {
		return "", errors.New("certificate not available")
	}
	return m.certData, nil
}

func (m *MockKeyDetails) ProviderConfig() *policy.KeyProviderConfig {
	return nil
}

// MockSecurityProvider is a test implementation of SecurityProvider
type MockSecurityProvider struct {
	keys map[trust.KeyIdentifier]*MockKeyDetails
}

var _ trust.KeyService = (*MockSecurityProvider)(nil)

func NewMockSecurityProvider() *MockSecurityProvider {
	return &MockSecurityProvider{
		keys: make(map[trust.KeyIdentifier]*MockKeyDetails),
	}
}

func (m *MockSecurityProvider) String() string {
	return "MockSecurityProvider"
}

func (m *MockSecurityProvider) LogValue() slog.Value {
	return slog.StringValue(m.String())
}

func (m *MockSecurityProvider) AddKey(key *MockKeyDetails) {
	m.keys[key.id] = key
}

func (m *MockSecurityProvider) FindKeyByAlgorithm(_ context.Context, algorithm string, includeLegacy bool) (trust.KeyDetails, error) {
	for _, key := range m.keys {
		if key.algorithm == algorithm && (!key.legacy || includeLegacy) {
			return key, nil
		}
	}
	return nil, security.ErrCertNotFound
}

func (m *MockSecurityProvider) FindKeyByID(_ context.Context, id trust.KeyIdentifier) (trust.KeyDetails, error) {
	if key, ok := m.keys[id]; ok {
		return key, nil
	}
	return nil, security.ErrCertNotFound
}

func (m *MockSecurityProvider) ListKeys(_ context.Context) ([]trust.KeyDetails, error) {
	var keys []trust.KeyDetails
	for _, key := range m.keys {
		keys = append(keys, key)
	}
	return keys, nil
}

func (m *MockSecurityProvider) ListKeysWith(_ context.Context, opts trust.ListKeyOptions) ([]trust.KeyDetails, error) {
	var keys []trust.KeyDetails
	for _, key := range m.keys {
		if opts.LegacyOnly && !key.IsLegacy() {
			continue
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func (m *MockSecurityProvider) Decrypt(_ context.Context, _ trust.KeyDetails, _, _ []byte) (ocrypto.ProtectedKey, error) {
	return nil, errors.New("not implemented for tests")
}

func (m *MockSecurityProvider) DeriveKey(_ context.Context, _ trust.KeyDetails, _ []byte, _ elliptic.Curve) (ocrypto.ProtectedKey, error) {
	return nil, errors.New("not implemented for tests")
}

func (m *MockSecurityProvider) GenerateECSessionKey(_ context.Context, _ string) (ocrypto.Encapsulator, error) {
	return nil, errors.New("not implemented for tests")
}

func (m *MockSecurityProvider) Close() {
	// Nothing to do
}

func (m *MockSecurityProvider) Name() string {
	return "mock-mode"
}

// Tests using the new SecurityProvider interface
func TestPublicKeyWithSecurityProvider(t *testing.T) {
	// Create mock security provider with test keys
	mockProvider := NewMockSecurityProvider()

	// Add RSA key
	mockProvider.AddKey(&MockKeyDetails{
		id:        "rsa-key",
		algorithm: security.AlgorithmRSA2048,
		legacy:    false,
		pemData:   "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo\n4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u\n+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyeh\nkd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ\n0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdg\ncKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbc\nmwIDAQAB\n-----END PUBLIC KEY-----",
		jwkData:   "{\"kty\":\"RSA\",\"n\":\"u1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0_IzW7yWR7QkrmBL7jTKEn5u-qKhbwKfBstIs-bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW_VDL5AaWTg0nLVkjRo9z-40RQzuVaE8AkAFmxZzow3x-VJYKdjykkJ0iT9wCS0DRTXu269V264Vf_3jvredZiKRkgwlL9xNAwxXFg0x_XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC-9aGVd-Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbcmw\",\"e\":\"AQAB\"}",
	})

	// Add EC key
	mockProvider.AddKey(&MockKeyDetails{
		id:        "ec-key",
		algorithm: security.AlgorithmECP256R1,
		legacy:    false,
		pemData:   "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEn6WYEj3sxP/IR0W1O5TYHKPyhceF\nki4Y/9YYeK/D3QkYQrv+DkKXPKkR/MQS6uzmHZY9NS8XbcwJ4cGpR6l4FQ==\n-----END PUBLIC KEY-----",
		certData:  "-----BEGIN CERTIFICATE-----\nMIIBcTCCARegAwIBAgIUTxgZ1CzWBXgysrV4bKVGw+1iBTwwCgYIKoZIzj0EAwIw\nDjEMMAoGA1UEAwwDa2FzMB4XDTIzMDYxMzAwMDAwMFoXDTI4MDYxMzAwMDAwMFow\nDjEMMAoGA1UEAwwDa2FzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEn6WYEj3s\nxP/IR0W1O5TYHKPyhceFki4Y/9YYeK/D3QkYQrv+DkKXPKkR/MQS6uzmHZY9NS8X\nbcwJ4cGpR6l4FaNmMGQwHQYDVR0OBBYEFFQ8TIybvYhMKH0E+lOVDS0F7r9PMB8G\nA1UdIwQYMBaAFFQ8TIybvYhMKH0E+lOVDS0F7r9PMA8GA1UdEwEB/wQFMAMBAf8w\nEQYDVR0gBAowCDAGBgRVHSAAMAoGCCqGSM49BAMCA0gAMEUCIQD5adIeKGCpbI1E\nJr3jVwQNJL6+bLGXRORhIeKjpvd3egIgRZ7qwTpjZwrkXpDS2i1ODQjj2Ap9ZeMN\nzuDaXdOl90E=\n-----END CERTIFICATE-----",
	})

	// Create Provider with the mock security provider
	delegator := trust.NewDelegatingKeyService(mockProvider, logger.CreateTestLogger(), nil)
	delegator.RegisterKeyManagerCtx(mockProvider.Name(), func(_ context.Context, _ *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
		return mockProvider, nil
	})
	kas := Provider{
		KeyDelegator: delegator,
		KASConfig: KASConfig{
			Keyring: []CurrentKeyFor{
				{
					Algorithm: security.AlgorithmECP256R1,
					KID:       "ec-key",
				},
				{
					Algorithm: security.AlgorithmRSA2048,
					KID:       "rsa-key",
				},
			},
		},
		Logger: logger.CreateTestLogger(),
		Tracer: noop.NewTracerProvider().Tracer(""),
	}

	// Test PublicKey with RSA
	t.Run("PublicKey with RSA", func(t *testing.T) {
		result, err := kas.PublicKey(t.Context(), &kaspb.PublicKeyRequest{
			Algorithm: security.AlgorithmRSA2048,
		})
		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Contains(t, result.GetPublicKey(), "BEGIN PUBLIC KEY")
		assert.Equal(t, "rsa-key", result.GetKid())
	})

	// Test PublicKey with RSA in JWK format
	t.Run("PublicKey with RSA in JWK format", func(t *testing.T) {
		result, err := kas.PublicKey(t.Context(), &kaspb.PublicKeyRequest{
			Algorithm: security.AlgorithmRSA2048,
			Fmt:       "jwk",
		})
		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Contains(t, result.GetPublicKey(), "\"kty\":\"RSA\"")
		assert.Equal(t, "rsa-key", result.GetKid())
	})

	// Test PublicKey with EC
	t.Run("PublicKey with EC", func(t *testing.T) {
		result, err := kas.PublicKey(t.Context(), &kaspb.PublicKeyRequest{
			Algorithm: security.AlgorithmECP256R1,
		})
		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Contains(t, result.GetPublicKey(), "BEGIN PUBLIC KEY")
		assert.Equal(t, "ec-key", result.GetKid())
	})

	// Test LegacyPublicKey with EC
	t.Run("LegacyPublicKey with EC", func(t *testing.T) {
		result, err := kas.LegacyPublicKey(t.Context(), &kaspb.LegacyPublicKeyRequest{
			Algorithm: security.AlgorithmECP256R1,
		})
		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Contains(t, result.GetValue(), "BEGIN CERTIFICATE")
	})

	// Test LegacyPublicKey with RSA
	t.Run("LegacyPublicKey with RSA", func(t *testing.T) {
		result, err := kas.LegacyPublicKey(t.Context(), &kaspb.LegacyPublicKeyRequest{
			Algorithm: security.AlgorithmRSA2048,
		})
		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Contains(t, result.GetValue(), "BEGIN PUBLIC KEY")
	})

	// Test with invalid algorithm
	t.Run("PublicKey with invalid algorithm", func(t *testing.T) {
		result, err := kas.PublicKey(t.Context(), &kaspb.PublicKeyRequest{
			Algorithm: "invalid-algorithm",
		})
		require.Error(t, err)
		assert.Nil(t, result)
		assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
	})
}

func TestExportRsaPublicKeyAsPemStrSuccess(t *testing.T) {
	mockKey := &rsa.PublicKey{
		N: big.NewInt(123),
		E: 65537,
	}

	output, err := exportRsaPublicKeyAsPemStr(mockKey)

	require.NoError(t, err)
	assert.NotEmpty(t, output)
	assert.IsType(t, "string", output)
}

func TestExportRsaPublicKeyAsPemStrFailure(t *testing.T) {
	output, err := exportRsaPublicKeyAsPemStr(&rsa.PublicKey{})
	assert.Empty(t, output)
	assert.Error(t, err)
}

func TestExportEcPublicKeyAsPemStrSuccess(t *testing.T) {
	curve := elliptic.P256()
	privateKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	output, err := exportEcPublicKeyAsPemStr(&privateKey.PublicKey)
	require.NoError(t, err)

	assert.NotEmpty(t, output)
	assert.IsType(t, "string", output)
}

func TestExportEcPublicKeyAsPemStrFailure(t *testing.T) {
	output, err := exportEcPublicKeyAsPemStr(&ecdsa.PublicKey{})
	assert.Empty(t, output)
	assert.Error(t, err)
}

func TestExportCertificateAsPemStrSuccess(t *testing.T) {
	certBytes, err := os.ReadFile("./testdata/cert.der")
	require.NoError(t, err, "Failed to read certificate file in test")

	mockCert, err := x509.ParseCertificate(certBytes)
	require.NoError(t, err, "Failed to parse certificate in test")

	pemStr, err := exportCertificateAsPemStr(mockCert)
	require.NoError(t, err)

	// Decode the pemStr back into a block
	pemBlock, _ := pem.Decode([]byte(pemStr))
	require.NotNil(t, pemBlock)

	// Ensure that the PEM block has the expected type "CERTIFICATE"
	assert.Equal(t, "CERTIFICATE", pemBlock.Type)

	// Compare the decoded certificate bytes with the original mock certificate bytes
	assert.Equal(t, certBytes, pemBlock.Bytes)
}

func TestError(t *testing.T) {
	output := Error.Error(ErrCertificateEncode)
	assert.Equal(t, "certificate encode error", output)
}

func TestStandardCertificateHandlerEmpty(t *testing.T) {
	configStandard := security.Config{
		Type: "standard",
	}
	c := mustNewCryptoProvider(t, configStandard)
	defer c.Close()

	inProcess := security.NewSecurityProviderAdapter(c, nil, nil)

	delegator := trust.NewDelegatingKeyService(inProcess, logger.CreateTestLogger(), nil)
	delegator.RegisterKeyManagerCtx(inProcess.Name(), func(_ context.Context, _ *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
		return inProcess, nil
	})

	kas := Provider{
		KeyDelegator: delegator,
		Logger:       logger.CreateTestLogger(),
		Tracer:       noop.NewTracerProvider().Tracer(""),
	}

	result, err := kas.PublicKey(t.Context(), &kaspb.PublicKeyRequest{Fmt: "pkcs8"})
	require.Error(t, err, "not found")
	assert.Nil(t, result)
}

func mustNewCryptoProvider(t *testing.T, configStandard security.Config) *security.StandardCrypto {
	c, err := security.NewCryptoProvider(configStandard)
	require.NoError(t, err)
	require.NotNil(t, c)
	return c
}
