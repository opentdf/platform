package ocrypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFromPublicPEM(t *testing.T) {
	testCases := []struct {
		name         string
		filename     string
		expectedType KeyType
	}{
		{
			name:         "EC secp256r1 public key",
			filename:     "sample-ec-secp256r1-01-public.pem",
			expectedType: EC256Key,
		},
		{
			name:         "EC secp384r1 public key",
			filename:     "sample-ec-secp384r1-01-public.pem",
			expectedType: EC384Key,
		},
		{
			name:         "EC secp521r1 public key",
			filename:     "sample-ec-secp521r1-01-public.pem",
			expectedType: EC521Key,
		},
		{
			name:         "RSA 2048 public key",
			filename:     "sample-rsa-2048-01-public.pem",
			expectedType: RSA2048Key,
		},
		{
			name:         "RSA 4096 public key",
			filename:     "sample-rsa-4096-01-public.pem",
			expectedType: RSA4096Key,
		},
		{
			name:         "Unsupported RSA 1024 public key",
			filename:     "sample-rsa-1024-01-public.pem",
			expectedType: KeyType("rsa:1024"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Read the PEM file
			testDataPath := filepath.Join("testdata", tc.filename)
			pemData, err := os.ReadFile(testDataPath)
			require.NoError(t, err, "Failed to read test file %s", tc.filename)

			// Load the public key using FromPublicPEM
			encryptor, err := FromPublicPEM(string(pemData))
			require.NoError(t, err, "Failed to load public key from %s", tc.filename)
			require.NotNil(t, encryptor, "Encryptor should not be nil") // Test that KeyType() returns the expected type
			keyType := encryptor.KeyType()
			assert.Equal(t, tc.expectedType, keyType, "KeyType() returned unexpected value for %s", tc.name)

			// Also test that we can get the public key back in PEM format
			pubKeyPEM, err := encryptor.PublicKeyInPemFormat()
			require.NoError(t, err, "Failed to get public key in PEM format")
			assert.NotEmpty(t, pubKeyPEM, "Public key PEM should not be empty")
		})
	}
}

func TestFromPublicPEM_UnsupportedFiles(t *testing.T) {
	testCases := []struct {
		name     string
		filename string
	}{
		{
			name:     "Unsupported EC secp256k1 public key",
			filename: "sample-ec-secp256k1-01-public.pem",
		},
		{
			name:     "Unsupported EC brainpoolP160r1 public key",
			filename: "sample-ec-brainpoolP160r1-01-public.pem",
		},
		{
			name:     "Loading a private key should fail",
			filename: "sample-ec-secp256r1-01-private.pem",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Read the PEM file
			testDataPath := filepath.Join("testdata", tc.filename)
			pemData, err := os.ReadFile(testDataPath)
			require.NoError(t, err, "Failed to read test file %s", tc.filename)

			// Load the public key using FromPublicPEM - should fail for unsupported curves
			_, err = FromPublicPEM(string(pemData))
			assert.Error(t, err, "Expected error for unsupported curve %s", tc.name)
		})
	}
}

func TestFromPublicPEM_InvalidInput(t *testing.T) {
	testCases := []struct {
		name     string
		pemData  string
		errorMsg string
	}{
		{
			name:     "Empty string",
			pemData:  "",
			errorMsg: "failed to parse PEM formatted public key",
		},
		{
			name:     "Invalid PEM format",
			pemData:  "not a pem file",
			errorMsg: "failed to parse PEM formatted public key",
		},
		{
			name: "Invalid PEM content",
			pemData: `-----BEGIN PUBLIC KEY-----
invalid base64 content!!!
-----END PUBLIC KEY-----`,
			errorMsg: "failed to parse PEM formatted public key",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := FromPublicPEM(tc.pemData)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errorMsg)
		})
	}
}

func TestDetectPublicKeyType(t *testing.T) {
	mustPEM := func(t *testing.T, fn func() (KeyPair, error)) string {
		t.Helper()
		kp, err := fn()
		require.NoError(t, err)
		pubPEM, err := kp.PublicKeyInPemFormat()
		require.NoError(t, err)
		return pubPEM
	}

	// Self-signed EC P-256 certificate to verify X.509 CERTIFICATE detection.
	certPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &certPriv.PublicKey, certPriv)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	// Ed25519 SPKI (unsupported key type).
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	require.NoError(t, err)
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}))

	// Truncated ML-KEM-768 SPKI.
	truncMLKEMDER, err := marshalKEMPublicSPKI(OIDMLKEM768, []byte{1, 2, 3})
	require.NoError(t, err)
	truncMLKEMPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: truncMLKEMDER}))

	// Truncated X-Wing hybrid SPKI.
	truncHybridDER, err := marshalHybridSPKI(oidXWing, []byte{1, 2, 3})
	require.NoError(t, err)
	truncHybridPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: truncHybridDER}))

	testCases := []struct {
		name      string
		pemData   string
		want      KeyType
		expectErr bool
	}{
		{
			name:    "RSA-2048",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(RSA2048Key) }),
			want:    RSA2048Key,
		},
		{
			name:    "RSA-3072",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(RSA3072Key) }),
			want:    RSA3072Key,
		},
		{
			name:    "RSA-4096",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(RSA4096Key) }),
			want:    RSA4096Key,
		},
		{
			name:    "EC P-256",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(EC256Key) }),
			want:    EC256Key,
		},
		{
			name:    "EC P-384",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(EC384Key) }),
			want:    EC384Key,
		},
		{
			name:    "EC P-521",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(EC521Key) }),
			want:    EC521Key,
		},
		{
			name:    "ML-KEM-768",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(MLKEM768Key) }),
			want:    MLKEM768Key,
		},
		{
			name:    "ML-KEM-1024",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(MLKEM1024Key) }),
			want:    MLKEM1024Key,
		},
		{
			name:    "Hybrid X-Wing",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(HybridXWingKey) }),
			want:    HybridXWingKey,
		},
		{
			name:    "Hybrid P-256 + ML-KEM-768",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(HybridSecp256r1MLKEM768Key) }),
			want:    HybridSecp256r1MLKEM768Key,
		},
		{
			name:    "Hybrid P-384 + ML-KEM-1024",
			pemData: mustPEM(t, func() (KeyPair, error) { return NewKeyPair(HybridSecp384r1MLKEM1024Key) }),
			want:    HybridSecp384r1MLKEM1024Key,
		},
		{
			name:    "X.509 Certificate EC P-256",
			pemData: certPEM,
			want:    EC256Key,
		},
		{
			name:      "Empty input",
			pemData:   "",
			expectErr: true,
		},
		{
			name:      "Non-PEM string",
			pemData:   "not a pem",
			expectErr: true,
		},
		{
			name:      "Unsupported Ed25519 key",
			pemData:   edPEM,
			expectErr: true,
		},
		{
			name:      "Truncated ML-KEM key",
			pemData:   truncMLKEMPEM,
			expectErr: true,
		},
		{
			name:      "Truncated hybrid key",
			pemData:   truncHybridPEM,
			expectErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DetectPublicKeyType(tc.pemData)
			if tc.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
