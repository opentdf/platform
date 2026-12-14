package testhelpers

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGenerateTempKeysWritesKeycloakCAPEMWithoutExternalTools(t *testing.T) {
	// Clear PATH to prove GenerateTempKeys does not shell out to keytool, openssl, or docker.
	t.Setenv("PATH", "")

	outDir := t.TempDir()
	GenerateTempKeys(t.Context(), outDir)

	caPath := filepath.Join(outDir, "keycloak-ca.pem")
	caBytes, err := os.ReadFile(caPath)
	require.NoError(t, err)

	block, rest := pem.Decode(caBytes)
	require.NotNil(t, block, "expected PEM-encoded certificate in keycloak-ca.pem")
	require.Empty(t, rest, "expected single PEM block in keycloak-ca.pem")
	require.Equal(t, pemTypeCertificate, block.Type)

	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.True(t, cert.IsCA)
	require.Equal(t, "ca", cert.Subject.CommonName)

	// Legacy JKS/PKCS#12 truststore artifacts and CA private key must not be written.
	for _, unexpected := range []string{"ca.jks", "ca.p12", "keycloak-ca-private.pem"} {
		_, statErr := os.Stat(filepath.Join(outDir, unexpected))
		require.ErrorIs(t, statErr, os.ErrNotExist, "unexpected file %s", unexpected)
	}
}
