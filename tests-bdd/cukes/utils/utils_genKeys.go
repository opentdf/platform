package testhelpers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path"
	"time"

	"github.com/opentdf/platform/lib/ocrypto"
)

const (
	rsaKeySize         = 2048
	serialNumberLenBit = 128
	certValidity       = 365 * 24 * time.Hour
	pemTypeCertificate = "CERTIFICATE"
)

// GenerateTempKeys creates temporary KAS keys, a Keycloak CA certificate, and post-quantum keys in the specified outputPath.
func GenerateTempKeys(_ context.Context, outputPath string) {
	// Create directory if it doesn't exist
	err := os.MkdirAll(outputPath, 0o755)
	if err != nil {
		log.Fatalf("Failed to create directory: %v", err)
	}

	generateRSACertificate(outputPath)
	generateECParameters(outputPath)
	generateECCertificate(outputPath)
	generateKeycloakCACertificate(outputPath)
	generatePostQuantumKeys(outputPath)
}

// generateRSACertificate creates a self-signed RSA certificate and private key.
func generateRSACertificate(outputPath string) {
	privateKey, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
	if err != nil {
		log.Fatalf("Failed to generate RSA private key: %v", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), serialNumberLenBit)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalf("Failed to generate serial number: %v", err)
	}

	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "kas",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		log.Fatalf("Failed to create RSA certificate: %v", err)
	}

	certOut, err := os.Create(path.Join(outputPath, "kas-cert.pem"))
	if err != nil {
		log.Fatalf("Failed to open RSA certificate file for writing: %v", err)
	}
	defer certOut.Close()

	if err := pem.Encode(certOut, &pem.Block{Type: pemTypeCertificate, Bytes: derBytes}); err != nil {
		log.Fatalf("Failed to write RSA certificate to file: %v", err) //nolint:gocritic // test code
	}

	keyOut, err := os.Create(path.Join(outputPath, "kas-private.pem"))
	if err != nil {
		log.Fatalf("Failed to open RSA private key file for writing: %v", err)
	}
	defer keyOut.Close()

	privBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	if err := pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: privBytes}); err != nil {
		log.Fatalf("Failed to write RSA private key to file: %v", err)
	}

	log.Println("RSA certificate and private key generated successfully:")
	log.Printf("  - Certificate: %s", path.Join(outputPath, "kas-cert.pem"))
	log.Printf("  - Private key: %s", path.Join(outputPath, "kas-private.pem"))
}

// generateECParameters creates a file with EC parameters for the prime256v1 curve.
func generateECParameters(outputPath string) {
	paramsOut, err := os.Create(path.Join(outputPath, "ecparams.tmp"))
	if err != nil {
		log.Fatalf("Failed to create EC parameters file: %v", err)
	}
	defer paramsOut.Close()

	ecParamBlock := &pem.Block{
		Type:  "EC PARAMETERS",
		Bytes: []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}, // OID for prime256v1
	}

	if err := pem.Encode(paramsOut, ecParamBlock); err != nil {
		log.Fatalf("Failed to write EC parameters to file: %v", err) //nolint:gocritic // test code
	}

	log.Printf("EC parameters generated successfully: %s", path.Join(outputPath, "ecparams.tmp"))
}

// generateECCertificate creates a self-signed EC certificate and private key.
func generateECCertificate(outputPath string) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate EC private key: %v", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), serialNumberLenBit)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalf("Failed to generate serial number: %v", err)
	}

	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "kas",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		log.Fatalf("Failed to create EC certificate: %v", err)
	}

	certOut, err := os.Create(path.Join(outputPath, "kas-ec-cert.pem"))
	if err != nil {
		log.Fatalf("Failed to open EC certificate file for writing: %v", err)
	}
	defer certOut.Close()

	if err := pem.Encode(certOut, &pem.Block{Type: pemTypeCertificate, Bytes: derBytes}); err != nil {
		log.Fatalf("Failed to write EC certificate to file: %v", err) //nolint:gocritic // test code
	}

	keyOut, err := os.Create(path.Join(outputPath, "kas-ec-private.pem"))
	if err != nil {
		log.Fatalf("Failed to open EC private key file for writing: %v", err)
	}
	defer keyOut.Close()

	privBytes, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		log.Fatalf("Failed to marshal EC private key: %v", err)
	}

	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes}); err != nil {
		log.Fatalf("Failed to write EC private key to file: %v", err)
	}

	log.Println("EC certificate and private key generated successfully:")
	log.Printf("  - Certificate: %s", path.Join(outputPath, "kas-ec-cert.pem"))
	log.Printf("  - Private key: %s", path.Join(outputPath, "kas-ec-private.pem"))
}

// generateKeycloakCACertificate creates a self-signed PEM CA certificate (keycloak-ca.pem)
// for Keycloak's --truststore-paths without requiring keytool or external binaries.
func generateKeycloakCACertificate(outputPath string) {
	privateKey, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
	if err != nil {
		log.Fatalf("Failed to generate Keycloak CA private key: %v", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), serialNumberLenBit)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalf("Failed to generate Keycloak CA serial number: %v", err)
	}

	notBefore := time.Now()
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "ca",
		},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(certValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		log.Fatalf("Failed to create Keycloak CA certificate: %v", err)
	}

	caPath := path.Join(outputPath, "keycloak-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: derBytes})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		log.Fatalf("Failed to write Keycloak CA certificate to file: %v", err)
	}

	log.Printf("Keycloak CA certificate generated successfully: %s", caPath)
}

// generatePostQuantumKeys creates post-quantum key pairs: X-Wing, P256+ML-KEM-768, P384+ML-KEM-1024, ML-KEM-768, and ML-KEM-1024.
func generatePostQuantumKeys(outputPath string) {
	specs := []struct {
		name       string
		newKeyPair func() (priv, pub string, err error)
		privateOut string
		publicOut  string
	}{
		{"X-Wing", generateXWingKeyPair, "kas-xwing-private.pem", "kas-xwing-public.pem"},
		{"P256+ML-KEM-768", generateP256MLKEM768KeyPair, "kas-p256mlkem768-private.pem", "kas-p256mlkem768-public.pem"},
		{"P384+ML-KEM-1024", generateP384MLKEM1024KeyPair, "kas-p384mlkem1024-private.pem", "kas-p384mlkem1024-public.pem"},
		{"ML-KEM-768", generateMLKEM768KeyPair, "kas-mlkem768-private.pem", "kas-mlkem768-public.pem"},
		{"ML-KEM-1024", generateMLKEM1024KeyPair, "kas-mlkem1024-private.pem", "kas-mlkem1024-public.pem"},
	}

	for _, s := range specs {
		priv, pub, err := s.newKeyPair()
		if err != nil {
			log.Fatalf("Failed to generate %s key pair: %v", s.name, err)
		}

		privPath := path.Join(outputPath, s.privateOut)
		pubPath := path.Join(outputPath, s.publicOut)

		if err := os.WriteFile(privPath, []byte(priv), 0o600); err != nil {
			log.Fatalf("Failed to write %s: %v", privPath, err)
		}
		if err := os.WriteFile(pubPath, []byte(pub), 0o600); err != nil {
			log.Fatalf("Failed to write %s: %v", pubPath, err)
		}

		log.Printf("%s key pair generated successfully:", s.name)
		log.Printf("  - Private: %s", privPath)
		log.Printf("  - Public:  %s", pubPath)
	}
}

func generateXWingKeyPair() (string, string, error) {
	kp, err := ocrypto.NewXWingKeyPair()
	if err != nil {
		return "", "", err
	}
	priv, err := kp.PrivateKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	pub, err := kp.PublicKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func generateP256MLKEM768KeyPair() (string, string, error) {
	kp, err := ocrypto.NewP256MLKEM768KeyPair()
	if err != nil {
		return "", "", err
	}
	priv, err := kp.PrivateKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	pub, err := kp.PublicKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func generateP384MLKEM1024KeyPair() (string, string, error) {
	kp, err := ocrypto.NewP384MLKEM1024KeyPair()
	if err != nil {
		return "", "", err
	}
	priv, err := kp.PrivateKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	pub, err := kp.PublicKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func generateMLKEM768KeyPair() (string, string, error) {
	kp, err := ocrypto.NewMLKEMKeyPair()
	if err != nil {
		return "", "", err
	}
	priv, err := kp.PrivateKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	pub, err := kp.PublicKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}

func generateMLKEM1024KeyPair() (string, string, error) {
	kp, err := ocrypto.NewMLKEM1024KeyPair()
	if err != nil {
		return "", "", err
	}
	priv, err := kp.PrivateKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	pub, err := kp.PublicKeyInPemFormat()
	if err != nil {
		return "", "", err
	}
	return priv, pub, nil
}
