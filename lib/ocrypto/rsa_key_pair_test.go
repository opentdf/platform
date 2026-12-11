package ocrypto

import (
	"testing"
)

func TestRSAKeyPair(t *testing.T) {
	for _, size := range []int{2048, 3072, 4096} {
		rsaKeyPair, err := NewRSAKeyPair(size)
		if err != nil {
			t.Fatalf("NewRSAKeyPair(%d): %v", size, err)
		}

		_, err = rsaKeyPair.PublicKeyInPemFormat()
		if err != nil {
			t.Fatalf("rsa PublicKeyInPemFormat() error - %v", err)
		}

		_, err = rsaKeyPair.PrivateKeyInPemFormat()
		if err != nil {
			t.Fatalf("rsa PrivateKeyInPemFormat() error - %v", err)
		}

		keySize, err := rsaKeyPair.KeySize()
		if err != nil {
			t.Fatalf("rsa keysize error - %v", err)
		}

		if keySize != size {
			t.Fatalf("invalid key size expected:%d actual:%d",
				size, keySize)
		}

		switch size {
		case RSA2048Size:
			if got := rsaKeyPair.GetKeyType(); got != RSA2048Key {
				t.Fatalf("expected GetKeyType()=%q, got %q", RSA2048Key, got)
			}
		case RSA3072Size:
			if got := rsaKeyPair.GetKeyType(); got != RSA3072Key {
				t.Fatalf("expected GetKeyType()=%q, got %q", RSA3072Key, got)
			}
		case RSA4096Size:
			if got := rsaKeyPair.GetKeyType(); got != RSA4096Key {
				t.Fatalf("expected GetKeyType()=%q, got %q", RSA4096Key, got)
			}
		}
	}

	// Fail case
	emptyRSAKeyPair := RsaKeyPair{}

	_, err := emptyRSAKeyPair.PrivateKeyInPemFormat()
	if err == nil {
		t.Fatal("RsaKeyPair.PrivateKeyInPemFormat() fail to return error")
	}

	_, err = emptyRSAKeyPair.PublicKeyInPemFormat()
	if err == nil {
		t.Fatal("RsaKeyPair.PublicKeyInPemFormat() fail to return error")
	}

	_, err = emptyRSAKeyPair.KeySize()
	if err == nil {
		t.Fatal("RsaKeyPair.keySize() fail to return error")
	}
}

func TestRSA3072KeyType(t *testing.T) {
	keyType, err := ParseKeyType("rsa:3072")
	if err != nil || keyType != RSA3072Key {
		t.Fatalf("ParseKeyType(rsa:3072) = %q, %v", keyType, err)
	}
	if !IsRSAKeyType(keyType) {
		t.Fatal("rsa:3072 is not recognized as an RSA key type")
	}
	bits, err := RSAKeyTypeToBits(keyType)
	if err != nil || bits != RSA3072Size {
		t.Fatalf("RSAKeyTypeToBits(rsa:3072) = %d, %v", bits, err)
	}

	keyPair, err := NewKeyPair(keyType)
	if err != nil {
		t.Fatalf("NewKeyPair(rsa:3072): %v", err)
	}
	if got := keyPair.GetKeyType(); got != RSA3072Key {
		t.Fatalf("GetKeyType() = %q, want %q", got, RSA3072Key)
	}
	publicPEM, err := keyPair.PublicKeyInPemFormat()
	if err != nil {
		t.Fatalf("PublicKeyInPemFormat(): %v", err)
	}
	encryptor, err := FromPublicPEM(publicPEM)
	if err != nil {
		t.Fatalf("FromPublicPEM(): %v", err)
	}
	if got := encryptor.KeyType(); got != RSA3072Key {
		t.Fatalf("public KeyType() = %q, want %q", got, RSA3072Key)
	}
}
