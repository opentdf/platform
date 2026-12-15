// Package signing contains the SDK's JOSE implementation boundary.
package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	legacy "github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// Key holds one fixed signing identity shared by token acquisition and requests.
type Key struct {
	Signer    crypto.Signer
	Algorithm jwa.SignatureAlgorithm
	Public    jwk.Key
	legacyKey legacy.Key
}

func New(signer crypto.Signer, algorithm string) (*Key, error) {
	if signer == nil || (reflect.ValueOf(signer).Kind() == reflect.Pointer && reflect.ValueOf(signer).IsNil()) {
		return nil, errors.New("signing key is nil")
	}
	alg, ok := jwa.LookupSignatureAlgorithm(algorithm)
	if !ok {
		return nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}
	public := signer.Public()
	switch k := public.(type) {
	case *rsa.PublicKey:
		if k == nil || (algorithm != "RS256" && algorithm != "RS384" && algorithm != "RS512" && algorithm != "PS256" && algorithm != "PS384" && algorithm != "PS512") {
			return nil, fmt.Errorf("algorithm %q does not match RSA key", algorithm)
		}
	case ed25519.PublicKey:
		if algorithm != "EdDSA" {
			return nil, fmt.Errorf("algorithm %q does not match Ed25519 key", algorithm)
		}
	case *ecdsa.PublicKey:
		if k == nil {
			return nil, errors.New("nil EC public key")
		}
		curves := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}
		if curves[algorithm] == nil || curves[algorithm] != k.Curve {
			return nil, fmt.Errorf("algorithm %q does not match EC key curve", algorithm)
		}
	default:
		return nil, fmt.Errorf("unsupported signing public key %T", public)
	}
	pub, err := jwk.Import(public)
	if err != nil {
		return nil, err
	}
	if err := pub.Set(jwk.AlgorithmKey, alg); err != nil {
		return nil, err
	}
	return &Key{Signer: signer, Algorithm: alg, Public: pub}, nil
}

func FromJWK(key jwk.Key) (*Key, error) {
	if key == nil {
		return nil, errors.New("signing key is nil")
	}
	alg, ok := key.Algorithm()
	if !ok {
		return nil, errors.New("signing key has no algorithm")
	}
	var raw any
	if err := jwk.Export(key, &raw); err != nil {
		return nil, err
	}
	signer, ok := raw.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing key must contain private signing material")
	}
	resolved, err := New(signer, alg.String())
	if err != nil {
		return nil, err
	}
	resolved.Public, err = key.PublicKey()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	resolved.legacyKey, err = legacy.ParseKey(data)
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

func FromLegacy(key legacy.Key) (*Key, error) {
	if key == nil {
		return nil, errors.New("signing key is nil")
	}
	data, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	parsed, err := jwk.ParseKey(data)
	if err != nil {
		return nil, err
	}
	return FromJWK(parsed)
}

// LegacyKey supports the released callback API for exportable software keys.
func (k *Key) LegacyKey() (legacy.Key, error) {
	if k.legacyKey != nil {
		return k.legacyKey.Clone()
	}
	key, err := legacy.FromRaw(k.Signer)
	if err != nil {
		return nil, fmt.Errorf("legacy MakeToken requires an exportable private key: %w", err)
	}
	if err := key.Set(legacy.AlgorithmKey, k.Algorithm.String()); err != nil {
		return nil, err
	}
	return key, nil
}

func (k *Key) Sign(tok jwt.Token, headers jws.Headers) ([]byte, error) {
	if headers == nil {
		return jwt.Sign(tok, jwt.WithKey(k.Algorithm, k.Signer))
	}
	return jwt.Sign(tok, jwt.WithKey(k.Algorithm, k.Signer, jws.WithProtectedHeaders(headers)))
}
