package signing

import (
	"crypto/sha256"
	"encoding/base64"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

func (k *Key) DPoPProof(method, target, accessToken, nonce string) (string, error) {
	builder := jwt.NewBuilder().JwtID(uuid.NewString()).IssuedAt(time.Now()).Claim("htm", method).Claim("htu", target)
	if accessToken != "" {
		hash := sha256.Sum256([]byte(accessToken))
		builder.Claim("ath", base64.RawURLEncoding.EncodeToString(hash[:]))
	}
	if nonce != "" {
		builder.Claim("nonce", nonce)
	}
	tok, err := builder.Build()
	if err != nil {
		return "", err
	}
	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, "dpop+jwt"); err != nil {
		return "", err
	}
	if err := headers.Set(jws.JWKKey, k.Public); err != nil {
		return "", err
	}
	proof, err := k.Sign(tok, headers)
	return string(proof), err
}

func (k *Key) SignRequest(body []byte) ([]byte, error) {
	now := time.Now()
	tok, err := jwt.NewBuilder().Claim("requestBody", string(body)).IssuedAt(now).Expiration(now.Add(time.Minute)).Build()
	if err != nil {
		return nil, err
	}
	return k.Sign(tok, nil)
}
