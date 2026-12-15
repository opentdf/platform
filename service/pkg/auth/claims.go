package auth

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
)

// Claims is a snapshot of JWT payload fields, independent of the JWT library.
// Claim returns copied JSON bytes; numeric dates retain their JSON number form.
// A Claims value alone does not establish that authentication has occurred.
type Claims struct{ fields map[string]json.RawMessage }

// ParseClaimsJSON reads a JSON claims object. It does not verify a signature.
func ParseClaimsJSON(payload []byte) (Claims, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return Claims{}, fmt.Errorf("parse claims: %w", err)
	}
	if fields == nil {
		return Claims{}, errors.New("claims must be a JSON object")
	}
	return Claims{fields: fields}, nil
}

// Claim returns a JSON value and whether the claim exists, including explicit null.
func (c Claims) Claim(name string) (json.RawMessage, bool) {
	value, ok := c.fields[name]
	return append(json.RawMessage(nil), value...), ok
}

// Subject returns the sub claim, or an empty string when absent or not a string.
func (c Claims) Subject() string { return c.stringClaim("sub") }

// Issuer returns the iss claim, or an empty string when absent or not a string.
func (c Claims) Issuer() string { return c.stringClaim("iss") }

func (c Claims) stringClaim(name string) string {
	var value string
	if err := json.Unmarshal(c.fields[name], &value); err != nil {
		return ""
	}
	return value
}

// ClaimsFromContext returns claims installed by the authentication context.
// It never reads or trusts HTTP headers as a source of authenticated claims.
func ClaimsFromContext(ctx context.Context) (Claims, bool) {
	token := GetAccessTokenFromContext(ctx, nil)
	if token == nil {
		return Claims{}, false
	}
	payload, err := json.Marshal(token)
	if err != nil {
		return Claims{}, false
	}
	claims, err := ParseClaimsJSON(payload)
	return claims, err == nil
}

// PublicKeyFromContext returns the DPoP public key as a standard Go key.
func PublicKeyFromContext(ctx context.Context) (crypto.PublicKey, bool) {
	key := GetJWKFromContext(ctx, nil)
	if key == nil {
		return nil, false
	}
	public, err := key.PublicKey()
	if err != nil {
		return nil, false
	}
	var raw any
	if err := public.Raw(&raw); err != nil {
		return nil, false
	}
	return raw, true
}

// ClaimsVerifier validates an access token's signature and configured claims
// before returning its payload. Parsing JSON alone does not implement this contract.
type ClaimsVerifier interface {
	VerifyClaims(context.Context, string) (Claims, error)
}
