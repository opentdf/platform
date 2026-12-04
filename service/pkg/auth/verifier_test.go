package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

type testKeyMaterial struct {
	privJWK    jwk.Key
	pubJWK     jwk.Key
	thumbprint string
	alg        jwa.SignatureAlgorithm
	kid        string
}

func newECKeyMaterial(t *testing.T, kid string) testKeyMaterial {
	t.Helper()
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return wrapKeyMaterial(t, raw, jwa.ES256, kid)
}

func newRSAKeyMaterial(t *testing.T, kid string, alg jwa.SignatureAlgorithm) testKeyMaterial {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return wrapKeyMaterial(t, raw, alg, kid)
}

func newEd25519KeyMaterial(t *testing.T, kid string) testKeyMaterial {
	t.Helper()
	_, raw, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return wrapKeyMaterial(t, raw, jwa.EdDSA, kid)
}

func wrapKeyMaterial(t *testing.T, raw any, alg jwa.SignatureAlgorithm, kid string) testKeyMaterial {
	t.Helper()
	priv, err := jwk.FromRaw(raw)
	require.NoError(t, err)
	if kid != "" {
		require.NoError(t, priv.Set(jwk.KeyIDKey, kid))
	}
	pub, err := priv.PublicKey()
	require.NoError(t, err)
	tp, err := JWKThumbprintSHA256(pub)
	require.NoError(t, err)
	return testKeyMaterial{
		privJWK:    priv,
		pubJWK:     pub,
		thumbprint: tp,
		alg:        alg,
		kid:        kid,
	}
}

func marshalJWKS(t *testing.T, keys ...jwk.Key) string {
	t.Helper()
	set := jwk.NewSet()
	for _, k := range keys {
		require.NoError(t, set.AddKey(k))
	}
	data, err := json.Marshal(set)
	require.NoError(t, err)
	return string(data)
}

func signTestJWT(t *testing.T, km testKeyMaterial, claims map[string]any, omitKID bool) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		require.NoError(t, tok.Set(k, v))
	}
	hdrs := jws.NewHeaders()
	if !omitKID && km.kid != "" {
		require.NoError(t, hdrs.Set(jws.KeyIDKey, km.kid))
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(km.alg, km.privJWK, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)
	return string(signed)
}

func TestJWKThumbprintSHA256(t *testing.T) {
	km := newECKeyMaterial(t, "k1")

	expectedBytes, err := km.pubJWK.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	expected := base64.RawURLEncoding.EncodeToString(expectedBytes)

	got, err := JWKThumbprintSHA256(km.pubJWK)
	require.NoError(t, err)
	assert.Equal(t, expected, got)

	// RFC 7638 thumbprints depend only on canonical public key members, not kid/use/alg.
	cloned, err := km.pubJWK.Clone()
	require.NoError(t, err)
	require.NoError(t, cloned.Set(jwk.KeyIDKey, "different-kid"))
	require.NoError(t, cloned.Set(jwk.KeyUsageKey, jwk.ForSignature))
	gotCloned, err := JWKThumbprintSHA256(cloned)
	require.NoError(t, err)
	assert.Equal(t, expected, gotCloned)

	_, err = JWKThumbprintSHA256(nil)
	require.Error(t, err)
}

func TestNewPinnedIssuerVerifier_ConfigValidation(t *testing.T) {
	ecKey := newECKeyMaterial(t, "ec-1")
	otherKey := newECKeyMaterial(t, "ec-2")
	validJWKS := marshalJWKS(t, ecKey.pubJWK)

	octKey, err := jwk.FromRaw([]byte("super-secret-symmetric-key-32-bytes"))
	require.NoError(t, err)
	octJWKS := marshalJWKS(t, octKey)

	tests := []struct {
		name    string
		cfg     IssuerConfig
		wantErr error
	}{
		{
			name: "missing issuer",
			cfg: IssuerConfig{
				Audiences: []string{"opentdf"},
				JWKS:      JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "missing audiences",
			cfg: IssuerConfig{
				Issuer: "https://idp.example/test",
				JWKS:   JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "empty audience entry",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{" "},
				JWKS:      JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "discovery true rejected for pinned verifier",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS:      JWKSConfig{Discovery: boolPtr(true), PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "jwks_uri rejected for pinned verifier",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS:      JWKSConfig{Discovery: boolPtr(false), JWKSURI: "https://example.com/jwks", PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "missing pinned keys",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS:      JWKSConfig{Discovery: boolPtr(false)},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "invalid pinned keys JSON",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS:      JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: "{not-json"},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "missing pinned keys file",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS:      JWKSConfig{Discovery: boolPtr(false), PinnedKeysFile: filepath.Join(t.TempDir(), "missing.json")},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "symmetric key rejected",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS:      JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: octJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "alg none rejected",
			cfg: IssuerConfig{
				Issuer:      "https://idp.example/test",
				Audiences:   []string{"opentdf"},
				AllowedAlgs: []string{"none"},
				JWKS:        JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "symmetric alg HS256 rejected",
			cfg: IssuerConfig{
				Issuer:      "https://idp.example/test",
				Audiences:   []string{"opentdf"},
				AllowedAlgs: []string{"HS256"},
				JWKS:        JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "unknown confirmation method rejected",
			cfg: IssuerConfig{
				Issuer:              "https://idp.example/test",
				Audiences:           []string{"opentdf"},
				ConfirmationMethods: []string{"unsupported"},
				JWKS:                JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "empty pinned thumbprint rejected",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    validJWKS,
					PinnedThumbprints: []string{""},
				},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "pinned thumbprint does not match any key in JWKS",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    validJWKS,
					PinnedThumbprints: []string{otherKey.thumbprint},
				},
			},
			wantErr: ErrThumbprintMismatch,
		},
		{
			name: "padded pinned thumbprint rejected",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS: JWKSConfig{
					PinnedKeysJSON:    validJWKS,
					PinnedThumbprints: []string{ecKey.thumbprint + "="},
				},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "pinned thumbprint of wrong length rejected",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS: JWKSConfig{
					PinnedKeysJSON:    validJWKS,
					PinnedThumbprints: []string{ecKey.thumbprint[:20]},
				},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "non-base64url pinned thumbprint rejected",
			cfg: IssuerConfig{
				Issuer:    "https://idp.example/test",
				Audiences: []string{"opentdf"},
				JWKS: JWKSConfig{
					PinnedKeysJSON:    validJWKS,
					PinnedThumbprints: []string{"not a thumbprint"},
				},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "empty allowed_roles entry rejected",
			cfg: IssuerConfig{
				Issuer:        "https://idp.example/test",
				Audiences:     []string{"opentdf"},
				JWKS:          JWKSConfig{PinnedKeysJSON: validJWKS},
				Authorization: IssuerAuthorization{AllowedRoles: []string{" "}},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
		{
			name: "wildcard allowed_roles mixed with other roles rejected",
			cfg: IssuerConfig{
				Issuer:        "https://idp.example/test",
				Audiences:     []string{"opentdf"},
				JWKS:          JWKSConfig{PinnedKeysJSON: validJWKS},
				Authorization: IssuerAuthorization{AllowedRoles: []string{AllRoles, "opentdf-admin"}},
			},
			wantErr: ErrInvalidIssuerConfig,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewPinnedIssuerVerifier(tc.cfg)
			require.Error(t, err)
			assert.Nil(t, v)
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestPinnedIssuerVerifier_VerifyAccessToken(t *testing.T) {
	const (
		secondaryIssuer = "https://idp.example/edge-42"
		audienceA       = "opentdf-platform"
		audienceB       = "kas-edge"
	)

	ecPinned := newECKeyMaterial(t, "ec-pinned")
	ecUnpinned := newECKeyMaterial(t, "ec-unpinned")
	rsaKey := newRSAKeyMaterial(t, "rsa-1", jwa.RS256)
	psKey := newRSAKeyMaterial(t, "ps-1", jwa.PS256)
	edKey := newEd25519KeyMaterial(t, "ed-1")
	keylessEC := newECKeyMaterial(t, "")
	rogueEC := newECKeyMaterial(t, "ec-pinned")

	jwksFile := filepath.Join(t.TempDir(), "pinned-jwks.json")
	require.NoError(t, os.WriteFile(jwksFile, []byte(marshalJWKS(t, ecPinned.pubJWK)), 0o600))

	now := time.Now()
	baseClaims := func() map[string]any {
		return map[string]any{
			jwt.IssuerKey:     secondaryIssuer,
			jwt.SubjectKey:    "edge-operator-1",
			jwt.AudienceKey:   []string{audienceA},
			jwt.IssuedAtKey:   now.Add(-time.Minute),
			jwt.ExpirationKey: now.Add(time.Hour),
		}
	}

	// Build an alg:none token for fail-closed check.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	nonePayloadBytes, err := json.Marshal(map[string]any{
		"iss": secondaryIssuer,
		"sub": "attacker",
		"aud": audienceA,
		"exp": now.Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	algNoneToken := noneHeader + "." + base64.RawURLEncoding.EncodeToString(nonePayloadBytes) + "."

	tests := []struct {
		name      string
		cfg       IssuerConfig
		buildTok  func() string
		wantErr   error
		wantSub   string
		assertTok func(t *testing.T, vt VerifiedToken)
	}{
		{
			name: "valid offline pinned STS token with RFC 7638 thumbprint pin",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA, audienceB},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    marshalJWKS(t, ecPinned.pubJWK, ecUnpinned.pubJWK),
					PinnedThumbprints: []string{ecPinned.thumbprint},
				},
				AllowedAlgs: []string{"ES256"},
			},
			buildTok: func() string {
				c := baseClaims()
				c[jwt.AudienceKey] = []string{audienceB}
				c["realm_access"] = map[string]any{"roles": []string{"tdf-reader"}}
				return signTestJWT(t, ecPinned, c, false)
			},
			wantSub: "edge-operator-1",
			assertTok: func(t *testing.T, vt VerifiedToken) {
				assert.Equal(t, secondaryIssuer, vt.Issuer)
				assert.Equal(t, "edge-operator-1", vt.Claims[jwt.SubjectKey])
				assert.Equal(t, map[string]any{"roles": []any{"tdf-reader"}}, vt.Claims["realm_access"])
				assert.Nil(t, vt.Confirmed)
			},
		},
		{
			name: "valid token loaded from pinned_keys_file",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysFile:    jwksFile,
					PinnedThumbprints: []string{ecPinned.thumbprint},
				},
			},
			buildTok: func() string {
				return signTestJWT(t, ecPinned, baseClaims(), false)
			},
			wantSub: "edge-operator-1",
		},
		{
			name: "valid Ed25519 EdDSA pinned key",
			cfg: IssuerConfig{
				Issuer:      secondaryIssuer,
				Audiences:   []string{audienceA},
				AllowedAlgs: []string{"EdDSA"},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    marshalJWKS(t, edKey.pubJWK),
					PinnedThumbprints: []string{edKey.thumbprint},
				},
			},
			buildTok: func() string {
				return signTestJWT(t, edKey, baseClaims(), false)
			},
			wantSub: "edge-operator-1",
		},
		{
			name: "valid RSA PS256 pinned key",
			cfg: IssuerConfig{
				Issuer:      secondaryIssuer,
				Audiences:   []string{audienceA},
				AllowedAlgs: []string{"PS256"},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    marshalJWKS(t, psKey.pubJWK),
					PinnedThumbprints: []string{psKey.thumbprint},
				},
			},
			buildTok: func() string {
				return signTestJWT(t, psKey, baseClaims(), false)
			},
			wantSub: "edge-operator-1",
		},
		{
			name: "valid keyless JWK and JWT without kid",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    marshalJWKS(t, keylessEC.pubJWK),
					PinnedThumbprints: []string{keylessEC.thumbprint},
				},
			},
			buildTok: func() string {
				return signTestJWT(t, keylessEC, baseClaims(), true)
			},
			wantSub: "edge-operator-1",
		},
		{
			name: "valid token with required cnf jkt",
			cfg: IssuerConfig{
				Issuer:              secondaryIssuer,
				Audiences:           []string{audienceA},
				RequireConfirmation: true,
				ConfirmationMethods: []string{ConfirmationMethodJKT},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				c["cnf"] = map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
				return signTestJWT(t, ecPinned, c, false)
			},
			wantSub: "edge-operator-1",
			assertTok: func(t *testing.T, vt VerifiedToken) {
				require.NotNil(t, vt.Confirmed)
				assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", vt.Confirmed.JKT)
				assert.Empty(t, vt.Confirmed.X5TS256)
			},
		},
		{
			name: "valid token with required cnf x5t#S256",
			cfg: IssuerConfig{
				Issuer:              secondaryIssuer,
				Audiences:           []string{audienceA},
				RequireConfirmation: true,
				ConfirmationMethods: []string{ConfirmationMethodX5TS256},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				c["cnf"] = map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"}
				return signTestJWT(t, ecPinned, c, false)
			},
			wantSub: "edge-operator-1",
			assertTok: func(t *testing.T, vt VerifiedToken) {
				require.NotNil(t, vt.Confirmed)
				assert.Empty(t, vt.Confirmed.JKT)
				assert.Equal(t, "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2", vt.Confirmed.X5TS256)
			},
		},
		{
			name: "fail closed: key present in JWKS but not in pinned_thumbprints",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    marshalJWKS(t, ecPinned.pubJWK, ecUnpinned.pubJWK),
					PinnedThumbprints: []string{ecPinned.thumbprint},
				},
			},
			buildTok: func() string {
				return signTestJWT(t, ecUnpinned, baseClaims(), false)
			},
			wantErr: assert.AnError,
		},
		{
			name: "fail closed: rogue key with matching kid",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:         boolPtr(false),
					PinnedKeysJSON:    marshalJWKS(t, ecPinned.pubJWK),
					PinnedThumbprints: []string{ecPinned.thumbprint},
				},
			},
			buildTok: func() string {
				return signTestJWT(t, rogueEC, baseClaims(), false)
			},
			wantErr: assert.AnError,
		},
		{
			name: "fail closed: disallowed alg RS256 when only ES256 allowed",
			cfg: IssuerConfig{
				Issuer:      secondaryIssuer,
				Audiences:   []string{audienceA},
				AllowedAlgs: []string{"ES256"},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK, rsaKey.pubJWK),
				},
			},
			buildTok: func() string {
				return signTestJWT(t, rsaKey, baseClaims(), false)
			},
			wantErr: ErrDisallowedAlgorithm,
		},
		{
			name: "fail closed: alg none token rejected",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string { return algNoneToken },
			wantErr:  ErrDisallowedAlgorithm,
		},
		{
			name: "fail closed: missing cnf when require_cnf is true",
			cfg: IssuerConfig{
				Issuer:              secondaryIssuer,
				Audiences:           []string{audienceA},
				RequireConfirmation: true,
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				return signTestJWT(t, ecPinned, baseClaims(), false)
			},
			wantErr: ErrMissingConfirmation,
		},
		{
			name: "fail closed: wrong cnf method when confirmation_methods restricts to jkt",
			cfg: IssuerConfig{
				Issuer:              secondaryIssuer,
				Audiences:           []string{audienceA},
				RequireConfirmation: true,
				ConfirmationMethods: []string{ConfirmationMethodJKT},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				c["cnf"] = map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"}
				return signTestJWT(t, ecPinned, c, false)
			},
			wantErr: ErrInvalidConfirmation,
		},
		{
			name: "fail closed: malformed cnf claim",
			cfg: IssuerConfig{
				Issuer:              secondaryIssuer,
				Audiences:           []string{audienceA},
				RequireConfirmation: true,
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				c["cnf"] = "not-an-object"
				return signTestJWT(t, ecPinned, c, false)
			},
			wantErr: ErrInvalidConfirmation,
		},
		{
			name: "fail closed: expired token",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				c[jwt.ExpirationKey] = now.Add(-10 * time.Second)
				return signTestJWT(t, ecPinned, c, false)
			},
			wantErr: assert.AnError,
		},
		{
			name: "fail closed: missing exp",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				delete(c, jwt.ExpirationKey)
				return signTestJWT(t, ecPinned, c, false)
			},
			wantErr: assert.AnError,
		},
		{
			name: "fail closed: wrong audience",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				c[jwt.AudienceKey] = []string{"other-audience"}
				return signTestJWT(t, ecPinned, c, false)
			},
			wantErr: ErrAudienceMismatch,
		},
		{
			name: "fail closed: wrong issuer",
			cfg: IssuerConfig{
				Issuer:    secondaryIssuer,
				Audiences: []string{audienceA},
				JWKS: JWKSConfig{
					Discovery:      boolPtr(false),
					PinnedKeysJSON: marshalJWKS(t, ecPinned.pubJWK),
				},
			},
			buildTok: func() string {
				c := baseClaims()
				c[jwt.IssuerKey] = "https://idp.example/other"
				return signTestJWT(t, ecPinned, c, false)
			},
			wantErr: assert.AnError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			verifier, err := NewPinnedIssuerVerifier(tc.cfg)
			require.NoError(t, err)
			assert.True(t, verifier.Accepts(tc.cfg.Issuer))
			assert.False(t, verifier.Accepts("https://untrusted.example.com"))
			assert.False(t, verifier.Accepts(""))

			vt, err := verifier.VerifyAccessToken(t.Context(), tc.buildTok())
			if tc.wantErr != nil {
				require.Error(t, err)
				if !errors.Is(tc.wantErr, assert.AnError) {
					require.ErrorIs(t, err, tc.wantErr)
				}
				return
			}

			require.NoError(t, err)
			require.NotNil(t, vt.Token)
			assert.Equal(t, tc.wantSub, vt.Token.Subject())
			if tc.assertTok != nil {
				tc.assertTok(t, vt)
			}
		})
	}
}

func TestKeySetVerifier_DynamicThumbprintMismatch(t *testing.T) {
	pinnedKey := newECKeyMaterial(t, "k1")
	rotatedKey := newECKeyMaterial(t, "k2")

	cfg := IssuerConfig{
		Issuer:    "https://idp.example.com",
		Audiences: []string{"opentdf"},
		JWKS: JWKSConfig{
			PinnedThumbprints: []string{pinnedKey.thumbprint},
		},
	}

	// A key set with no pinned key fails at construction (startup).
	unpinnedSet := jwk.NewSet()
	require.NoError(t, unpinnedSet.AddKey(rotatedKey.pubJWK))
	_, err := NewKeySetVerifier(cfg, unpinnedSet, WithClockSkew(time.Minute))
	require.ErrorIs(t, err, ErrThumbprintMismatch)

	// Simulate a dynamic JWKS that later rotated to an unpinned key.
	dynamicSet := jwk.NewSet()
	require.NoError(t, dynamicSet.AddKey(pinnedKey.pubJWK))
	verifier, err := NewKeySetVerifier(cfg, dynamicSet, WithClockSkew(time.Minute))
	require.NoError(t, err)
	require.NoError(t, dynamicSet.RemoveKey(pinnedKey.pubJWK))
	require.NoError(t, dynamicSet.AddKey(rotatedKey.pubJWK))

	now := time.Now()
	tok := signTestJWT(t, rotatedKey, map[string]any{
		jwt.IssuerKey:     "https://idp.example.com",
		jwt.SubjectKey:    "alice",
		jwt.AudienceKey:   []string{"opentdf"},
		jwt.IssuedAtKey:   now.Add(-time.Minute),
		jwt.ExpirationKey: now.Add(time.Hour),
	}, false)

	_, err = verifier.VerifyAccessToken(t.Context(), tok)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrThumbprintMismatch)
}

func TestKeySetVerifier_ClockSkewOption(t *testing.T) {
	key := newECKeyMaterial(t, "skew-1")
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(key.pubJWK))
	cfg := IssuerConfig{Issuer: "https://idp.example/skew", Audiences: []string{"opentdf"}}

	now := time.Now()
	tok := signTestJWT(t, key, map[string]any{
		jwt.IssuerKey:     cfg.Issuer,
		jwt.SubjectKey:    "alice",
		jwt.AudienceKey:   []string{"opentdf"},
		jwt.ExpirationKey: now.Add(-30 * time.Second),
	}, false)

	strict, err := NewKeySetVerifier(cfg, set)
	require.NoError(t, err)
	_, err = strict.VerifyAccessToken(t.Context(), tok)
	require.Error(t, err, "expired token must fail without skew")

	lenient, err := NewKeySetVerifier(cfg, set, WithClockSkew(time.Minute))
	require.NoError(t, err)
	_, err = lenient.VerifyAccessToken(t.Context(), tok)
	require.NoError(t, err, "token within skew must pass")

	negative, err := NewKeySetVerifier(cfg, set, WithClockSkew(-time.Hour))
	require.NoError(t, err)
	_, err = negative.VerifyAccessToken(t.Context(), tok)
	require.Error(t, err, "negative skew is treated as zero")
}

func TestKeySetVerifier_AuthorizationScope(t *testing.T) {
	key := newECKeyMaterial(t, "scope-1")
	jwks := marshalJWKS(t, key.pubJWK)

	tests := []struct {
		name string
		in   IssuerAuthorization
		want IssuerAuthorization
	}{
		{name: "zero value grants nothing", in: IssuerAuthorization{}, want: IssuerAuthorization{}},
		{
			name: "allowlist trimmed and deduplicated",
			in:   IssuerAuthorization{AllowedRoles: []string{" opentdf-standard ", "opentdf-standard"}},
			want: IssuerAuthorization{AllowedRoles: []string{"opentdf-standard"}},
		},
		{
			name: "explicit full trust",
			in:   IssuerAuthorization{AllowedRoles: []string{AllRoles}, TrustSubject: true},
			want: FullIssuerAuthorization(),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewPinnedIssuerVerifier(IssuerConfig{
				Issuer:        "https://idp.example/scope",
				Audiences:     []string{"opentdf"},
				JWKS:          JWKSConfig{PinnedKeysJSON: jwks},
				Authorization: tc.in,
			})
			require.NoError(t, err)
			scoper, ok := v.(AuthorizationScoper)
			require.True(t, ok)
			assert.Equal(t, tc.want, scoper.AuthorizationScope())
		})
	}
}
