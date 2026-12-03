package auth

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

var (
	// ErrInvalidIssuerConfig indicates a malformed or incomplete issuer configuration.
	ErrInvalidIssuerConfig = errors.New("invalid issuer configuration")
	// ErrMissingIssuer indicates a token lacks a required iss claim.
	ErrMissingIssuer = errors.New("access token missing iss claim")
	// ErrUnknownIssuer indicates no configured verifier accepts the token's issuer.
	ErrUnknownIssuer = errors.New("unknown access token issuer")
	// ErrAmbiguousIssuer indicates more than one configured verifier accepts the token's issuer.
	ErrAmbiguousIssuer = errors.New("ambiguous access token issuer: multiple verifiers match")
	// ErrDisallowedAlgorithm indicates the token's JWS alg header is not allowed.
	ErrDisallowedAlgorithm = errors.New("disallowed JWS signature algorithm")
	// ErrThumbprintMismatch indicates no verification key matches the configured RFC 7638 thumbprints.
	ErrThumbprintMismatch = errors.New("no verification key matches pinned JWK thumbprints")
	// ErrMissingConfirmation indicates a required RFC 7800 cnf claim is absent.
	ErrMissingConfirmation = errors.New("access token missing required cnf claim")
	// ErrInvalidConfirmation indicates an RFC 7800 cnf claim is malformed or uses a disallowed method.
	ErrInvalidConfirmation = errors.New("invalid access token cnf claim")
	// ErrAudienceMismatch indicates the token's aud claim does not match any allowed audience.
	ErrAudienceMismatch = errors.New("access token audience mismatch")
)

const (
	// ConfirmationMethodJKT is the RFC 9449 DPoP JWK SHA-256 thumbprint confirmation method.
	ConfirmationMethodJKT = "jkt"
	// ConfirmationMethodX5TS256 is the RFC 8705 mTLS certificate SHA-256 thumbprint confirmation method.
	ConfirmationMethodX5TS256 = "x5t#S256"
)

// defaultAsymmetricAlgorithms enumerates all JWS signing algorithms and marks
// supported asymmetric algorithms as allowed. Symmetric algorithms, ES256K,
// and "none" are never allowed by default.
var defaultAsymmetricAlgorithms = map[jwa.SignatureAlgorithm]bool{
	jwa.RS256:       true,
	jwa.RS384:       true,
	jwa.RS512:       true,
	jwa.ES256:       true,
	jwa.ES384:       true,
	jwa.ES512:       true,
	jwa.PS256:       true,
	jwa.PS384:       true,
	jwa.PS512:       true,
	jwa.EdDSA:       true,
	jwa.ES256K:      false,
	jwa.HS256:       false,
	jwa.HS384:       false,
	jwa.HS512:       false,
	jwa.NoSignature: false,
}

// Verifier validates raw access tokens for one or more issuers.
//
// Experimental: the multi-issuer verifier API is new and may change. In
// particular, VerifiedToken.Token and NewKeySetVerifier expose
// github.com/lestrrat-go/jwx/v2 types, matching the rest of the platform's
// auth surface (AccessTokenVerifier, authz.RoleProvider).
type Verifier interface {
	// Accepts reports whether this verifier is authoritative for the given issuer string.
	Accepts(iss string) bool
	// VerifyAccessToken cryptographically verifies and validates a raw JWT access token.
	VerifyAccessToken(ctx context.Context, raw string) (VerifiedToken, error)
}

// VerifiedToken carries the verified JWT and metadata extracted during verification.
type VerifiedToken struct {
	// Token is the verified JWT.
	Token jwt.Token
	// Issuer is the verified iss claim.
	Issuer string
	// Claims is a plain map copy of the verified token's claims.
	Claims map[string]any
	// Confirmed holds the parsed RFC 7800 cnf claim when present. Verifiers
	// only parse and policy-check cnf; the caller must enforce the binding
	// (for example, a DPoP proof for jkt or the mTLS client certificate for
	// x5t#S256).
	Confirmed *Confirmation
}

// IssuerAuthorization scopes what a verified issuer's tokens may contribute to
// platform authorization. The zero value grants nothing beyond the platform's
// default role: role claims are dropped and the username and client ID claims
// are not used as policy subjects.
type IssuerAuthorization struct {
	// AllowedRoles lists the role values (as returned by the configured role
	// provider) that tokens from this issuer may carry into authorization.
	// Roles not in the list are dropped. "*" allows every role and must be the
	// only entry. Empty (the default) drops all roles.
	AllowedRoles []string `mapstructure:"allowed_roles" json:"allowed_roles"`
	// TrustSubject lets this issuer's username and client ID claims be used as
	// authorization policy subjects. Defaults to false so an added issuer
	// cannot match policies written for another issuer's users or clients.
	TrustSubject bool `mapstructure:"trust_subject" json:"trust_subject"`
}

// FullIssuerAuthorization trusts every role and subject an issuer asserts.
// The platform uses it for the primary server.auth.issuer.
func FullIssuerAuthorization() IssuerAuthorization {
	return IssuerAuthorization{AllowedRoles: []string{AllRoles}, TrustSubject: true}
}

// AllRoles is the IssuerAuthorization.AllowedRoles wildcard.
const AllRoles = "*"

// AuthorizationScoper is implemented by Verifiers that declare how much their
// issuers are trusted for platform authorization. Verifiers registered with
// the platform that do not implement it get the zero IssuerAuthorization.
type AuthorizationScoper interface {
	AuthorizationScope() IssuerAuthorization
}

// Confirmation holds parsed RFC 7800 confirmation (`cnf`) claim fields.
type Confirmation struct {
	JKT     string
	X5TS256 string
}

// IssuerConfig configures a trusted JWT issuer and its verification policy.
type IssuerConfig struct {
	Issuer              string     `mapstructure:"issuer" json:"issuer"`
	Audiences           []string   `mapstructure:"audiences" json:"audiences"`
	JWKS                JWKSConfig `mapstructure:"jwks" json:"jwks"`
	AllowedAlgs         []string   `mapstructure:"allowed_algs" json:"allowed_algs"`
	RequireConfirmation bool       `mapstructure:"require_cnf" json:"require_cnf"`
	ConfirmationMethods []string   `mapstructure:"confirmation_methods" json:"confirmation_methods"`
	// Authorization scopes the roles and subjects this issuer's tokens may
	// contribute to platform authorization. Defaults to none.
	Authorization IssuerAuthorization `mapstructure:"authorization" json:"authorization"`
}

// JWKSConfig configures how verification keys are resolved and pinned for an issuer.
//
// Key source precedence: PinnedKeysFile/PinnedKeysJSON (offline, no network)
// take priority. Otherwise, when JWKSURI is set and Discovery is unset or
// false, keys are fetched from JWKSURI directly with no OIDC discovery. When
// Discovery is true, or neither JWKSURI nor pinned keys are set, the issuer's
// /.well-known/openid-configuration is fetched; JWKSURI then overrides the
// discovered jwks_uri.
type JWKSConfig struct {
	Discovery         *bool    `mapstructure:"discovery" json:"discovery"`
	JWKSURI           string   `mapstructure:"jwks_uri" json:"jwks_uri"`
	PinnedKeysFile    string   `mapstructure:"pinned_keys_file" json:"pinned_keys_file"`
	PinnedKeysJSON    string   `mapstructure:"pinned_keys_json" json:"pinned_keys_json"`
	PinnedThumbprints []string `mapstructure:"pinned_thumbprints" json:"pinned_thumbprints"`
}

// JWKThumbprintSHA256 computes the RFC 7638 SHA-256 JWK thumbprint encoded as
// unpadded base64url (matching RFC 7638 §3.1 and RFC 9449 cnf.jkt).
func JWKThumbprintSHA256(key jwk.Key) (string, error) {
	if key == nil {
		return "", errors.New("cannot compute thumbprint for nil JWK")
	}
	tp, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("compute RFC 7638 SHA-256 thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// ParseConfirmation parses an RFC 7800 `cnf` claim from a JWT when present.
// The boolean return reports whether a `cnf` claim was present on the token.
func ParseConfirmation(token jwt.Token) (Confirmation, bool, error) {
	if token == nil {
		return Confirmation{}, false, nil
	}
	rawCNF, ok := token.Get("cnf")
	if !ok {
		return Confirmation{}, false, nil
	}
	cnfMap, ok := rawCNF.(map[string]any)
	if !ok {
		return Confirmation{}, false, fmt.Errorf("%w: cnf claim must be an object", ErrInvalidConfirmation)
	}

	var confirmed Confirmation
	if rawJKT, exists := cnfMap[ConfirmationMethodJKT]; exists {
		jkt, isStr := rawJKT.(string)
		if !isStr || strings.TrimSpace(jkt) == "" {
			return Confirmation{}, false, fmt.Errorf("%w: cnf.jkt must be a non-empty string", ErrInvalidConfirmation)
		}
		confirmed.JKT = jkt
	}
	if rawX5T, exists := cnfMap[ConfirmationMethodX5TS256]; exists {
		x5t, isStr := rawX5T.(string)
		if !isStr || strings.TrimSpace(x5t) == "" {
			return Confirmation{}, false, fmt.Errorf("%w: cnf.x5t#S256 must be a non-empty string", ErrInvalidConfirmation)
		}
		confirmed.X5TS256 = x5t
	}
	return confirmed, true, nil
}

// VerifierOption configures optional Verifier behavior.
type VerifierOption func(*verifierOptions)

type verifierOptions struct {
	skew time.Duration
}

// WithClockSkew sets the acceptable clock skew for exp/nbf/iat validation.
// Negative values are treated as zero.
func WithClockSkew(skew time.Duration) VerifierOption {
	return func(o *verifierOptions) {
		o.skew = max(skew, 0)
	}
}

// NewPinnedIssuerVerifier creates an offline Verifier backed strictly by static
// pinned JWKS material (PinnedKeysJSON and/or PinnedKeysFile) and optional
// RFC 7638 SHA-256 JWK thumbprint pins. It makes zero network calls.
func NewPinnedIssuerVerifier(cfg IssuerConfig, opts ...VerifierOption) (Verifier, error) {
	if cfg.JWKS.Discovery != nil && *cfg.JWKS.Discovery {
		return nil, fmt.Errorf("%w: pinned issuer verifier requires jwks.discovery to be false or unset", ErrInvalidIssuerConfig)
	}
	if strings.TrimSpace(cfg.JWKS.JWKSURI) != "" {
		return nil, fmt.Errorf("%w: pinned issuer verifier cannot be combined with jwks.jwks_uri", ErrInvalidIssuerConfig)
	}

	pinnedJSON := strings.TrimSpace(cfg.JWKS.PinnedKeysJSON)
	pinnedFile := strings.TrimSpace(cfg.JWKS.PinnedKeysFile)
	if pinnedJSON == "" && pinnedFile == "" {
		return nil, fmt.Errorf("%w: pinned issuer verifier requires jwks.pinned_keys_json or jwks.pinned_keys_file", ErrInvalidIssuerConfig)
	}

	keySet := jwk.NewSet()
	if pinnedFile != "" {
		data, err := os.ReadFile(pinnedFile)
		if err != nil {
			return nil, fmt.Errorf("%w: read jwks.pinned_keys_file %q: %w", ErrInvalidIssuerConfig, pinnedFile, err)
		}
		if err := appendPublicKeys(keySet, data); err != nil {
			return nil, fmt.Errorf("%w: parse jwks.pinned_keys_file %q: %w", ErrInvalidIssuerConfig, pinnedFile, err)
		}
	}
	if pinnedJSON != "" {
		if err := appendPublicKeys(keySet, []byte(pinnedJSON)); err != nil {
			return nil, fmt.Errorf("%w: parse jwks.pinned_keys_json: %w", ErrInvalidIssuerConfig, err)
		}
	}
	if keySet.Len() == 0 {
		return nil, fmt.Errorf("%w: pinned JWKS contains no usable verification keys", ErrInvalidIssuerConfig)
	}

	pinnedThumbprints, err := normalizeThumbprints(cfg.JWKS.PinnedThumbprints)
	if err != nil {
		return nil, err
	}
	if len(pinnedThumbprints) > 0 {
		filtered, err := filterKeySetByThumbprints(keySet, pinnedThumbprints)
		if err != nil {
			return nil, err
		}
		if filtered.Len() == 0 {
			return nil, fmt.Errorf("%w: none of the %d pinned JWKS keys matched configured pinned_thumbprints", ErrThumbprintMismatch, keySet.Len())
		}
		keySet = filtered
	}

	return NewKeySetVerifier(cfg, keySet, opts...)
}

// NewKeySetVerifier creates a Verifier enforcing cfg's verification policy
// against keySet (which may be a static jwk.Set or a refreshing jwk.CachedSet).
// Tokens must carry iss, aud and exp. When cfg.JWKS.PinnedThumbprints is set,
// keySet must currently contain at least one pinned key.
func NewKeySetVerifier(cfg IssuerConfig, keySet jwk.Set, opts ...VerifierOption) (Verifier, error) {
	issuer := strings.TrimSpace(cfg.Issuer)
	if issuer == "" {
		return nil, fmt.Errorf("%w: issuer is required", ErrInvalidIssuerConfig)
	}
	if keySet == nil {
		return nil, fmt.Errorf("%w: key set is required", ErrInvalidIssuerConfig)
	}

	audiences, err := normalizeAudiences(cfg.Audiences)
	if err != nil {
		return nil, err
	}
	allowedAlgs, err := normalizeAllowedAlgs(cfg.AllowedAlgs)
	if err != nil {
		return nil, err
	}
	pinnedThumbprints, err := normalizeThumbprints(cfg.JWKS.PinnedThumbprints)
	if err != nil {
		return nil, err
	}
	confirmationMethods, err := normalizeConfirmationMethods(cfg.ConfirmationMethods)
	if err != nil {
		return nil, err
	}

	authorization, err := NormalizeIssuerAuthorization(cfg.Authorization)
	if err != nil {
		return nil, err
	}
	if len(pinnedThumbprints) > 0 {
		if err := requirePinnedKeyPresent(keySet, pinnedThumbprints); err != nil {
			return nil, err
		}
	}

	var o verifierOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}

	return &keySetVerifier{
		issuer:              issuer,
		audiences:           audiences,
		keySet:              keySet,
		allowedAlgs:         allowedAlgs,
		pinnedThumbprints:   pinnedThumbprints,
		requireConfirmation: cfg.RequireConfirmation,
		confirmationMethods: confirmationMethods,
		authorization:       authorization,
		skew:                o.skew,
	}, nil
}

// NormalizeIssuerAuthorization trims and validates an IssuerAuthorization.
func NormalizeIssuerAuthorization(a IssuerAuthorization) (IssuerAuthorization, error) {
	out := IssuerAuthorization{TrustSubject: a.TrustSubject}
	for _, role := range a.AllowedRoles {
		trimmed := strings.TrimSpace(role)
		if trimmed == "" {
			return IssuerAuthorization{}, fmt.Errorf("%w: authorization.allowed_roles entries must be non-empty", ErrInvalidIssuerConfig)
		}
		if !slices.Contains(out.AllowedRoles, trimmed) {
			out.AllowedRoles = append(out.AllowedRoles, trimmed)
		}
	}
	if slices.Contains(out.AllowedRoles, AllRoles) && len(out.AllowedRoles) > 1 {
		return IssuerAuthorization{}, fmt.Errorf("%w: authorization.allowed_roles wildcard %q must be the only entry", ErrInvalidIssuerConfig, AllRoles)
	}
	return out, nil
}

// requirePinnedKeyPresent fails when keySet holds no key matching a pinned
// thumbprint, so a mistyped pin fails at startup instead of on every request.
func requirePinnedKeyPresent(keySet jwk.Set, pins map[string]struct{}) error {
	seen := 0
	for i := range keySet.Len() {
		key, ok := keySet.Key(i)
		if !ok || key == nil {
			continue
		}
		seen++
		tp, err := JWKThumbprintSHA256(key)
		if err != nil {
			continue
		}
		if _, pinned := pins[tp]; pinned {
			return nil
		}
	}
	return fmt.Errorf("%w: none of the %d keys in the key set matched configured pinned_thumbprints", ErrThumbprintMismatch, seen)
}

type keySetVerifier struct {
	issuer              string
	audiences           map[string]struct{}
	keySet              jwk.Set
	allowedAlgs         map[jwa.SignatureAlgorithm]struct{}
	pinnedThumbprints   map[string]struct{}
	requireConfirmation bool
	confirmationMethods []string
	authorization       IssuerAuthorization
	skew                time.Duration
}

func (v *keySetVerifier) Accepts(iss string) bool {
	return iss != "" && iss == v.issuer
}

// AuthorizationScope implements AuthorizationScoper.
func (v *keySetVerifier) AuthorizationScope() IssuerAuthorization {
	return IssuerAuthorization{
		AllowedRoles: slices.Clone(v.authorization.AllowedRoles),
		TrustSubject: v.authorization.TrustSubject,
	}
}

func (v *keySetVerifier) VerifyAccessToken(ctx context.Context, raw string) (VerifiedToken, error) {
	if raw == "" {
		return VerifiedToken{}, errors.New("access token is empty")
	}

	msg, err := jws.Parse([]byte(raw))
	if err != nil {
		return VerifiedToken{}, fmt.Errorf("parse JWS envelope: %w", err)
	}
	if len(msg.Signatures()) != 1 {
		return VerifiedToken{}, fmt.Errorf("expected exactly 1 JWS signature, got %d", len(msg.Signatures()))
	}

	hdr := msg.Signatures()[0].ProtectedHeaders()
	alg := hdr.Algorithm()
	if alg == "" || alg == jwa.NoSignature {
		return VerifiedToken{}, fmt.Errorf("%w: missing or none algorithm", ErrDisallowedAlgorithm)
	}
	if _, ok := v.allowedAlgs[alg]; !ok {
		return VerifiedToken{}, fmt.Errorf("%w: %q", ErrDisallowedAlgorithm, alg)
	}

	cand := v.candidateKeys(ctx, alg, hdr.KeyID())
	if len(cand.candidates) == 0 {
		if len(v.pinnedThumbprints) > 0 && cand.sawKeys && !cand.matchedThumbprint {
			return VerifiedToken{}, ErrThumbprintMismatch
		}
		return VerifiedToken{}, fmt.Errorf("no matching verification key found for issuer %q (alg=%s, kid=%q)", v.issuer, alg, hdr.KeyID())
	}

	var (
		verified jwt.Token
		lastErr  error
	)
	for _, key := range cand.candidates {
		tok, parseErr := jwt.Parse(
			[]byte(raw),
			jwt.WithKey(alg, key),
			jwt.WithValidate(true),
			jwt.WithIssuer(v.issuer),
			jwt.WithRequiredClaim(jwt.ExpirationKey),
			jwt.WithAcceptableSkew(v.skew),
		)
		if parseErr == nil {
			verified = tok
			break
		}
		lastErr = parseErr
	}
	if verified == nil {
		return VerifiedToken{}, lastErr
	}

	if err := v.validateAudience(verified); err != nil {
		return VerifiedToken{}, err
	}

	confirmed, hasConfirmation, err := v.validateConfirmation(verified)
	if err != nil {
		return VerifiedToken{}, err
	}
	var confirmedPtr *Confirmation
	if hasConfirmation {
		confirmedPtr = &confirmed
	}

	claims, err := verified.AsMap(ctx)
	if err != nil {
		return VerifiedToken{}, fmt.Errorf("extract token claims: %w", err)
	}

	return VerifiedToken{
		Token:     verified,
		Issuer:    verified.Issuer(),
		Claims:    claims,
		Confirmed: confirmedPtr,
	}, nil
}

type candidateKeyResult struct {
	candidates        []jwk.Key
	sawKeys           bool
	matchedThumbprint bool
}

func (v *keySetVerifier) candidateKeys(ctx context.Context, alg jwa.SignatureAlgorithm, kid string) candidateKeyResult {
	var (
		exactKID          []jwk.Key
		keylessKID        []jwk.Key
		sawKeys           bool
		matchedThumbprint bool
	)

	for iter := v.keySet.Keys(ctx); iter.Next(ctx); {
		key, ok := iter.Pair().Value.(jwk.Key)
		if !ok || key == nil {
			continue
		}
		sawKeys = true

		if use := key.KeyUsage(); use != "" && use != jwk.ForSignature.String() {
			continue
		}

		if len(v.pinnedThumbprints) > 0 {
			tp, tpErr := JWKThumbprintSHA256(key)
			if tpErr != nil {
				continue
			}
			if _, pinned := v.pinnedThumbprints[tp]; !pinned {
				continue
			}
			matchedThumbprint = true
		}

		if keyAlg := key.Algorithm(); keyAlg != nil && keyAlg.String() != "" && keyAlg.String() != alg.String() {
			continue
		}

		if !keyCompatibleWithAlg(key, alg) {
			continue
		}

		if kid == "" {
			exactKID = append(exactKID, key)
			continue
		}

		switch key.KeyID() {
		case kid:
			exactKID = append(exactKID, key)
		case "":
			keylessKID = append(keylessKID, key)
		}
	}

	if len(exactKID) > 0 {
		return candidateKeyResult{
			candidates:        exactKID,
			sawKeys:           sawKeys,
			matchedThumbprint: matchedThumbprint,
		}
	}
	return candidateKeyResult{
		candidates:        keylessKID,
		sawKeys:           sawKeys,
		matchedThumbprint: matchedThumbprint,
	}
}

func (v *keySetVerifier) validateAudience(token jwt.Token) error {
	if len(v.audiences) == 0 {
		return nil
	}
	for _, aud := range token.Audience() {
		if _, ok := v.audiences[aud]; ok {
			return nil
		}
	}
	return fmt.Errorf(`%w: "aud" not satisfied`, ErrAudienceMismatch)
}

func (v *keySetVerifier) validateConfirmation(token jwt.Token) (Confirmation, bool, error) {
	confirmed, ok, err := ParseConfirmation(token)
	if err != nil {
		return Confirmation{}, false, err
	}
	if !ok {
		if v.requireConfirmation {
			return Confirmation{}, false, ErrMissingConfirmation
		}
		return Confirmation{}, false, nil
	}

	if len(v.confirmationMethods) > 0 {
		if !confirmationMatchesMethods(&confirmed, v.confirmationMethods) {
			return Confirmation{}, false, fmt.Errorf("%w: cnf claim does not satisfy allowed confirmation_methods %v", ErrInvalidConfirmation, v.confirmationMethods)
		}
		return confirmed, true, nil
	}

	if v.requireConfirmation && confirmed.JKT == "" && confirmed.X5TS256 == "" {
		return Confirmation{}, false, fmt.Errorf("%w: cnf claim contains no supported confirmation method", ErrInvalidConfirmation)
	}
	return confirmed, true, nil
}

func confirmationMatchesMethods(confirmed *Confirmation, methods []string) bool {
	if confirmed == nil {
		return false
	}
	for _, method := range methods {
		switch method {
		case ConfirmationMethodJKT:
			if confirmed.JKT != "" {
				return true
			}
		case ConfirmationMethodX5TS256:
			if confirmed.X5TS256 != "" {
				return true
			}
		}
	}
	return false
}

func appendPublicKeys(dst jwk.Set, raw []byte) error {
	parsed, err := jwk.Parse(raw)
	if err != nil {
		return err
	}
	for i := range parsed.Len() {
		key, ok := parsed.Key(i)
		if !ok || key == nil {
			continue
		}
		if key.KeyType() == jwa.OctetSeq {
			return errors.New("symmetric (oct) keys are not supported for pinned JWKS verification")
		}
		pub, err := jwk.PublicKeyOf(key)
		if err != nil {
			return fmt.Errorf("extract public key: %w", err)
		}
		if err := dst.AddKey(pub); err != nil {
			return fmt.Errorf("add key to set: %w", err)
		}
	}
	return nil
}

func filterKeySetByThumbprints(src jwk.Set, allowed map[string]struct{}) (jwk.Set, error) {
	dst := jwk.NewSet()
	for i := range src.Len() {
		key, ok := src.Key(i)
		if !ok || key == nil {
			continue
		}
		tp, err := JWKThumbprintSHA256(key)
		if err != nil {
			return nil, err
		}
		if _, match := allowed[tp]; match {
			if err := dst.AddKey(key); err != nil {
				return nil, err
			}
		}
	}
	return dst, nil
}

func normalizeAudiences(audiences []string) (map[string]struct{}, error) {
	result := make(map[string]struct{}, len(audiences))
	for _, aud := range audiences {
		trimmed := strings.TrimSpace(aud)
		if trimmed == "" {
			return nil, fmt.Errorf("%w: audience entries must be non-empty", ErrInvalidIssuerConfig)
		}
		result[trimmed] = struct{}{}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("%w: at least one audience is required", ErrInvalidIssuerConfig)
	}
	return result, nil
}

func normalizeAllowedAlgs(algs []string) (map[jwa.SignatureAlgorithm]struct{}, error) {
	if len(algs) == 0 {
		out := make(map[jwa.SignatureAlgorithm]struct{}, len(defaultAsymmetricAlgorithms))
		for alg, allowed := range defaultAsymmetricAlgorithms {
			if allowed {
				out[alg] = struct{}{}
			}
		}
		return out, nil
	}

	out := make(map[jwa.SignatureAlgorithm]struct{}, len(algs))
	for _, rawAlg := range algs {
		trimmed := strings.TrimSpace(rawAlg)
		if trimmed == "" || strings.EqualFold(trimmed, jwa.NoSignature.String()) {
			return nil, fmt.Errorf("%w: algorithm %q is not allowed", ErrInvalidIssuerConfig, rawAlg)
		}
		var alg jwa.SignatureAlgorithm
		if err := alg.Accept(trimmed); err != nil {
			return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidIssuerConfig, rawAlg)
		}
		if !defaultAsymmetricAlgorithms[alg] {
			return nil, fmt.Errorf("%w: asymmetric algorithm required, got %q", ErrInvalidIssuerConfig, rawAlg)
		}
		out[alg] = struct{}{}
	}
	return out, nil
}

func normalizeThumbprints(thumbprints []string) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(thumbprints))
	for _, tp := range thumbprints {
		trimmed := strings.TrimSpace(tp)
		if trimmed == "" {
			return nil, fmt.Errorf("%w: pinned_thumbprints entries must be non-empty", ErrInvalidIssuerConfig)
		}
		decoded, err := base64.RawURLEncoding.DecodeString(trimmed)
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("%w: pinned_thumbprints entry %q must be an unpadded base64url RFC 7638 SHA-256 thumbprint", ErrInvalidIssuerConfig, trimmed)
		}
		out[trimmed] = struct{}{}
	}
	return out, nil
}

func normalizeConfirmationMethods(methods []string) ([]string, error) {
	if len(methods) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(methods))
	for _, m := range methods {
		trimmed := strings.TrimSpace(m)
		switch trimmed {
		case ConfirmationMethodJKT, ConfirmationMethodX5TS256:
			if !slices.Contains(out, trimmed) {
				out = append(out, trimmed)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported confirmation method %q", ErrInvalidIssuerConfig, m)
		}
	}
	return out, nil
}

type ellipticCurveKey interface {
	Crv() jwa.EllipticCurveAlgorithm
}

func keyCompatibleWithAlg(key jwk.Key, alg jwa.SignatureAlgorithm) bool {
	switch alg {
	case jwa.RS256, jwa.RS384, jwa.RS512, jwa.PS256, jwa.PS384, jwa.PS512:
		return key.KeyType() == jwa.RSA
	case jwa.ES256:
		ecKey, ok := key.(ellipticCurveKey)
		return key.KeyType() == jwa.EC && ok && ecKey.Crv() == jwa.P256
	case jwa.ES384:
		ecKey, ok := key.(ellipticCurveKey)
		return key.KeyType() == jwa.EC && ok && ecKey.Crv() == jwa.P384
	case jwa.ES512:
		ecKey, ok := key.(ellipticCurveKey)
		return key.KeyType() == jwa.EC && ok && ecKey.Crv() == jwa.P521
	case jwa.EdDSA:
		okpKey, ok := key.(ellipticCurveKey)
		return key.KeyType() == jwa.OKP && ok && okpKey.Crv() == jwa.Ed25519
	case jwa.ES256K, jwa.HS256, jwa.HS384, jwa.HS512, jwa.NoSignature:
		return false
	default:
		return false
	}
}
