package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/opentdf/platform/service/logger"
	pkgauth "github.com/opentdf/platform/service/pkg/auth"
)

var errNilTokenVerifier = errors.New("access token verifier is not configured")

// AccessTokenVerifier validates raw access tokens.
type AccessTokenVerifier interface {
	VerifyAccessToken(ctx context.Context, tokenRaw string) (jwt.Token, error)
}

// TokenVerifier validates access tokens by routing each token strictly to the
// single configured issuer verifier that accepts its unverified `iss` claim.
// When configured with only legacy single-issuer settings (no Issuers list and
// no programmatic verifiers), it preserves exact legacy validation behavior.
type TokenVerifier struct {
	verifiers []pkgauth.Verifier
	// scopes[i] is the authorization scope of verifiers[i].
	scopes            []pkgauth.IssuerAuthorization
	legacySingle      bool
	oidcConfiguration AuthNConfig
	log               *logger.Logger
}

// legacyOIDCVerifier preserves exact upstream jwx single-issuer verification
// semantics (including exact jwt.Parse error messages) for the synthesized
// primary issuer configured via legacy AuthNConfig.Issuer + AuthNConfig.Audience.
type legacyOIDCVerifier struct {
	keySet   jwk.Set
	issuer   string
	audience string
	skew     time.Duration
}

func (v *legacyOIDCVerifier) Accepts(iss string) bool {
	return iss != "" && iss == v.issuer
}

func (v *legacyOIDCVerifier) VerifyAccessToken(ctx context.Context, raw string) (pkgauth.VerifiedToken, error) {
	token, err := jwt.Parse([]byte(raw),
		jwt.WithKeySet(v.keySet, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithAcceptableSkew(v.skew),
	)
	if err != nil {
		return pkgauth.VerifiedToken{}, err
	}

	claims, err := token.AsMap(ctx)
	if err != nil {
		return pkgauth.VerifiedToken{}, err
	}
	var confirmed *pkgauth.Confirmation
	if cnf, ok, cnfErr := pkgauth.ParseConfirmation(token); cnfErr == nil && ok {
		confirmed = &cnf
	}

	return pkgauth.VerifiedToken{
		Token:     token,
		Issuer:    token.Issuer(),
		Claims:    claims,
		Confirmed: confirmed,
	}, nil
}

func newTokenVerifier(
	ctx context.Context,
	cfg AuthNConfig,
	programmatic []pkgauth.Verifier,
	log *logger.Logger,
) (*TokenVerifier, *OIDCConfiguration, error) {
	for i, v := range programmatic {
		if v == nil {
			return nil, nil, fmt.Errorf("programmatic access token verifier at index %d is nil", i)
		}
	}

	if err := cfg.validateAuthNConfigWithVerifiers(log, len(programmatic) > 0); err != nil {
		return nil, nil, err
	}
	issuerScopes := make([]pkgauth.IssuerAuthorization, len(cfg.Issuers))
	for i, issCfg := range cfg.Issuers {
		scope, err := pkgauth.NormalizeIssuerAuthorization(issCfg.Authorization)
		if err != nil {
			return nil, nil, fmt.Errorf("configure issuer %q: %w", strings.TrimSpace(issCfg.Issuer), err)
		}
		issuerScopes[i] = scope
	}

	var (
		cache          *jwk.Cache
		cacheInterval  time.Duration
		cacheReady     bool
		registeredJWKS = make(map[string]struct{})
	)
	registerJWKS := func(jwksURI string) (jwk.Set, error) {
		if !cacheReady {
			cache = jwk.NewCache(ctx)
			interval, parseErr := time.ParseDuration(cfg.CacheRefresh)
			if parseErr != nil {
				if log != nil {
					log.ErrorContext(ctx,
						"invalid cache_refresh_interval",
						slog.String("cache_refresh_interval", cfg.CacheRefresh),
						slog.Any("err", parseErr),
					)
				}
				interval = refreshInterval
			}
			cacheInterval = interval
			cacheReady = true
		}

		if _, registered := registeredJWKS[jwksURI]; !registered {
			if err := cache.Register(jwksURI, jwk.WithMinRefreshInterval(cacheInterval)); err != nil {
				return nil, err
			}
			if _, err := cache.Refresh(ctx, jwksURI); err != nil {
				return nil, err
			}
			registeredJWKS[jwksURI] = struct{}{}
		}

		return jwk.NewCachedSet(cache, jwksURI), nil
	}

	var (
		verifiers         = make([]pkgauth.Verifier, 0, len(cfg.Issuers)+len(programmatic)+1)
		scopes            = make([]pkgauth.IssuerAuthorization, 0, len(cfg.Issuers)+len(programmatic)+1)
		primaryOIDC       *OIDCConfiguration
		configuredIssuers = make(map[string]struct{}, len(cfg.Issuers))
		resolvedIssuers   = make(map[string]struct{}, len(cfg.Issuers))
	)

	for i, issCfg := range cfg.Issuers {
		issCfg.Issuer = strings.TrimSpace(issCfg.Issuer)
		if len(issCfg.Audiences) == 0 && strings.TrimSpace(cfg.Audience) != "" {
			issCfg.Audiences = []string{strings.TrimSpace(cfg.Audience)}
		}

		hasPinnedKeys := strings.TrimSpace(issCfg.JWKS.PinnedKeysJSON) != "" || strings.TrimSpace(issCfg.JWKS.PinnedKeysFile) != ""
		directJWKSURI := strings.TrimSpace(issCfg.JWKS.JWKSURI)
		discoveryDisabled := issCfg.JWKS.Discovery != nil && !*issCfg.JWKS.Discovery
		// A jwks_uri without an explicit discovery: true is fetched directly;
		// no /.well-known/openid-configuration request is made.
		useDirectJWKS := discoveryDisabled || (issCfg.JWKS.Discovery == nil && directJWKSURI != "")

		var (
			verifier        pkgauth.Verifier
			effectiveIssuer = issCfg.Issuer
			err             error
		)

		switch {
		case hasPinnedKeys:
			verifier, err = pkgauth.NewPinnedIssuerVerifier(issCfg, pkgauth.WithClockSkew(cfg.TokenSkew))
			if err != nil {
				return nil, nil, fmt.Errorf("configure pinned issuer %q: %w", issCfg.Issuer, err)
			}
		case useDirectJWKS:
			if directJWKSURI == "" {
				return nil, nil, fmt.Errorf("configure issuer %q: %w: jwks.discovery is false without pinned keys or jwks_uri", issCfg.Issuer, pkgauth.ErrInvalidIssuerConfig)
			}
			keySet, regErr := registerJWKS(directJWKSURI)
			if regErr != nil {
				return nil, nil, fmt.Errorf("register JWKS for issuer %q: %w", issCfg.Issuer, regErr)
			}
			verifier, err = pkgauth.NewKeySetVerifier(issCfg, keySet, pkgauth.WithClockSkew(cfg.TokenSkew))
			if err != nil {
				return nil, nil, fmt.Errorf("configure issuer %q: %w", issCfg.Issuer, err)
			}
		default:
			oidcConfig, discErr := DiscoverOIDCConfiguration(ctx, issCfg.Issuer, log)
			if discErr != nil {
				return nil, nil, discErr
			}
			if oidcConfig.Issuer != "" {
				effectiveIssuer = oidcConfig.Issuer
			}
			jwksURI := directJWKSURI
			if jwksURI == "" {
				jwksURI = oidcConfig.JwksURI
			}
			if jwksURI == "" {
				return nil, nil, fmt.Errorf("configure issuer %q: %w: discovered OIDC configuration has empty jwks_uri", issCfg.Issuer, pkgauth.ErrInvalidIssuerConfig)
			}
			keySet, regErr := registerJWKS(jwksURI)
			if regErr != nil {
				return nil, nil, fmt.Errorf("register JWKS for issuer %q: %w", issCfg.Issuer, regErr)
			}
			effectiveCfg := issCfg
			effectiveCfg.Issuer = effectiveIssuer
			verifier, err = pkgauth.NewKeySetVerifier(effectiveCfg, keySet, pkgauth.WithClockSkew(cfg.TokenSkew))
			if err != nil {
				return nil, nil, fmt.Errorf("configure issuer %q: %w", issCfg.Issuer, err)
			}
			if primaryOIDC == nil {
				primaryOIDC = oidcConfig
			}
		}

		configuredIssuers[issCfg.Issuer] = struct{}{}
		resolvedIssuers[effectiveIssuer] = struct{}{}
		verifiers = append(verifiers, verifier)
		scopes = append(scopes, issuerScopes[i])
	}

	// Synthesize the legacy single-issuer primary verifier when configured and not
	// already covered by an explicit entry in cfg.Issuers.
	legacyIssuer := strings.TrimSpace(cfg.Issuer)
	switch {
	case legacyIssuer != "":
		res, err := synthesizeLegacyIssuerVerifier(
			ctx,
			legacyIssuer,
			cfg.Audience,
			cfg.TokenSkew,
			configuredIssuers,
			resolvedIssuers,
			registerJWKS,
			log,
		)
		if err != nil {
			return nil, nil, err
		}
		if res.effectiveIssuer != "" {
			cfg.Issuer = res.effectiveIssuer
		}
		if primaryOIDC == nil && res.oidcConfig != nil {
			primaryOIDC = res.oidcConfig
		}
		if res.verifier != nil {
			// The primary server.auth.issuer keeps full role and subject trust.
			verifiers = append([]pkgauth.Verifier{res.verifier}, verifiers...)
			scopes = append([]pkgauth.IssuerAuthorization{pkgauth.FullIssuerAuthorization()}, scopes...)
		}
	case len(cfg.Issuers) > 0:
		if primaryOIDC != nil && primaryOIDC.Issuer != "" {
			cfg.Issuer = primaryOIDC.Issuer
		} else {
			cfg.Issuer = strings.TrimSpace(cfg.Issuers[0].Issuer)
		}
	}

	if err := checkProgrammaticOverlap(programmatic, configuredIssuers, resolvedIssuers, map[string]struct{}{
		legacyIssuer: {},
		cfg.Issuer:   {},
	}); err != nil {
		return nil, nil, err
	}
	for i, v := range programmatic {
		scope, err := programmaticScope(v)
		if err != nil {
			return nil, nil, fmt.Errorf("programmatic access token verifier at index %d: %w", i, err)
		}
		verifiers = append(verifiers, v)
		scopes = append(scopes, scope)
	}
	if len(verifiers) == 0 {
		return nil, nil, errNilTokenVerifier
	}

	legacySingle := len(cfg.Issuers) == 0 && len(programmatic) == 0 && len(verifiers) == 1

	return &TokenVerifier{
		verifiers:         verifiers,
		scopes:            scopes,
		legacySingle:      legacySingle,
		oidcConfiguration: cfg,
		log:               log,
	}, primaryOIDC, nil
}

// checkProgrammaticOverlap fails startup when a programmatic verifier accepts
// an issuer that is also configured, which would otherwise make every token
// for that issuer fail with ErrAmbiguousIssuer at request time.
func checkProgrammaticOverlap(programmatic []pkgauth.Verifier, issuerSets ...map[string]struct{}) error {
	seen := make(map[string]struct{})
	for _, set := range issuerSets {
		for iss := range set {
			if _, dup := seen[iss]; dup || iss == "" {
				continue
			}
			seen[iss] = struct{}{}
			for i, v := range programmatic {
				if v.Accepts(iss) {
					return fmt.Errorf("%w: programmatic access token verifier at index %d accepts configured issuer %q", pkgauth.ErrAmbiguousIssuer, i, iss)
				}
			}
		}
	}
	return nil
}

// programmaticScope returns the authorization scope a programmatic verifier
// declares, or the zero scope (no roles, no subjects) when it declares none.
// Invalid scopes fail startup instead of silently dropping privileges.
func programmaticScope(v pkgauth.Verifier) (pkgauth.IssuerAuthorization, error) {
	scoper, ok := v.(pkgauth.AuthorizationScoper)
	if !ok {
		return pkgauth.IssuerAuthorization{}, nil
	}
	return pkgauth.NormalizeIssuerAuthorization(scoper.AuthorizationScope())
}

type legacyIssuerResult struct {
	verifier        pkgauth.Verifier
	oidcConfig      *OIDCConfiguration
	effectiveIssuer string
}

func synthesizeLegacyIssuerVerifier(
	ctx context.Context,
	legacyIssuer string,
	audience string,
	tokenSkew time.Duration,
	configuredIssuers map[string]struct{},
	resolvedIssuers map[string]struct{},
	registerJWKS func(string) (jwk.Set, error),
	log *logger.Logger,
) (legacyIssuerResult, error) {
	if _, covered := configuredIssuers[legacyIssuer]; covered {
		return legacyIssuerResult{}, nil
	}
	if _, covered := resolvedIssuers[legacyIssuer]; covered {
		return legacyIssuerResult{}, nil
	}

	oidcConfig, err := DiscoverOIDCConfiguration(ctx, legacyIssuer, log)
	if err != nil {
		return legacyIssuerResult{}, err
	}
	effectiveIssuer := legacyIssuer
	if oidcConfig.Issuer != "" && oidcConfig.Issuer != legacyIssuer {
		effectiveIssuer = oidcConfig.Issuer
	}

	res := legacyIssuerResult{
		oidcConfig:      oidcConfig,
		effectiveIssuer: effectiveIssuer,
	}
	if _, alreadyResolved := resolvedIssuers[effectiveIssuer]; alreadyResolved {
		return res, nil
	}

	keySet, err := registerJWKS(oidcConfig.JwksURI)
	if err != nil {
		return legacyIssuerResult{}, err
	}
	res.verifier = &legacyOIDCVerifier{
		keySet:   keySet,
		issuer:   effectiveIssuer,
		audience: audience,
		skew:     tokenSkew,
	}
	resolvedIssuers[effectiveIssuer] = struct{}{}
	return res, nil
}

// NewTokenVerifier creates a reusable verifier backed by the configured IdP(s).
func NewTokenVerifier(ctx context.Context, cfg AuthNConfig, log *logger.Logger) (*TokenVerifier, error) {
	verifier, _, err := newTokenVerifier(ctx, cfg, nil, log)
	return verifier, err
}

// AccessTokenVerifier returns the authenticator's shared access-token verifier.
func (a *Authentication) AccessTokenVerifier() AccessTokenVerifier {
	if a == nil || a.tokenVerifier == nil {
		return nil
	}

	return a.tokenVerifier
}

// AuthorizationScope returns what tokens from the verified issuer iss may
// contribute to authorization. In legacy single-issuer mode every token is
// fully trusted. Issuers that no verifier accepts get the zero scope.
func (v *TokenVerifier) AuthorizationScope(iss string) pkgauth.IssuerAuthorization {
	if v == nil {
		return pkgauth.IssuerAuthorization{}
	}
	if v.legacySingle {
		return pkgauth.FullIssuerAuthorization()
	}
	if iss == "" {
		return pkgauth.IssuerAuthorization{}
	}
	var (
		scope   pkgauth.IssuerAuthorization
		matches int
	)
	for i, candidate := range v.verifiers {
		if candidate != nil && candidate.Accepts(iss) {
			matches++
			if i < len(v.scopes) {
				scope = v.scopes[i]
			}
		}
	}
	if matches != 1 {
		return pkgauth.IssuerAuthorization{}
	}
	return scope
}

// Verify routes tokenRaw strictly by its unverified `iss` claim to the single
// matching Verifier and returns the verified token metadata on success.
func (v *TokenVerifier) Verify(ctx context.Context, tokenRaw string) (pkgauth.VerifiedToken, error) {
	if v == nil || len(v.verifiers) == 0 {
		return pkgauth.VerifiedToken{}, errNilTokenVerifier
	}

	if v.legacySingle {
		verified, err := v.verifiers[0].VerifyAccessToken(ctx, tokenRaw)
		if err != nil {
			v.warnValidationError(ctx, err)
			return pkgauth.VerifiedToken{}, err
		}
		return verified, nil
	}

	unverified, err := jwt.ParseInsecure([]byte(tokenRaw))
	if err != nil {
		v.warnValidationError(ctx, err)
		return pkgauth.VerifiedToken{}, err
	}

	iss := unverified.Issuer()
	if iss == "" {
		v.warnValidationError(ctx, pkgauth.ErrMissingIssuer)
		return pkgauth.VerifiedToken{}, pkgauth.ErrMissingIssuer
	}

	var matched pkgauth.Verifier
	matchCount := 0
	for _, candidate := range v.verifiers {
		if candidate != nil && candidate.Accepts(iss) {
			matched = candidate
			matchCount++
		}
	}
	if matchCount == 0 {
		err := fmt.Errorf("%w: %q", pkgauth.ErrUnknownIssuer, iss)
		v.warnValidationError(ctx, err)
		return pkgauth.VerifiedToken{}, err
	}
	if matchCount > 1 {
		err := fmt.Errorf("%w: %q matched %d verifiers", pkgauth.ErrAmbiguousIssuer, iss, matchCount)
		v.warnValidationError(ctx, err)
		return pkgauth.VerifiedToken{}, err
	}

	verified, err := matched.VerifyAccessToken(ctx, tokenRaw)
	if err != nil {
		v.warnValidationError(ctx, err)
		return pkgauth.VerifiedToken{}, err
	}
	if verified.Token == nil {
		err := errors.New("access token verifier returned nil token")
		v.warnValidationError(ctx, err)
		return pkgauth.VerifiedToken{}, err
	}
	if verifiedIss := verified.Token.Issuer(); verifiedIss != "" && verifiedIss != iss {
		err := fmt.Errorf("verified token issuer %q does not match routed issuer %q", verifiedIss, iss)
		v.warnValidationError(ctx, err)
		return pkgauth.VerifiedToken{}, err
	}
	if verified.Issuer != "" && verified.Issuer != iss {
		err := fmt.Errorf("verified issuer %q does not match routed issuer %q", verified.Issuer, iss)
		v.warnValidationError(ctx, err)
		return pkgauth.VerifiedToken{}, err
	}
	if verified.Issuer == "" {
		verified.Issuer = iss
	}

	return verified, nil
}

// VerifyAccessToken validates the provided raw JWT and returns the parsed token on success.
func (v *TokenVerifier) VerifyAccessToken(ctx context.Context, tokenRaw string) (jwt.Token, error) {
	verified, err := v.Verify(ctx, tokenRaw)
	if err != nil {
		return nil, err
	}

	return verified.Token, nil
}

func (v *TokenVerifier) warnValidationError(ctx context.Context, err error) {
	if v != nil && v.log != nil {
		v.log.WarnContext(ctx, "failed to validate auth token", slog.Any("err", err))
	}
}
