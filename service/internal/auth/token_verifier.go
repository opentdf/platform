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
	verifiers         []pkgauth.Verifier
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
		primaryOIDC       *OIDCConfiguration
		configuredIssuers = make(map[string]struct{}, len(cfg.Issuers))
		resolvedIssuers   = make(map[string]struct{}, len(cfg.Issuers))
	)

	for _, issCfg := range cfg.Issuers {
		issCfg.Issuer = strings.TrimSpace(issCfg.Issuer)
		if len(issCfg.Audiences) == 0 && strings.TrimSpace(cfg.Audience) != "" {
			issCfg.Audiences = []string{strings.TrimSpace(cfg.Audience)}
		}

		hasPinnedKeys := strings.TrimSpace(issCfg.JWKS.PinnedKeysJSON) != "" || strings.TrimSpace(issCfg.JWKS.PinnedKeysFile) != ""

		var (
			verifier        pkgauth.Verifier
			effectiveIssuer = issCfg.Issuer
			err             error
		)

		switch {
		case hasPinnedKeys:
			verifier, err = pkgauth.NewPinnedIssuerVerifierWithSkew(issCfg, cfg.TokenSkew)
			if err != nil {
				return nil, nil, fmt.Errorf("configure pinned issuer %q: %w", issCfg.Issuer, err)
			}
		case issCfg.JWKS.Discovery != nil && !*issCfg.JWKS.Discovery:
			jwksURI := strings.TrimSpace(issCfg.JWKS.JWKSURI)
			if jwksURI == "" {
				return nil, nil, fmt.Errorf("configure issuer %q: %w: jwks.discovery is false without pinned keys or jwks_uri", issCfg.Issuer, pkgauth.ErrInvalidIssuerConfig)
			}
			keySet, regErr := registerJWKS(jwksURI)
			if regErr != nil {
				return nil, nil, fmt.Errorf("register JWKS for issuer %q: %w", issCfg.Issuer, regErr)
			}
			verifier, err = pkgauth.NewKeySetVerifier(issCfg, keySet, cfg.TokenSkew)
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
			jwksURI := strings.TrimSpace(issCfg.JWKS.JWKSURI)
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
			verifier, err = pkgauth.NewKeySetVerifier(effectiveCfg, keySet, cfg.TokenSkew)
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
			verifiers = append([]pkgauth.Verifier{res.verifier}, verifiers...)
		}
	case len(cfg.Issuers) > 0:
		if primaryOIDC != nil && primaryOIDC.Issuer != "" {
			cfg.Issuer = primaryOIDC.Issuer
		} else {
			cfg.Issuer = strings.TrimSpace(cfg.Issuers[0].Issuer)
		}
	}

	verifiers = append(verifiers, programmatic...)
	if len(verifiers) == 0 {
		return nil, nil, errNilTokenVerifier
	}

	legacySingle := len(cfg.Issuers) == 0 && len(programmatic) == 0 && len(verifiers) == 1

	return &TokenVerifier{
		verifiers:         verifiers,
		legacySingle:      legacySingle,
		oidcConfiguration: cfg,
		log:               log,
	}, primaryOIDC, nil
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

// NewMultiIssuerTokenVerifier creates a routing TokenVerifier over programmatic Verifiers.
func NewMultiIssuerTokenVerifier(verifiers []pkgauth.Verifier, log *logger.Logger) (*TokenVerifier, error) {
	if len(verifiers) == 0 {
		return nil, errNilTokenVerifier
	}
	copied := make([]pkgauth.Verifier, len(verifiers))
	for i, v := range verifiers {
		if v == nil {
			return nil, fmt.Errorf("access token verifier at index %d is nil", i)
		}
		copied[i] = v
	}
	return &TokenVerifier{
		verifiers: copied,
		log:       log,
	}, nil
}

// AccessTokenVerifier returns the authenticator's shared access-token verifier.
func (a *Authentication) AccessTokenVerifier() AccessTokenVerifier {
	if a == nil || a.tokenVerifier == nil {
		return nil
	}

	return a.tokenVerifier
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
