package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	legacyjwt "github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/opentdf/platform/service/internal/authcontext"
	"github.com/opentdf/platform/service/logger"
	publicauth "github.com/opentdf/platform/service/pkg/auth"
)

var errNilTokenVerifier = errors.New("access token verifier is not configured")

const authenticationStartupTimeout = 30 * time.Second

// AccessTokenVerifier validates raw access tokens.
type AccessTokenVerifier interface {
	VerifyAccessToken(ctx context.Context, tokenRaw string) (legacyjwt.Token, error)
}

// TokenVerifier validates access tokens against the platform's configured IdP.
type TokenVerifier struct {
	cachedKeySet      jwk.Set
	cache             *jwk.Cache
	closeOnce         sync.Once
	closeErr          error
	oidcConfiguration AuthNConfig
	log               *logger.Logger
}

func newTokenVerifier(ctx context.Context, cfg AuthNConfig, log *logger.Logger) (*TokenVerifier, *OIDCConfiguration, error) {
	if err := cfg.validateAuthNConfig(log); err != nil {
		return nil, nil, err
	}

	// Bound initial network requests independently of the refresh workers' lifetime.
	startupCtx, cancelStartup := context.WithTimeout(ctx, authenticationStartupTimeout)
	defer cancelStartup()
	oidcConfig, err := DiscoverOIDCConfiguration(startupCtx, cfg.Issuer, log)
	if err != nil {
		return nil, nil, err
	}

	if oidcConfig.Issuer != cfg.Issuer {
		cfg.Issuer = oidcConfig.Issuer
	}

	cacheInterval, err := time.ParseDuration(cfg.CacheRefresh)
	if err != nil {
		log.ErrorContext(ctx,
			"invalid cache_refresh_interval",
			slog.String("cache_refresh_interval", cfg.CacheRefresh),
			slog.Any("err", err),
		)
		cacheInterval = refreshInterval
	}
	cache, err := jwk.NewCache(ctx, httprc.NewClient())
	if err != nil {
		return nil, nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = cache.Shutdown(context.WithoutCancel(ctx))
		}
	}()

	// Register must not wait for a successful background fetch: failures would
	// otherwise be hidden until the context expires. Refresh reports them directly.
	if err := cache.Register(startupCtx, oidcConfig.JwksURI, jwk.WithMinInterval(cacheInterval), jwk.WithWaitReady(false)); err != nil {
		return nil, nil, err
	}

	initialKeys, err := cache.Refresh(startupCtx, oidcConfig.JwksURI)
	if err != nil {
		return nil, nil, err
	}
	if initialKeys.Len() == 0 {
		return nil, nil, errors.New("identity provider JWKS contains no keys")
	}

	resource, err := cache.LookupResource(startupCtx, oidcConfig.JwksURI)
	if err != nil {
		return nil, nil, err
	}

	verifier := &TokenVerifier{
		cachedKeySet:      jwk.NewCachedSet(resource),
		cache:             cache,
		oidcConfiguration: cfg,
		log:               log,
	}
	context.AfterFunc(ctx, func() {
		_ = verifier.Close(context.WithoutCancel(ctx))
	})
	ready = true
	return verifier, oidcConfig, nil
}

// NewTokenVerifier creates a reusable verifier backed by the IdP JWKS endpoint.
func NewTokenVerifier(ctx context.Context, cfg AuthNConfig, log *logger.Logger) (*TokenVerifier, error) {
	verifier, _, err := newTokenVerifier(ctx, cfg, log)
	return verifier, err
}

// Close releases the background JWKS refresh workers and timers.
func (v *TokenVerifier) Close(ctx context.Context) error {
	if v == nil || v.cache == nil {
		return nil
	}
	v.closeOnce.Do(func() {
		v.closeErr = v.cache.Shutdown(ctx)
	})
	return v.closeErr
}

// Close releases the authenticator's JWKS cache.
func (a *Authentication) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	return a.tokenVerifier.Close(ctx)
}

// AccessTokenVerifier returns the authenticator's shared access-token verifier.
func (a *Authentication) AccessTokenVerifier() AccessTokenVerifier {
	if a == nil || a.tokenVerifier == nil {
		return nil
	}

	return legacyTokenVerifier{verifier: a.tokenVerifier}
}

// VerifyAccessToken validates the provided raw JWT and returns the parsed token on success.
func (v *TokenVerifier) VerifyAccessToken(ctx context.Context, tokenRaw string) (jwt.Token, error) {
	if v == nil {
		return nil, errNilTokenVerifier
	}

	token, err := jwt.Parse([]byte(tokenRaw),
		jwt.WithKeySet(v.cachedKeySet, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithIssuer(v.oidcConfiguration.Issuer),
		jwt.WithAudience(v.oidcConfiguration.Audience),
		jwt.WithAcceptableSkew(v.oidcConfiguration.TokenSkew),
	)
	if err != nil {
		v.log.WarnContext(ctx, "failed to validate auth token", slog.Any("err", err))
		return nil, err
	}

	return token, nil
}

// ClaimsVerifier exposes signature-verified claims without a JWT library type.
func (a *Authentication) ClaimsVerifier() publicauth.ClaimsVerifier {
	if a == nil || a.tokenVerifier == nil {
		return nil
	}
	return legacyTokenVerifier{verifier: a.tokenVerifier}
}

type legacyTokenVerifier struct{ verifier *TokenVerifier }

func (v legacyTokenVerifier) VerifyAccessToken(ctx context.Context, raw string) (legacyjwt.Token, error) {
	token, err := v.verifier.VerifyAccessToken(ctx, raw)
	if err != nil {
		return nil, err
	}
	converted := authcontext.LegacyToken(token)
	if converted == nil {
		return nil, errors.New("failed to convert verified token claims")
	}
	return converted, nil
}

func (v legacyTokenVerifier) VerifyClaims(ctx context.Context, raw string) (publicauth.Claims, error) {
	token, err := v.verifier.VerifyAccessToken(ctx, raw)
	if err != nil {
		return publicauth.Claims{}, err
	}
	payload, err := json.Marshal(token)
	if err != nil {
		return publicauth.Claims{}, err
	}
	return publicauth.ParseClaimsJSON(payload)
}
