package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/bmatcuk/doublestar"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	internalauthz "github.com/opentdf/platform/service/internal/auth/authz"
	_ "github.com/opentdf/platform/service/internal/auth/authz/casbin" // Register casbin authorizer
	"github.com/opentdf/platform/service/logger"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/pkg/authz"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

var (
	// Set of allowed public endpoints that do not require authentication
	allowedPublicEndpoints = [...]string{
		// Well Known Configuration Endpoints
		"/wellknownconfiguration.WellKnownService/GetWellKnownConfiguration",
		"/.well-known/opentdf-configuration",
		// KAS Public Key Endpoints
		"/kas.AccessService/PublicKey",
		"/kas.AccessService/LegacyPublicKey",
		// HealthZ
		"/healthz",
		"/grpc.health.v1.Health/Check",
	}
	// Routes which require reauthorization for IPC
	ipcReauthRoutes = [...]string{
		"/kas.AccessService/Rewrap",
	}
	// only asymmetric algorithms and no 'none'
	allowedSignatureAlgorithms = map[jwa.SignatureAlgorithm]bool{ //nolint:exhaustive // only asymmetric algorithms
		jwa.RS256: true,
		jwa.RS384: true,
		jwa.RS512: true,
		jwa.ES256: true,
		jwa.ES384: true,
		jwa.ES512: true,
		jwa.PS256: true,
		jwa.PS384: true,
		jwa.PS512: true,
	}

	canonicalIPCHeaderClientID    = http.CanonicalHeaderKey("x-ipc-auth-client-id")
	canonicalIPCHeaderAccessToken = http.CanonicalHeaderKey("x-ipc-access-token")
	canonicalIPCHeaderTokenRef    = http.CanonicalHeaderKey("x-ipc-access-token-ref")

	// errNoResourceContext indicates no resolver is registered or resource authorization is not supported.
	// This is not an error condition - it means resource-level authorization is not applicable.
	errNoResourceContext = errors.New("no resource context")
)

const (
	refreshInterval                     = 15 * time.Minute
	dpopJWTType                         = "dpop+jwt"
	dpopNonceBytes                      = 16
	httpScheme                          = "http"
	httpsScheme                         = "https"
	casbinAuthzConfiguredGroupsClaimKey = "configured_groups_claim"
	ActionRead                          = "read"
	ActionWrite                         = "write"
	ActionDelete                        = "delete"
	ActionUnsafe                        = "unsafe"
	ActionOther                         = "other"
)

// Authentication holds a jwks cache and information about the openid configuration
type Authentication struct {
	enforceDPoP   bool
	strictDPoPHTU bool
	// dpopHTUOrigins, when non-empty, replaces the request-derived origin
	// when building the acceptable htu values for a DPoP proof. In-process
	// reauthorization (ipcReauthCheck) does not use it.
	dpopHTUOrigins []string
	// tokenVerifier validates access tokens against the configured IdP(s).
	tokenVerifier *TokenVerifier
	// extraVerifiers holds programmatic verifiers supplied via AuthenticatorOption.
	extraVerifiers []ctxAuth.Verifier
	// openidConfigurations holds the openid configuration for the issuer
	oidcConfiguration AuthNConfig
	// authorizer is the pluggable authorization engine (v1, v2, etc.)
	authorizer internalauthz.Authorizer
	// authzResolverRegistry holds per-method resolvers for extracting authorization dimensions
	authzResolverRegistry *internalauthz.ResolverRegistry
	// subjectExtractor extracts configured authorization subjects from request tokens.
	subjectExtractor internalauthz.SubjectExtractor
	// Public Routes HTTP & gRPC
	publicRoutes []string
	// IPC Reauthorization Routes
	ipcReauthRoutes []string
	ipcTokens       *ipcTokenHandoff
	// Custom Logger
	logger *logger.Logger
	// DPoP nonce management
	dpopNonceManager *dpopNonceManager
	// dpopReplayCache rejects replayed DPoP proofs by `jti`
	dpopReplayCache *dpopReplayCache
	// timeNow is the clock for DPoP proof freshness and replay checks; nil
	// means time.Now. Tests override it to move through the acceptance window.
	timeNow func() time.Time

	// Used for testing
	_testCheckTokenFunc func(ctx context.Context, authHeader []string, dpopInfo receiverInfo, dpopHeader []string) (jwt.Token, context.Context, error)
}

// AuthenticatorOption is a functional option for configuring Authentication.
type AuthenticatorOption func(*Authentication)

// WithAuthzResolverRegistry sets the authorization resolver registry.
// When set, the interceptors will call resolvers to extract authorization dimensions.
func WithAuthzResolverRegistry(registry *internalauthz.ResolverRegistry) AuthenticatorOption {
	return func(a *Authentication) {
		a.authzResolverRegistry = registry
	}
}

// WithAccessTokenVerifiers registers additional programmatic access token
// verifiers in the authenticator's multi-issuer routing chain.
func WithAccessTokenVerifiers(verifiers ...ctxAuth.Verifier) AuthenticatorOption {
	return func(a *Authentication) {
		a.extraVerifiers = append(a.extraVerifiers, verifiers...)
	}
}

// nonceState is an immutable snapshot of the active and previous nonces,
// swapped atomically on rotation.
type nonceState struct {
	currentNonce  string
	previousNonce string
	rotatedAt     time.Time
}

// dpopNonceManager manages server-issued DPoP nonces per RFC 9449 §8
type dpopNonceManager struct {
	state        atomic.Pointer[nonceState]
	mu           sync.Mutex // serializes rotation only
	expiration   time.Duration
	requireNonce bool
}

func newDPoPNonceManager(requireNonce bool, expiration time.Duration) *dpopNonceManager {
	nm := &dpopNonceManager{
		requireNonce: requireNonce,
		expiration:   expiration,
	}
	nm.state.Store(&nonceState{})
	if requireNonce {
		nm.rotate()
	}
	return nm
}

func (nm *dpopNonceManager) storeRotated(s *nonceState) {
	nonce := make([]byte, dpopNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		panic(fmt.Sprintf("failed to generate nonce: %v", err))
	}
	nm.state.Store(&nonceState{
		previousNonce: s.currentNonce,
		currentNonce:  hex.EncodeToString(nonce),
		rotatedAt:     time.Now(),
	})
}

func (nm *dpopNonceManager) rotate() {
	nm.mu.Lock()
	defer nm.mu.Unlock()
	nm.storeRotated(nm.state.Load())
}

func (nm *dpopNonceManager) getCurrentNonce() string {
	s := nm.state.Load()
	if time.Since(s.rotatedAt) <= nm.expiration {
		return s.currentNonce
	}

	nm.mu.Lock()
	defer nm.mu.Unlock()
	// Double-check after acquiring the lock to prevent concurrent double-rotation.
	s = nm.state.Load()
	if time.Since(s.rotatedAt) > nm.expiration {
		nm.storeRotated(s)
		s = nm.state.Load()
	}
	return s.currentNonce
}

func (nm *dpopNonceManager) validateNonce(nonce string) bool {
	if !nm.requireNonce {
		return true
	}
	s := nm.state.Load()
	return nonce != "" && (nonce == s.currentNonce || nonce == s.previousNonce)
}

// Creates new authN which is used to verify tokens for a set of given issuers
func NewAuthenticator(ctx context.Context, cfg Config, logger *logger.Logger, wellknownRegistration func(namespace string, config any) error, opts ...AuthenticatorOption) (*Authentication, error) {
	a := &Authentication{
		enforceDPoP:      cfg.dpopEnforced(),
		strictDPoPHTU:    cfg.DPoP.strictHTU(),
		logger:           logger,
		dpopNonceManager: newDPoPNonceManager(cfg.DPoP.RequireNonce, cfg.DPoP.NonceExpiration),
		ipcTokens:        &ipcTokenHandoff{},
		// Remember DPoP `jti` values for as long as a proof can pass the `iat`
		// checks so a captured proof cannot be replayed.
		dpopReplayCache: newDPoPReplayCache(cfg.dpopReplayTTL()),
	}
	htuOrigins, err := cfg.DPoP.HTU.normalizedOrigins()
	if err != nil {
		return nil, err
	}
	a.dpopHTUOrigins = htuOrigins

	// Apply options
	for _, opt := range opts {
		opt(a)
	}

	programmaticVerifiers := make([]ctxAuth.Verifier, 0, len(cfg.AccessTokenVerifiers)+len(a.extraVerifiers))
	programmaticVerifiers = append(programmaticVerifiers, cfg.AccessTokenVerifiers...)
	programmaticVerifiers = append(programmaticVerifiers, a.extraVerifiers...)

	tokenVerifier, oidcConfig, err := newTokenVerifier(ctx, cfg.AuthNConfig, programmaticVerifiers, a.logger)
	if err != nil {
		return nil, err
	}
	a.tokenVerifier = tokenVerifier

	if len(htuOrigins) == 0 && len(cfg.DPoP.HTU.Origins) > 0 {
		logger.Warn("config server.auth.dpop.htu.origins contains only empty entries; expected DPoP htu origins are derived from the request Host")
	}
	logger.Info(
		"dpop htu matching",
		slog.Bool("strict", a.strictDPoPHTU),
		slog.Any("origins", htuOrigins),
		slog.Bool("origins_from_request_host", len(htuOrigins) == 0),
	)

	roleProvider, err := resolveRoleProvider(ctx, cfg, logger)
	if err != nil {
		return nil, err
	}
	// Roles and username/client ID subjects are scoped per verified issuer:
	// the primary issuer is fully trusted, while each additional issuer only
	// contributes what its authorization config allows (nothing by default).
	issuerScope := internalauthz.IssuerScopeFunc(tokenVerifier.AuthorizationScope)
	subjectExtractor, err := internalauthz.NewSubjectExtractor(
		cfg.Policy.UserNameClaim,
		cfg.Policy.ClientIDClaim,
		roleProvider,
		logger,
		internalauthz.WithSubjectIssuerScope(issuerScope),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create subject extractor: %w", err)
	}
	a.subjectExtractor = subjectExtractor

	policyCfg := cfg.Policy
	policyCfg.Issuer = tokenVerifier.oidcConfiguration.Issuer

	// Initialize the pluggable authorizer based on engine and version
	authzCfg := internalauthz.Config{
		PolicyConfig: policyCfg,
		Logger:       logger,
		Options: []internalauthz.Option{
			internalauthz.WithRoleProvider(roleProvider),
			internalauthz.WithIssuerScope(issuerScope),
		},
	}
	logger.Info(
		"initializing authorizer",
		slog.String("engine", policyCfg.Engine),
		slog.String("version", policyCfg.Version),
	)
	if a.authorizer, err = internalauthz.New(authzCfg); err != nil {
		return nil, fmt.Errorf("failed to initialize authorizer: %w", err)
	}

	// Combine public routes
	a.publicRoutes = append(a.publicRoutes, cfg.PublicRoutes...)
	a.publicRoutes = append(a.publicRoutes, allowedPublicEndpoints[:]...)

	// Combine IPC reauthorization routes
	a.ipcReauthRoutes = append(ipcReauthRoutes[:], cfg.IPCReauthRoutes...)

	a.oidcConfiguration = tokenVerifier.oidcConfiguration

	// Try to register oidc issuer to wellknown service but don't return an error if it fails
	if a.oidcConfiguration.Issuer != "" {
		if err := wellknownRegistration("platform_issuer", a.oidcConfiguration.Issuer); err != nil {
			logger.Warn("failed to register platform issuer", slog.Any("error", err))
		}
	}

	if oidcConfig != nil {
		var oidcConfigMap map[string]any

		// Create a map of the oidc configuration
		oidcConfigBytes, err := json.Marshal(oidcConfig)
		if err != nil {
			return nil, err
		}

		if err := json.Unmarshal(oidcConfigBytes, &oidcConfigMap); err != nil {
			return nil, err
		}

		if err := wellknownRegistration("idp", oidcConfigMap); err != nil {
			logger.Warn("failed to register platform idp information", slog.Any("error", err))
		}
	}

	// Register DPoP support feature
	if err := wellknownRegistration("supports_dpop", true); err != nil {
		logger.Warn("failed to register dpop support", slog.Any("error", err))
	}

	// Register supported DPoP JWT signing algorithms (RFC 9449 §5.1 dpop_signing_alg_values_supported)
	// structpb.NewStruct rejects []string — convert to []any so each element goes through
	// structpb.NewValue's accepted-type list.
	supportedAlgsStr := make([]string, 0, len(allowedSignatureAlgorithms))
	for alg := range allowedSignatureAlgorithms {
		supportedAlgsStr = append(supportedAlgsStr, alg.String())
	}
	sort.Strings(supportedAlgsStr)
	supportedAlgs := make([]any, len(supportedAlgsStr))
	for i, s := range supportedAlgsStr {
		supportedAlgs[i] = s
	}
	if err := wellknownRegistration("dpop_signing_alg_values_supported", supportedAlgs); err != nil {
		logger.Warn("failed to register dpop supported alg values", slog.Any("error", err))
	}

	if err := wellknownRegistration("dpop_nonce_required", cfg.DPoP.RequireNonce); err != nil {
		logger.Warn("failed to register dpop nonce required", slog.Any("error", err))
	}

	// DPoP capabilities block (DSPX-5635). A key's presence means the server
	// implements that behavior; its value is the effective setting.
	// htu_origins lists only configured origins, never request-derived ones;
	// an empty list means the origin comes from the request.
	advertisedOrigins := make([]any, len(htuOrigins))
	for i, o := range htuOrigins {
		advertisedOrigins[i] = o
	}
	if err := wellknownRegistration("dpop", map[string]any{
		"htu_origins": advertisedOrigins,
	}); err != nil {
		logger.Warn("failed to register dpop capabilities", slog.Any("error", err))
	}

	return a, nil
}

func resolveRoleProvider(ctx context.Context, cfg Config, logger *logger.Logger) (authz.RoleProvider, error) {
	if cfg.Policy.RolesProvider.Name != "" {
		if cfg.RoleProvider != nil && cfg.RoleProviderFactories != nil {
			logger.Warn(
				"role provider configured in start options is ignored because roles_provider is set",
				slog.String("roles_provider", cfg.Policy.RolesProvider.Name),
			)
		}
		if cfg.RoleProviderFactories == nil {
			return nil, fmt.Errorf("no role provider factories are registered, cannot create provider %q", cfg.Policy.RolesProvider.Name)
		}
		factory, ok := cfg.RoleProviderFactories[cfg.Policy.RolesProvider.Name]
		if !ok {
			return nil, fmt.Errorf("role provider factory not registered: %s", cfg.Policy.RolesProvider.Name)
		}
		providerCfg := authz.ProviderConfig{
			Config:        cfg.Policy.RolesProvider.Config,
			UsernameClaim: cfg.Policy.UserNameClaim,
			GroupsClaim:   cfg.Policy.GroupsClaim,
			ClientIDClaim: cfg.Policy.ClientIDClaim,
		}
		provider, err := factory(ctx, providerCfg, logger)
		if err != nil {
			return nil, fmt.Errorf("role provider factory failed: %w", err)
		}
		return provider, nil
	}
	if cfg.RoleProvider != nil {
		return cfg.RoleProvider, nil
	}
	return internalauthz.NewJWTClaimsRoleProvider(cfg.Policy.GroupsClaim, logger), nil
}

type receiverInfo struct {
	// Acceptable URIs of the request
	u []string
	// Allowed HTTP methods of the request
	m []string
}

// DPoPNonceError indicates a missing or expired nonce that the client should retry with a fresh one.
type DPoPNonceError struct {
	Message string
}

func (e *DPoPNonceError) Error() string {
	return e.Message
}

// DPoPNonceMalformedError indicates the nonce claim was present but had an invalid type or format.
// Unlike DPoPNonceError, this is not retryable — the client sent a malformed proof.
type DPoPNonceMalformedError struct {
	Message string
}

func (e *DPoPNonceMalformedError) Error() string {
	return e.Message
}

// DPoPProofError marks a non-retryable DPoP proof rejection (tampered htu/htm,
// bad ath, replayed jti, malformed nonce). Handlers translate it into a
// WWW-Authenticate: DPoP error="invalid_dpop_proof" challenge per RFC 9449 §7.1.
type DPoPProofError struct {
	err error
}

func (e *DPoPProofError) Error() string { return e.err.Error() }

func (e *DPoPProofError) Unwrap() error { return e.err }

// originFromHost builds a normalized scheme://host origin from a request's Host
// header. It parses with Hostname()/Port() rather than trimming a ":443"/":80"
// suffix so it handles IPv6 literals and hosts that merely end in the default
// port, and lowercases the host to match the SDK's htu normalization.
func originFromHost(host string, secure bool) string {
	scheme := httpScheme
	if secure {
		scheme = httpsScheme
	}
	u, err := url.Parse(scheme + "://" + host)
	if err != nil {
		// Fall back to the raw value, but surface the failure: a DPoP htu match is
		// an exact string comparison, so an unnormalized origin here is a likely
		// cause of an otherwise inexplicable proof rejection.
		slog.Debug("dpop: failed to parse origin from host; using unnormalized value",
			slog.String("host", host),
			slog.String("error", err.Error()))
		return scheme + "://" + host
	}
	h := strings.ToLower(u.Hostname())
	if strings.Contains(h, ":") {
		h = "[" + h + "]" // re-bracket IPv6 literal stripped by Hostname()
	}
	if port := u.Port(); port != "" &&
		!(scheme == httpsScheme && port == "443") && //nolint:staticcheck // QF1001: written as it would be understood (don't append port if the port is expected for its scheme)
		!(scheme == httpScheme && port == "80") { //nolint:staticcheck // QF1001: as above
		h += ":" + port
	}
	return scheme + "://" + h
}

// httpRequestOrigin returns the origin of a plain HTTP request as seen by this
// server: its Host, with https only when this server terminated TLS itself.
func httpRequestOrigin(r *http.Request) string {
	return originFromHost(r.Host, r.TLS != nil)
}

// connectRequestOrigins returns the candidate origins of a Connect request,
// built from its Host header with originFromHost normalization so the
// expected values are canonical. Both schemes are offered because the
// interceptor cannot observe the wire scheme.
func connectRequestOrigins(header http.Header) []string {
	host := header.Get("Host")
	return []string{
		originFromHost(host, false),
		originFromHost(host, true),
	}
}

func normalizeURL(o string, u *url.URL) string {
	ou, err := url.Parse(o)
	if err != nil {
		slog.Debug("dpop: failed to parse origin for normalization; using request url",
			slog.String("origin", o),
			slog.String("error", err.Error()))
		return u.String()
	}
	ou.Path = u.Path
	ou.RawPath = u.RawPath
	ou.RawQuery = ""
	ou.ForceQuery = false
	ou.Fragment = ""
	return ou.String()
}

// matchHTU reports whether the htu claim from a DPoP JWT is acceptable.
//
// In strict mode the origin (scheme+host) must be present; a path-only htu is
// rejected outright. When the origin is present the normalized htu (origin +
// path) must equal one of the normalized URIs in acceptable; callers decide
// which origins and schemes are acceptable.
//
// In loose mode a path-only htu (no scheme, no host) is accepted when its path
// matches the path component of any URI in acceptable. When the origin is
// present the same origin+path matching applies as in strict mode.
func matchHTU(received string, acceptable []string, strict bool) bool {
	u, err := url.Parse(received)
	if err != nil {
		return false
	}
	if u.Scheme == "" && u.Host == "" {
		// Path-only htu.
		if strict {
			return false
		}
		receivedPath := normalizeEscapedPath(u.EscapedPath())
		for _, a := range acceptable {
			au, err := url.Parse(a)
			if err != nil {
				continue
			}
			if normalizeEscapedPath(au.EscapedPath()) == receivedPath {
				return true
			}
		}
		return false
	}
	normalizedReceived, err := normalizeDPoPURI(received)
	if err != nil {
		return false
	}
	for _, a := range acceptable {
		normalizedAcceptable, err := normalizeDPoPURI(a)
		if err == nil && normalizedAcceptable == normalizedReceived {
			return true
		}
	}
	return false
}

// verifyTokenHandler is a http handler that verifies the token
func (a Authentication) MuxHandler(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		publicRoute := slices.ContainsFunc(a.publicRoutes, a.isPublicRoute(r.URL.Path)) //nolint:contextcheck // There is no way to pass a context here
		ctxWithRoute := ctxAuth.ContextWithPublicRoute(r.Context(), publicRoute)
		r = r.WithContext(ctxWithRoute)
		if publicRoute {
			handler.ServeHTTP(w, r)
			return
		}

		// The proofs are attacker-controlled request headers, so only their count is
		// ever logged; logging the values verbatim trips CodeQL go/clear-text-logging.
		dp := r.Header.Values("DPoP")
		log := a.logger

		// Verify the token
		header := r.Header["Authorization"]
		if len(header) < 1 {
			http.Error(w, "missing authorization header", http.StatusUnauthorized)
			return
		}
		origins := a.dpopOrigins(httpRequestOrigin(r))
		acceptableURIs := make([]string, 0, len(origins))
		for _, o := range origins {
			acceptableURIs = append(acceptableURIs, normalizeURL(o, r.URL))
		}
		ri := receiverInfo{
			u: acceptableURIs,
			m: []string{r.Method},
		}
		log.DebugContext(
			ctxWithRoute, "dpop receiverInfo set (http handler)",
			slog.Any("expected_htm", ri.m),
			slog.Any("expected_htu", ri.u),
			slog.String("request_method", r.Method),
		)
		accessTok, ctxWithAuthX, err := a.checkToken(ctxWithRoute, header, ri, dp)
		if err != nil {
			// Check if this is a nonce error requiring a challenge
			var nonceErr *DPoPNonceError
			if errors.As(err, &nonceErr) {
				nonce := a.dpopNonceManager.getCurrentNonce()
				w.Header().Set("DPoP-Nonce", nonce)
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}
			// Other DPoP proof failures get an invalid_dpop_proof challenge (RFC 9449 §7.1).
			var proofErr *DPoPProofError
			if errors.As(err, &proofErr) {
				if a.dpopNonceManager.requireNonce {
					w.Header().Set("DPoP-Nonce", a.dpopNonceManager.getCurrentNonce())
				}
				w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
				log.WarnContext(
					ctxWithAuthX,
					"unauthenticated",
					slog.Any("error", err),
					slog.Int("dpop_proof_count", len(dp)),
				)
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}
			log.WarnContext(
				ctxWithAuthX,
				"unauthenticated",
				slog.Any("error", err),
				slog.Int("dpop_proof_count", len(dp)),
			)
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}

		// Always send fresh nonce in successful responses when nonces are enabled
		if a.dpopNonceManager.requireNonce {
			w.Header().Set("DPoP-Nonce", a.dpopNonceManager.getCurrentNonce())
		}

		clientID, err := a.subjectExtractor.ClientIDFromToken(ctxWithAuthX, accessTok)
		if err != nil {
			log.WarnContext(
				ctxWithAuthX,
				"could not determine client ID from token",
				slog.Any("err", err),
			)
		} else {
			log = log.
				With("client_id", clientID).
				With("configured_client_id_claim_name", a.oidcConfiguration.Policy.ClientIDClaim)
			ctxWithAuthX = ctxAuth.EnrichIncomingContextMetadataWithAuthn(ctxWithAuthX, log, clientID)
			ctxWithAuthX = authz.ContextWithClientID(ctxWithAuthX, clientID)
		}

		// Check if the token is allowed to access the resource
		var action string
		switch r.Method {
		case http.MethodGet:
			action = ActionRead
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			action = ActionWrite
		case http.MethodDelete:
			action = ActionDelete
		default:
			action = ActionUnsafe
		}
		roleReq := authz.RoleRequest{
			Issuer:   a.tokenIssuer(accessTok),
			Resource: r.URL.Path,
			Action:   action,
		}
		ctxWithClaims, err := a.subjectExtractor.ContextWithClaims(ctxWithAuthX, accessTok, roleReq)
		if err != nil {
			log.WarnContext(ctxWithClaims, "role provider error", slog.Any("error", err))
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if a.authorizer == nil {
			log.ErrorContext(ctxWithClaims, "authorizer not initialized")
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		// Extra HTTP handlers do not use Connect resolvers, so v2 authorizers receive no
		// resource dimensions here. Dimension-scoped v2 policy therefore fails closed
		// unless the policy explicitly allows wildcard dimensions for this path.
		decision, err := a.authorizer.Authorize(ctxWithClaims, &internalauthz.Request{
			Token:  accessTok,
			Issuer: roleReq.Issuer,
			RPC:    r.URL.Path,
			Action: roleReq.Action,
		})
		if err != nil {
			log.ErrorContext(ctxWithClaims, "authorization error", slog.Any("error", err))
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if decision == nil {
			log.ErrorContext(ctxWithClaims, "authorization error", slog.String("error", "authorizer returned nil decision"))
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if !decision.Allowed {
			log.WarnContext(
				ctxWithClaims,
				"permission denied",
				permissionDeniedDecisionLogAttrs(accessTok, decision, nil)...,
			)
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}

		r = r.WithContext(ctxWithClaims)
		handler.ServeHTTP(w, r)
	})
}

// connectInterceptor adapts unary and streaming-handler wrap functions into a
// connect.Interceptor so the same authN/authz applies to unary and
// streaming/bidi RPCs. Streaming client calls pass through unchanged because
// these are server-side interceptors.
//
// See the Connect protocol for the stream/handler distinction:
// https://connectrpc.com/docs/protocol/
type connectInterceptor struct {
	unary  func(connect.UnaryFunc) connect.UnaryFunc
	stream func(connect.StreamingHandlerFunc) connect.StreamingHandlerFunc
}

func (i connectInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return i.unary(next)
}

func (i connectInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i connectInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return i.stream(next)
}

// ConnectAuthNInterceptor authenticates Connect requests and enriches the
// request context with configured token claims needed by later middleware. It
// covers unary, streaming, and bidi RPCs; streaming RPCs are authenticated once
// at stream establishment.
//
// When ConnectAuthNRequestGate already authenticated the request, the
// interceptor reuses the gate's context and only sets DPoP-Nonce response
// headers; validating the same DPoP proof twice would trip replay detection.
func (a Authentication) ConnectAuthNInterceptor() connect.Interceptor {
	return connectInterceptor{
		unary: func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				if !authenticatedByGate(ctx) {
					authedCtx, cerr := a.authenticateConnect(ctx, req.Spec().Procedure, req.HTTPMethod(), req.Header())
					if cerr != nil {
						return nil, cerr
					}
					ctx = authedCtx
				}

				// Always send a fresh nonce in successful responses when nonces are enabled.
				// Wrap next so the DPoP-Nonce header is set on the response, not the outgoing client context.
				if publicRoute, _ := ctxAuth.PublicRouteFromContext(ctx); !publicRoute && a.dpopNonceManager.requireNonce {
					originalNext := next
					next = func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
						res, err := originalNext(ctx, req)
						if err != nil {
							var connectErr *connect.Error
							if errors.As(err, &connectErr) {
								connectErr.Meta().Set("DPoP-Nonce", a.dpopNonceManager.getCurrentNonce())
							}
							return nil, err
						}
						res.Header().Set("DPoP-Nonce", a.dpopNonceManager.getCurrentNonce())
						return res, nil
					}
				}
				return next(ctx, req)
			}
		},
		stream: func(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
			return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
				if !authenticatedByGate(ctx) {
					// Streaming RPCs are always POST and expose no HTTPMethod on the conn.
					authedCtx, cerr := a.authenticateConnect(ctx, conn.Spec().Procedure, http.MethodPost, conn.RequestHeader())
					if cerr != nil {
						return cerr
					}
					ctx = authedCtx
				}
				if publicRoute, _ := ctxAuth.PublicRouteFromContext(ctx); !publicRoute && a.dpopNonceManager.requireNonce {
					conn.ResponseHeader().Set("DPoP-Nonce", a.dpopNonceManager.getCurrentNonce())
				}
				return next(ctx, conn)
			}
		},
	}
}

// ConnectAuthZInterceptor authorizes Connect requests using the token and
// configured claims already stored in the request context. It covers unary,
// streaming, and bidi RPCs; streaming RPCs are authorized once at stream
// establishment.
//
// Streaming RPCs have no request message available at establishment, so
// resource-dimension resolvers cannot run and authorization is procedure-level
// only. Dimension-scoped v2 policy therefore fails closed for streams unless the
// policy explicitly allows wildcard dimensions, mirroring the raw-HTTP MuxHandler.
func (a Authentication) ConnectAuthZInterceptor() connect.Interceptor {
	return connectInterceptor{
		unary: func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				if publicRoute, ok := ctxAuth.PublicRouteFromContext(ctx); ok && publicRoute {
					return next(ctx, req)
				}

				token := ctxAuth.GetAccessTokenFromContext(ctx, a.logger)
				if token == nil {
					return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing access token in context"))
				}

				roleReq, err := roleRequestForConnectProcedure(a.tokenIssuer(token), req.Spec().Procedure)
				if err != nil {
					return nil, connect.NewError(connect.CodeInvalidArgument, err)
				}

				log := a.logger
				msg, _ := req.Any().(proto.Message)
				handlerCtx, cerr := a.finalizeAuthzDecision(ctx, log, token, a.authorize(ctx, log, token, req.Spec().Procedure, msg, roleReq.Action))
				if cerr != nil {
					return nil, cerr
				}
				return next(handlerCtx, req)
			}
		},
		stream: func(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
			return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
				if publicRoute, ok := ctxAuth.PublicRouteFromContext(ctx); ok && publicRoute {
					return next(ctx, conn)
				}

				token := ctxAuth.GetAccessTokenFromContext(ctx, a.logger)
				if token == nil {
					return connect.NewError(connect.CodeUnauthenticated, errors.New("missing access token in context"))
				}

				procedure := conn.Spec().Procedure
				roleReq, err := roleRequestForConnectProcedure(a.tokenIssuer(token), procedure)
				if err != nil {
					return connect.NewError(connect.CodeInvalidArgument, err)
				}

				log := a.logger
				handlerCtx, cerr := a.finalizeAuthzDecision(ctx, log, token, a.authorizeProcedure(ctx, log, token, procedure, roleReq.Action))
				if cerr != nil {
					return cerr
				}
				return next(handlerCtx, conn)
			}
		},
	}
}

func permissionDeniedDecisionLogAttrs(token jwt.Token, decision *internalauthz.Decision, err error) []any {
	attrs := []any{slog.String("azp", token.Subject())}

	if decision != nil && decision.Metadata.GroupsClaim != "" {
		attrs = append(attrs, slog.Group(
			"casbin_authz",
			slog.String(casbinAuthzConfiguredGroupsClaimKey, decision.Metadata.GroupsClaim),
		))
	}

	if decision != nil {
		attrs = append(
			attrs,
			slog.String("mode", string(decision.Mode)),
			slog.String("reason", decision.Reason),
		)
	}

	if err != nil {
		attrs = append(attrs, slog.Any("error", err))
	}

	return attrs
}

func roleRequestForConnectProcedure(issuer, procedure string) (authz.RoleRequest, error) {
	parts := strings.Split(procedure, "/")
	if len(parts) < 3 || parts[1] == "" || parts[2] == "" {
		return authz.RoleRequest{}, fmt.Errorf("invalid connect procedure %q", procedure)
	}

	method := parts[2]
	return authz.RoleRequest{
		Issuer:   issuer,
		Resource: path.Join(parts[1], method),
		Action:   getAction(method),
	}, nil
}

// ipcTokenHandoff carries parsed tokens across the private HTTP transport.
// A reference belongs to one call and is removed on receipt or when the call returns.
type ipcTokenHandoff struct {
	next    atomic.Uint64
	pending sync.Map // decimal call reference -> ipcAccessToken
}

type ipcAccessToken struct {
	raw    string
	parsed jwt.Token
}

func (h *ipcTokenHandoff) take(ref, raw string) jwt.Token {
	if h == nil || ref == "" {
		return nil
	}
	value, _ := h.pending.LoadAndDelete(ref)
	if token, ok := value.(ipcAccessToken); ok && token.raw == raw {
		return token.parsed
	}
	return nil
}

// IPCMetadataClientInterceptor transfers authentication metadata to the private
// Connect client. A nil authenticator still forwards the original metadata.
func (a *Authentication) IPCMetadataClientInterceptor(log *logger.Logger) connect.UnaryInterceptorFunc {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return connect.UnaryFunc(func(
			ctx context.Context,
			req connect.AnyRequest,
		) (connect.AnyResponse, error) {
			// Only apply to outgoing client requests
			if !req.Spec().IsClient {
				return next(ctx, req)
			}

			incoming := true
			clientID, err := ctxAuth.GetClientIDFromContext(ctx, incoming)
			if err != nil {
				switch {
				case errors.Is(err, ctxAuth.ErrNoMetadataFound):
				case errors.Is(err, ctxAuth.ErrMissingClientID):
					// IPC calls may not propagate tokens/clients across service boundaries, which is not
					// necessarily an error case but is useful to know when debugging
					log.DebugContext(ctx, "IPCMetadataClientInterceptor", slog.Any("error", err))
				default:
					log.ErrorContext(ctx, "IPCMetadataClientInterceptor", slog.Any("error", err))
				}
			} else {
				req.Header().Add(canonicalIPCHeaderClientID, clientID)
			}

			// Only this interceptor can supply the reference for this call.
			req.Header().Del(canonicalIPCHeaderTokenRef)
			authToken := ctxAuth.GetRawAccessTokenFromContext(ctx, log)
			if authToken == "" {
				return next(ctx, req)
			}
			req.Header().Add(canonicalIPCHeaderAccessToken, authToken)

			parsed := ctxAuth.GetAccessTokenFromContext(ctx, log)
			if a == nil || a.ipcTokens == nil || parsed == nil {
				return next(ctx, req)
			}
			ref := strconv.FormatUint(a.ipcTokens.next.Add(1), 10)
			a.ipcTokens.pending.Store(ref, ipcAccessToken{raw: authToken, parsed: parsed})
			defer a.ipcTokens.pending.Delete(ref)
			req.Header().Set(canonicalIPCHeaderTokenRef, ref)

			return next(ctx, req)
		})
	})
}

// IPCUnaryServerInterceptor is a grpc interceptor that:
// 1. translates known IPC Connect request headers back to incoming metadata
// 2. reauthorizes routes that are configured for IPC reauth
// 3. rehydrates auth context from propagated incoming metadata without revalidating it
func (a Authentication) IPCUnaryServerInterceptor() connect.UnaryInterceptorFunc {
	interceptor := func(next connect.UnaryFunc) connect.UnaryFunc {
		return connect.UnaryFunc(func(
			ctx context.Context,
			req connect.AnyRequest,
		) (connect.AnyResponse, error) {
			nextCtx, err := a.ipcServerContext(ctx, req.Spec().Procedure, req.Header())
			if err != nil {
				return nil, err
			}
			return next(nextCtx, req)
		})
	}
	return connect.UnaryInterceptorFunc(interceptor)
}

// rehydrateIPCAuthContext reconstructs pkg/auth context from propagated IPC metadata,
// reusing the parsed token when it was handed off by the in-process client.
// It only transports an already-authenticated token across an internal hop; it does not
// validate the token again. Network-facing requests must continue to rely on the
// ConnectUnaryServerInterceptor auth middleware for validation.
func (a Authentication) rehydrateIPCAuthContext(ctx context.Context, ref string) (context.Context, error) {
	l := a.logger
	if ctxAuth.GetAccessTokenFromContext(ctx, l) != nil && ctxAuth.GetRawAccessTokenFromContext(ctx, l) != "" {
		return ctx, nil
	}

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx, nil
	}

	rawToken := rawAccessTokenFromIncomingMetadata(md)
	if rawToken == "" {
		return ctx, nil
	}

	if parsed := a.ipcTokens.take(ref, rawToken); parsed != nil {
		return ctxAuth.ContextWithAuthNInfo(ctx, ctxAuth.GetJWKFromContext(ctx, l), parsed, rawToken), nil
	}

	parsed, err := jwt.Parse([]byte(rawToken), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		if l != nil {
			l.ErrorContext(ctx, "failed to rehydrate IPC access token from metadata", slog.Any("error", err))
		}
		return ctx, fmt.Errorf("rehydrate IPC access token from metadata: %w", err)
	}

	return ctxAuth.ContextWithAuthNInfo(ctx, ctxAuth.GetJWKFromContext(ctx, l), parsed, rawToken), nil
}

func rawAccessTokenFromIncomingMetadata(md metadata.MD) string {
	if accessTokens := md.Get(ctxAuth.AccessTokenKey); len(accessTokens) > 0 && accessTokens[0] != "" {
		return accessTokens[0]
	}

	authHeaders := md.Get("authorization")
	if len(authHeaders) == 0 || authHeaders[0] == "" {
		return ""
	}
	return strings.TrimPrefix(strings.TrimPrefix(authHeaders[0], "Bearer "), "DPoP ")
}

// dpopOrigins returns the origins used to build the acceptable htu values for
// a request: the configured htu origins when set, otherwise the origins
// derived from the request.
func (a Authentication) dpopOrigins(requestOrigins ...string) []string {
	if len(a.dpopHTUOrigins) > 0 {
		return a.dpopHTUOrigins
	}
	return requestOrigins
}

// ipcServerContext returns the handler context for an in-process request: it
// moves IPC headers into incoming metadata, reauthenticates configured routes,
// and rehydrates the propagated auth context.
func (a Authentication) ipcServerContext(ctx context.Context, procedure string, header http.Header) (context.Context, error) {
	incomingMD, hasIncoming := metadata.FromIncomingContext(ctx)

	// Transfer metadata from headers to context for IPC calls due to Connect/IPC limitations
	md := metadata.New(map[string]string{})
	if clientID := header.Get(canonicalIPCHeaderClientID); clientID != "" {
		md.Set(ctxAuth.ClientIDKey, clientID)
	}
	if authToken := header.Get(canonicalIPCHeaderAccessToken); authToken != "" {
		md.Set(ctxAuth.AccessTokenKey, authToken)
	}
	if hasIncoming {
		md = metadata.Join(md, incomingMD.Copy())
	}
	ctx = metadata.NewIncomingContext(ctx, md)

	nextCtx, err := a.ipcReauthCheck(ctx, procedure, header)
	if err != nil {
		return nil, err
	}
	nextCtx, err = a.rehydrateIPCAuthContext(nextCtx, header.Get(canonicalIPCHeaderTokenRef))
	if err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid IPC authentication context"))
	}
	return nextCtx, nil
}

// authzResult holds the result of an authorization check
type authzResult struct {
	decision        *internalauthz.Decision
	resourceContext *internalauthz.ResolverContext // Cached resolver data for handler reuse
	err             error
	errCode         connect.Code
}

// authenticateConnect performs JWT/DPoP authentication for a Connect request
// given its procedure and headers, returning a context enriched with the
// configured token claims needed by later middleware. httpMethod is
// http.MethodPost for streaming RPCs, which have no other method. On failure it
// returns a *connect.Error carrying any DPoP nonce/proof challenge metadata.
//
// Public routes short-circuit: the returned context records the public-route
// flag (retrievable via ctxAuth.PublicRouteFromContext) and no token is required.
func (a Authentication) authenticateConnect(ctx context.Context, procedure, httpMethod string, header http.Header) (context.Context, *connect.Error) {
	publicRoute := slices.ContainsFunc(a.publicRoutes, a.isPublicRoute(procedure))
	ctx = ctxAuth.ContextWithPublicRoute(ctx, publicRoute)
	if publicRoute {
		return ctx, nil
	}

	log := a.logger

	origins := a.dpopOrigins(connectRequestOrigins(header)...)
	acceptableURIs := make([]string, 0, len(origins))
	for _, o := range origins {
		acceptableURIs = append(acceptableURIs, o+procedure)
	}
	ri := receiverInfo{
		u: acceptableURIs,
		m: []string{httpMethod},
	}
	log.DebugContext(
		ctx, "dpop receiverInfo set (connect interceptor)",
		slog.Any("expected_htm", ri.m),
		slog.Any("expected_htu", ri.u),
		slog.String("procedure", procedure),
		slog.String("connect_http_method", httpMethod),
	)

	authHeader := header["Authorization"]
	if len(authHeader) < 1 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing authorization header"))
	}

	token, ctxWithJWK, err := a.checkToken(
		ctx,
		authHeader,
		ri,
		header["Dpop"],
	)
	if err != nil {
		// Check if this is a nonce error requiring a challenge
		var nonceErr *DPoPNonceError
		if errors.As(err, &nonceErr) {
			nonce := a.dpopNonceManager.getCurrentNonce()
			connectErr := connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			connectErr.Meta().Set("DPoP-Nonce", nonce)
			connectErr.Meta().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			return nil, connectErr
		}
		// Other DPoP proof failures get an invalid_dpop_proof challenge (RFC 9449 §7.1).
		var proofErr *DPoPProofError
		if errors.As(err, &proofErr) {
			connectErr := connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			if a.dpopNonceManager.requireNonce {
				connectErr.Meta().Set("DPoP-Nonce", a.dpopNonceManager.getCurrentNonce())
			}
			connectErr.Meta().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
			return nil, connectErr
		}
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
	}

	clientID, err := a.subjectExtractor.ClientIDFromToken(ctxWithJWK, token)
	if err != nil {
		log.WarnContext(
			ctxWithJWK,
			"could not determine client ID from token",
			slog.Any("err", err),
		)
	} else {
		log = log.
			With("client_id", clientID).
			With("configured_client_id_claim_name", a.oidcConfiguration.Policy.ClientIDClaim)
		ctxWithJWK = ctxAuth.EnrichIncomingContextMetadataWithAuthn(ctxWithJWK, log, clientID)
		ctxWithJWK = authz.ContextWithClientID(ctxWithJWK, clientID)
	}

	roleReq, err := roleRequestForConnectProcedure(a.tokenIssuer(token), procedure)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	ctxWithJWK, err = a.subjectExtractor.ContextWithClaims(ctxWithJWK, token, roleReq)
	if err != nil {
		log.WarnContext(ctxWithJWK, "role provider error", slog.Any("error", err))
		return nil, connect.NewError(connect.CodeInternal, errors.New("role provider error"))
	}
	return ctxWithJWK, nil
}

// finalizeAuthzDecision inspects an authorization result and returns the context
// to pass to the handler, or a *connect.Error when the check failed or access is
// denied. On success it attaches any resolved resource context so the handler can
// reuse it.
func (a Authentication) finalizeAuthzDecision(ctx context.Context, log *logger.Logger, token jwt.Token, result authzResult) (context.Context, *connect.Error) {
	if result.err != nil {
		return nil, connect.NewError(result.errCode, result.err)
	}

	decision := result.decision
	if !decision.Allowed {
		log.WarnContext(
			ctx, "permission denied",
			permissionDeniedDecisionLogAttrs(token, decision, nil)...,
		)
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
	}

	log.DebugContext(
		ctx, "authorization granted",
		slog.String("mode", string(decision.Mode)),
		slog.String("reason", decision.Reason),
	)

	if result.resourceContext != nil {
		ctx = internalauthz.ContextWithResolverContext(ctx, result.resourceContext)
	}
	return ctx, nil
}

// resolveResourceContext attempts to resolve authorization dimensions using a registered resolver.
// Returns errNoResourceContext if no resolver is registered or if resolvers are not supported.
func (a *Authentication) resolveResourceContext(
	ctx context.Context,
	log *logger.Logger,
	procedure string,
	msg proto.Message,
) (*internalauthz.ResolverContext, error) {
	// Skip if resolver registry not available or authorizer doesn't support resource authorization
	if a.authzResolverRegistry == nil || a.authorizer == nil || !a.authorizer.SupportsResourceAuthorization() {
		return nil, errNoResourceContext
	}

	resolver, ok := a.authzResolverRegistry.Get(procedure)
	if !ok {
		return nil, errNoResourceContext
	}

	resolvedCtx, err := resolver(ctx, msg)
	if err != nil {
		log.WarnContext(
			ctx, "authz resolver failed",
			slog.String("procedure", procedure),
			slog.Any("error", err),
		)
		return nil, err
	}

	return &resolvedCtx, nil
}

// authorize performs the full authorization check for a unary request.
// It builds the authorization request, resolves resource context from the
// decoded request message if applicable, and returns the authorization decision.
func (a *Authentication) authorize(
	ctx context.Context,
	log *logger.Logger,
	token jwt.Token,
	procedure string,
	msg proto.Message,
	action string,
) authzResult {
	// Defensive check: authorizer must be initialized
	if a.authorizer == nil {
		log.ErrorContext(ctx, "authorizer not initialized")
		return authzResult{
			err:     errors.New("authorization system not configured"),
			errCode: connect.CodeInternal,
		}
	}

	// Build authorization request
	authzReq := &internalauthz.Request{
		Token:  token,
		Issuer: a.tokenIssuer(token),
		RPC:    procedure,
		Action: action,
	}

	// Try to resolve resource context for fine-grained authorization
	resourceCtx, resolveErr := a.resolveResourceContext(ctx, log, procedure, msg)
	if resolveErr != nil && !errors.Is(resolveErr, errNoResourceContext) {
		return authzResult{
			err:     errors.New("authorization context resolution failed"),
			errCode: connect.CodePermissionDenied,
		}
	}
	// Only set resource context if we actually resolved one (not errNoResourceContext)
	if resolveErr == nil {
		authzReq.ResourceContext = resourceCtx
	}

	result := a.decide(ctx, log, authzReq)
	if result.err == nil {
		result.resourceContext = resourceCtx // Pass resolved data to handler for cache reuse
	}
	return result
}

// authorizeProcedure performs procedure-level authorization without resolving
// resource dimensions. It is used where no request message is available (e.g.
// streaming RPCs at stream establishment), so dimension-scoped v2 policy fails
// closed unless the policy explicitly allows wildcard dimensions.
func (a *Authentication) authorizeProcedure(
	ctx context.Context,
	log *logger.Logger,
	token jwt.Token,
	procedure, action string,
) authzResult {
	// Defensive check: authorizer must be initialized
	if a.authorizer == nil {
		log.ErrorContext(ctx, "authorizer not initialized")
		return authzResult{
			err:     errors.New("authorization system not configured"),
			errCode: connect.CodeInternal,
		}
	}

	return a.decide(ctx, log, &internalauthz.Request{
		Token:  token,
		Issuer: a.tokenIssuer(token),
		RPC:    procedure,
		Action: action,
	})
}

// decide runs the authorizer for the given request and normalizes its output
// (transport errors and nil decisions) into an authzResult.
func (a *Authentication) decide(ctx context.Context, log *logger.Logger, authzReq *internalauthz.Request) authzResult {
	decision, authzErr := a.authorizer.Authorize(ctx, authzReq)
	if authzErr != nil {
		log.ErrorContext(
			ctx, "authorization error",
			slog.Any("error", authzErr),
			slog.String("procedure", authzReq.RPC),
		)
		return authzResult{
			err:     errors.New("authorization system error"),
			errCode: connect.CodeInternal,
		}
	}
	if decision == nil {
		log.ErrorContext(
			ctx, "authorization error",
			slog.String("error", "authorizer returned nil decision"),
			slog.String("procedure", authzReq.RPC),
		)
		return authzResult{
			err:     errors.New("authorization system error"),
			errCode: connect.CodeInternal,
		}
	}

	return authzResult{decision: decision}
}

// getAction returns the action based on the rpc name
func getAction(method string) string {
	switch {
	case strings.HasPrefix(method, "List") || strings.HasPrefix(method, "Get"):
		return ActionRead
	case strings.HasPrefix(method, "Create") || strings.HasPrefix(method, "Update") || strings.HasPrefix(method, "Assign"):
		return ActionWrite
	case strings.HasPrefix(method, "Delete") || strings.HasPrefix(method, "Remove") || strings.HasPrefix(method, "Deactivate"):
		return ActionDelete
	case strings.HasPrefix(method, "Unsafe"):
		return ActionUnsafe
	}
	return ActionOther
}

// checkToken is a helper function to verify the token.
func (a *Authentication) checkToken(ctx context.Context, authHeader []string, dpopInfo receiverInfo, dpopHeader []string) (jwt.Token, context.Context, error) {
	// Use the test function if it is set
	if a._testCheckTokenFunc != nil {
		return a._testCheckTokenFunc(ctx, authHeader, dpopInfo, dpopHeader)
	}

	var (
		tokenRaw   string
		authScheme string
	)

	// If we don't get a DPoP/Bearer token type, we can't proceed
	switch {
	case strings.HasPrefix(authHeader[0], "DPoP "):
		tokenRaw = strings.TrimPrefix(authHeader[0], "DPoP ")
		authScheme = "DPoP"
	case strings.HasPrefix(authHeader[0], "Bearer "):
		tokenRaw = strings.TrimPrefix(authHeader[0], "Bearer ")
		authScheme = "Bearer"
	default:
		a.logger.WarnContext(ctx, "failed to validate authentication header: not of type bearer or dpop")
		return nil, nil, errors.New("not of type bearer or dpop")
	}

	if a.tokenVerifier == nil {
		return nil, nil, errors.New("access token verifier is not configured")
	}

	accessToken, err := a.tokenVerifier.VerifyAccessToken(ctx, tokenRaw)
	if err != nil {
		return nil, nil, err
	}

	// Any cnf claim (including an RFC 8705 x5t#S256-only binding, which the
	// platform cannot verify) routes the token through DPoP validation, which
	// requires cnf.jkt and a matching proof. Sender-constrained tokens are
	// never accepted as plain bearer tokens.
	_, tokenHasCNF := accessToken.Get("cnf")
	if tokenHasCNF && authScheme == "Bearer" {
		// RFC 9449 §7.1: DPoP-bound access tokens MUST be presented under the "DPoP"
		// Authorization scheme. Warn for now to surface non-compliant SDKs; will be
		// promoted to a hard reject in a future release once all SDKs are compliant.
		a.logger.WarnContext(ctx, "DPoP-bound access token presented under Bearer Authorization scheme; per RFC 9449 §7.1 the DPoP scheme is required")
	}
	if !tokenHasCNF && !a.enforceDPoP {
		// this condition is not quite tight because it's possible that the `cnf` claim may
		// come from token introspection
		ctx = ctxAuth.ContextWithAuthNInfo(ctx, nil, accessToken, tokenRaw)
		return accessToken, ctx, nil
	}
	dpopKey, err := a.validateDPoP(accessToken, tokenRaw, dpopInfo, dpopHeader)
	if err != nil {
		var nonceErr *DPoPNonceError
		if errors.As(err, &nonceErr) {
			// Retryable nonce challenge: returned unwrapped so handlers issue use_dpop_nonce.
			a.logger.DebugContext(ctx, "dpop nonce challenge issued", slog.String("reason", nonceErr.Message))
			return nil, nil, err
		}
		// Any other DPoP proof failure (tampered htu/htm, bad ath, replayed jti,
		// malformed nonce) becomes an invalid_dpop_proof challenge.
		a.logger.WarnContext(ctx, "failed to validate dpop", slog.Any("err", err))
		return nil, nil, &DPoPProofError{err: err}
	}
	ctx = ctxAuth.ContextWithAuthNInfo(ctx, dpopKey, accessToken, tokenRaw)
	return accessToken, ctx, nil
}

func (a Authentication) validateDPoP(accessToken jwt.Token, acessTokenRaw string, dpopInfo receiverInfo, headers []string) (jwk.Key, error) {
	if len(headers) != 1 {
		return nil, fmt.Errorf("got %d dpop headers, should have 1", len(headers))
	}
	dpopHeader := headers[0]

	cnf, ok := accessToken.Get("cnf")
	if !ok {
		return nil, errors.New("missing `cnf` claim in access token")
	}

	cnfDict, ok := cnf.(map[string]any)
	if !ok {
		return nil, errors.New("got `cnf` in an invalid format")
	}

	jktI, ok := cnfDict["jkt"]
	if !ok {
		return nil, errors.New("missing `jkt` field in `cnf` claim. only thumbprint JWK confirmation is supported")
	}

	jkt, ok := jktI.(string)
	if !ok {
		return nil, fmt.Errorf("invalid `jkt` field in `cnf` claim: %v. the value must be a JWK thumbprint", jkt)
	}

	dpop, err := jws.Parse([]byte(dpopHeader))
	if err != nil {
		return nil, errors.New("invalid DPoP JWT")
	}
	if len(dpop.Signatures()) != 1 {
		return nil, fmt.Errorf("expected one signature on DPoP JWT, got %d", len(dpop.Signatures()))
	}
	sig := dpop.Signatures()[0]
	protectedHeaders := sig.ProtectedHeaders()
	if protectedHeaders.Type() != dpopJWTType {
		return nil, fmt.Errorf("invalid typ on DPoP JWT: %v", protectedHeaders.Type())
	}

	if _, exists := allowedSignatureAlgorithms[protectedHeaders.Algorithm()]; !exists {
		return nil, fmt.Errorf("unsupported algorithm specified: %v", protectedHeaders.Algorithm())
	}

	dpopKey := protectedHeaders.JWK()
	if dpopKey == nil {
		return nil, errors.New("JWK missing in DPoP JWT")
	}

	isPrivate, err := jwk.IsPrivateKey(dpopKey)
	if err != nil {
		return nil, fmt.Errorf("invalid DPoP key field: %w", err)
	}

	if isPrivate {
		return nil, errors.New("cannot use a private key for DPoP")
	}

	thumbprint, err := dpopKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("couldn't compute thumbprint for key in `jwk` in DPoP JWT: %w", err)
	}

	thumbprintStr := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(thumbprint)
	if thumbprintStr != jkt {
		return nil, fmt.Errorf("the `jkt` from the DPoP JWT didn't match the thumbprint from the access token; cnf.jkt=[%v], computed=[%v]", jkt, thumbprintStr)
	}

	// at this point we have the right key because its thumbprint matches the `jkt` claim
	// in the validated access token. Time claims are checked below rather than by
	// jwt.Parse, whose default validation rejects any `iat` ahead of server time.
	dpopToken, err := jwt.Parse([]byte(dpopHeader), jwt.WithKey(protectedHeaders.Algorithm(), dpopKey), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("failed to verify signature on DPoP JWT: %w", err)
	}

	now := a.now()
	futureSkew := a.oidcConfiguration.dpopFutureIATSkew()

	issuedAt := dpopToken.IssuedAt()
	if issuedAt.IsZero() {
		return nil, errors.New("missing `iat` claim in the DPoP JWT")
	}

	// RFC 9449 §11.1: tolerate an `iat` slightly in the future to accommodate
	// client clock offsets. The replay cache TTL (dpopReplayTTL) covers this
	// extra window.
	if ahead := issuedAt.Sub(now); ahead > futureSkew {
		return nil, fmt.Errorf(
			"the DPoP JWT `iat` is %s ahead of server time, beyond the allowed clock skew of %s (server.auth.skew); check that the client clock is synchronized",
			ahead.Round(time.Millisecond), futureSkew,
		)
	}

	if issuedAt.Add(a.oidcConfiguration.DPoPSkew).Before(now) {
		return nil, errors.New("the DPoP JWT has expired")
	}

	// Optional `exp`/`nbf` claims are still enforced, with the same skew allowance.
	if err := jwt.Validate(dpopToken,
		jwt.WithClock(jwt.ClockFunc(func() time.Time { return now })),
		jwt.WithAcceptableSkew(futureSkew),
		jwt.WithResetValidators(true),
		jwt.WithValidator(jwt.IsExpirationValid()),
		jwt.WithValidator(jwt.IsNbfValid()),
	); err != nil {
		return nil, fmt.Errorf("invalid time claims in DPoP JWT: %w", err)
	}

	htma, ok := dpopToken.Get("htm")
	if !ok {
		return nil, errors.New("`htm` claim missing in DPoP JWT")
	}
	htm, ok := htma.(string)
	if !ok {
		return nil, errors.New("`htm` claim invalid format in DPoP JWT")
	}

	a.logger.Debug(
		"dpop htm validation",
		slog.String("received_htm", htm),
		slog.Any("expected_htm", dpopInfo.m),
		slog.Bool("match", slices.Contains(dpopInfo.m, htm)),
	)
	if !slices.Contains(dpopInfo.m, htm) {
		return nil, fmt.Errorf("incorrect `htm` claim in DPoP JWT; received [%v], but should match [%v]", htm, dpopInfo.m)
	}

	htua, ok := dpopToken.Get("htu")
	if !ok {
		return nil, errors.New("`htu` claim missing in DPoP JWT")
	}
	htu, ok := htua.(string)
	if !ok {
		return nil, errors.New("`htu` claim invalid format in DPoP JWT")
	}

	if !matchHTU(htu, dpopInfo.u, a.strictDPoPHTU) {
		return nil, fmt.Errorf("incorrect `htu` claim in DPoP JWT; received [%v], but should match [%v]", htu, dpopInfo.u)
	}

	ath, ok := dpopToken.Get("ath")
	if !ok {
		return nil, errors.New("missing `ath` claim in DPoP JWT")
	}

	h := sha256.New()
	h.Write([]byte(acessTokenRaw))
	if ath != base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(h.Sum(nil)) {
		return nil, errors.New("incorrect `ath` claim in DPoP JWT")
	}

	// Validate nonce if required
	if a.dpopNonceManager.requireNonce {
		nonceI, hasNonce := dpopToken.Get("nonce")
		if !hasNonce {
			return nil, &DPoPNonceError{Message: "missing `nonce` claim in DPoP JWT"}
		}
		nonce, nonceOk := nonceI.(string)
		if !nonceOk {
			return nil, &DPoPNonceMalformedError{Message: "`nonce` claim invalid format in DPoP JWT"}
		}
		if !a.dpopNonceManager.validateNonce(nonce) {
			return nil, &DPoPNonceError{Message: "invalid or expired `nonce` claim in DPoP JWT"}
		}
	}

	// Replay protection (RFC 9449 §11.1): reject a proof whose `jti` has already
	// been seen within the acceptance window. Checked last so only otherwise-valid
	// proofs populate the cache, preventing an attacker from poisoning it.
	jtiI, ok := dpopToken.Get("jti")
	if !ok {
		return nil, errors.New("missing `jti` claim in DPoP JWT")
	}
	jti, ok := jtiI.(string)
	if !ok {
		return nil, errors.New("`jti` claim invalid format in DPoP JWT")
	}
	if a.dpopReplayCache.observe(jti, now) {
		return nil, errors.New("DPoP proof replay detected; `jti` already used")
	}

	return dpopKey, nil
}

func (a Authentication) now() time.Time {
	if a.timeNow == nil {
		return time.Now()
	}
	return a.timeNow()
}

func (a Authentication) tokenIssuer(token jwt.Token) string {
	if token != nil && token.Issuer() != "" {
		return token.Issuer()
	}
	return a.oidcConfiguration.Issuer
}

func (a Authentication) isPublicRoute(path string) func(string) bool {
	return func(route string) bool {
		matched, err := doublestar.Match(route, path)
		if err != nil {
			a.logger.Warn(
				"error matching route",
				slog.String("route", route),
				slog.String("path", path),
				slog.Any("error", err),
			)
			return false
		}
		a.logger.Trace(
			"matching route",
			slog.String("route", route),
			slog.String("path", path),
			slog.Bool("matched", matched),
		)
		return matched
	}
}

func (a Authentication) ipcReauthCheck(ctx context.Context, path string, header http.Header) (context.Context, error) {
	for _, route := range a.ipcReauthRoutes {
		reqPath := path
		if reqPath == route {
			// Extract the token from the request
			authHeader := header["Authorization"]
			if len(authHeader) < 1 {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing authorization header"))
			}

			// Validate the token and create a JWT token. In-process calls are
			// matched against their own Host; htu.origins does not apply, but
			// htu.strict still does.
			ipcHost := header.Get("Host")
			ri := receiverInfo{
				u: []string{
					"http://" + ipcHost + path,
					"https://" + ipcHost + path,
				},
				m: []string{http.MethodPost},
			}
			a.logger.DebugContext(
				ctx, "dpop receiverInfo set (ipc reauth)",
				slog.Any("expected_htm", ri.m),
				slog.Any("expected_htu", ri.u),
				slog.String("path", path),
			)
			token, ctxWithJWK, err := a.checkToken(ctx, authHeader, ri, header["Dpop"])
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			}

			// Return the next context with the token
			clientID, err := a.subjectExtractor.ClientIDFromToken(ctxWithJWK, token)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			}
			ctxWithJWK = ctxAuth.EnrichIncomingContextMetadataWithAuthn(ctxWithJWK, a.logger, clientID)
			return authz.ContextWithClientID(ctxWithJWK, clientID), nil
		}
	}
	return ctx, nil
}
