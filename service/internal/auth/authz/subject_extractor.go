package authz

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/service/logger"
	pkgauth "github.com/opentdf/platform/service/pkg/auth"
	platformauthz "github.com/opentdf/platform/service/pkg/authz"
	"github.com/opentdf/platform/service/pkg/dotnotation"
)

const (
	SubjectRolePrefix   = "role:"
	SubjectClientPrefix = "client:"
)

var (
	ErrClientIDClaimNotConfigured = errors.New("no client ID claim configured")
	ErrClientIDClaimNotFound      = errors.New("client ID claim not found")
	ErrClientIDClaimNotString     = errors.New("client ID claim is not a string")
	ErrTokenRequired              = errors.New("token is required")
	ErrSubjectExtractorLogger     = errors.New("subject extractor logger is required")
	ErrSubjectExtractorRoles      = errors.New("subject extractor role provider is required")
)

// IssuerScopeFunc resolves what a verified token issuer may contribute to
// authorization subjects. It receives the verified iss claim.
type IssuerScopeFunc func(issuer string) pkgauth.IssuerAuthorization

type SubjectExtractor struct {
	userNameClaim string
	clientIDClaim string
	roleProvider  platformauthz.RoleProvider
	issuerScope   IssuerScopeFunc
	logger        *logger.Logger
}

// SubjectExtractorOption configures optional SubjectExtractor behavior.
type SubjectExtractorOption func(*SubjectExtractor)

// WithSubjectIssuerScope scopes roles and subjects by the token's verified
// issuer. Without it (or with a nil func) every issuer is fully trusted, which
// is the single-issuer behavior.
func WithSubjectIssuerScope(fn IssuerScopeFunc) SubjectExtractorOption {
	return func(e *SubjectExtractor) {
		e.issuerScope = fn
	}
}

// NewSubjectExtractor constructs a subject extractor with required dependencies.
func NewSubjectExtractor(userNameClaim, clientIDClaim string, roleProvider platformauthz.RoleProvider, log *logger.Logger, opts ...SubjectExtractorOption) (SubjectExtractor, error) {
	if log == nil {
		return SubjectExtractor{}, ErrSubjectExtractorLogger
	}
	if roleProvider == nil {
		return SubjectExtractor{}, ErrSubjectExtractorRoles
	}

	e := SubjectExtractor{
		userNameClaim: userNameClaim,
		clientIDClaim: clientIDClaim,
		roleProvider:  roleProvider,
		logger:        log,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&e)
		}
	}
	return e, nil
}

func filterRoles(roles, allowed []string) []string {
	if slices.Contains(allowed, pkgauth.AllRoles) {
		return roles
	}
	filtered := make([]string, 0, len(roles))
	for _, role := range roles {
		if slices.Contains(allowed, role) {
			filtered = append(filtered, role)
		}
	}
	return filtered
}

// BuildV1SubjectsFromToken preserves legacy subjects: claims.Groups plus
// claims.Subject as-is, including empty values. It does not emit an independent
// client ID subject or filter reserved role:/client: username prefixes.
func (e SubjectExtractor) BuildV1SubjectsFromToken(ctx context.Context, token jwt.Token, req platformauthz.RoleRequest) ([]string, []string, error) {
	subjects := []string{}

	e.logger.Debug("building v1 subjects from token")

	claims, err := e.ClaimsForRequest(ctx, token, req)
	if err != nil {
		return nil, nil, err
	}
	claims = e.scopeClaims(token, claims)

	subjects = append(subjects, claims.Groups...)
	subjects = append(subjects, claims.Subject)

	return subjects, append([]string(nil), claims.Groups...), nil
}

// BuildV2SubjectsFromToken emits typed subjects: client IDs and roles use
// reserved prefixes, empty roles are filtered, and usernames with role:/client:
// prefixes are skipped to avoid collisions.
func (e SubjectExtractor) BuildV2SubjectsFromToken(ctx context.Context, token jwt.Token, req platformauthz.RoleRequest) ([]string, []string, error) {
	subjects := []string{}

	e.logger.Debug("building v2 subjects from token")

	claims, err := e.ClaimsForRequest(ctx, token, req)
	if err != nil {
		return nil, nil, err
	}
	claims = e.scopeClaims(token, claims)
	roles := normalizeV2Roles(claims.Groups)

	if claims.ClientID != "" {
		subjects = append(subjects, subjectWithPrefix(claims.ClientID, SubjectClientPrefix))
	}

	subjects = append(subjects, roles...)
	if claims.Subject != "" {
		if e.usernameHasReservedPrefix(claims.Subject) {
			return subjects, append([]string(nil), roles...), nil
		}
		subjects = append(subjects, claims.Subject)
	}

	return subjects, append([]string(nil), roles...), nil
}

func (e SubjectExtractor) ContextWithClaims(ctx context.Context, token jwt.Token, req platformauthz.RoleRequest) (context.Context, error) {
	claims, err := e.ClaimsForRequest(ctx, token, req)
	if err != nil {
		return ctx, err
	}
	return platformauthz.ContextWithClaims(ctx, claims), nil
}

func (e SubjectExtractor) ClaimsForRequest(ctx context.Context, token jwt.Token, req platformauthz.RoleRequest) (platformauthz.RequestClaims, error) {
	if claims, ok := platformauthz.ClaimsFromContext(ctx); ok {
		if claims.Subject != "" || len(claims.Groups) > 0 {
			return claims, nil
		}
	}
	if token == nil {
		return platformauthz.RequestClaims{}, ErrTokenRequired
	}

	var roles []string
	var err error
	roles, err = e.roleProvider.Roles(ctx, token, req)
	if err != nil {
		return platformauthz.RequestClaims{}, err
	}
	claims, _ := platformauthz.ClaimsFromContext(ctx)
	claims.Subject = e.usernameFromToken(token)
	claims.Groups = roles
	if e.issuerScope != nil {
		claims.Groups = filterRoles(roles, e.scopeFor(token).AllowedRoles)
	}
	if claims.ClientID == "" {
		clientID, err := e.ClientIDFromToken(ctx, token)
		if err == nil {
			claims.ClientID = clientID
		}
	}
	return claims, nil
}

func (e SubjectExtractor) ClientIDFromToken(ctx context.Context, token jwt.Token) (string, error) {
	if e.clientIDClaim == "" {
		return "", ErrClientIDClaimNotConfigured
	}
	if token == nil {
		return "", ErrTokenRequired
	}
	claims, err := token.AsMap(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to parse token as a map and find claim at [%s]: %w", e.clientIDClaim, err)
	}
	found := dotnotation.Dotnotation(claims, e.clientIDClaim)
	if found == nil {
		return "", fmt.Errorf("%w at [%s]", ErrClientIDClaimNotFound, e.clientIDClaim)
	}
	switch v := found.(type) {
	case string:
		if v == "" {
			return "", fmt.Errorf("%w at [%s]", ErrClientIDClaimNotFound, e.clientIDClaim)
		}
		return v, nil
	case []string:
		if len(v) == 1 {
			if v[0] == "" {
				return "", fmt.Errorf("%w at [%s]", ErrClientIDClaimNotFound, e.clientIDClaim)
			}
			return v[0], nil
		}
	case []any:
		if len(v) == 1 {
			if clientID, ok := v[0].(string); ok {
				if clientID == "" {
					return "", fmt.Errorf("%w at [%s]", ErrClientIDClaimNotFound, e.clientIDClaim)
				}
				return clientID, nil
			}
		}
	}
	return "", fmt.Errorf("%w at [%s]", ErrClientIDClaimNotString, e.clientIDClaim)
}

// scopeFor returns the issuer scope for token. Without an IssuerScopeFunc
// every issuer is fully trusted.
func (e SubjectExtractor) scopeFor(token jwt.Token) pkgauth.IssuerAuthorization {
	if e.issuerScope == nil {
		return pkgauth.FullIssuerAuthorization()
	}
	iss := ""
	if token != nil {
		iss = token.Issuer()
	}
	return e.issuerScope(iss)
}

// scopeClaims drops roles, the username and the client ID that the token's
// issuer is not trusted to assert.
func (e SubjectExtractor) scopeClaims(token jwt.Token, claims platformauthz.RequestClaims) platformauthz.RequestClaims {
	if e.issuerScope == nil {
		return claims
	}
	scope := e.scopeFor(token)
	claims.Groups = filterRoles(claims.Groups, scope.AllowedRoles)
	if !scope.TrustSubject {
		claims.Subject = ""
		claims.ClientID = ""
	}
	return claims
}

func normalizeV2Roles(roles []string) []string {
	normalized := make([]string, 0, len(roles))

	for _, role := range roles {
		if role == "" {
			continue
		}
		normalized = append(normalized, subjectWithPrefix(role, SubjectRolePrefix))
	}
	return normalized
}

func subjectWithPrefix(subject, prefix string) string {
	if strings.HasPrefix(subject, prefix) {
		return subject
	}
	return prefix + subject
}

func (e SubjectExtractor) usernameFromToken(token jwt.Token) string {
	if token == nil || e.userNameClaim == "" {
		return ""
	}

	claim, found := token.Get(e.userNameClaim)
	if !found {
		return ""
	}

	username, ok := claim.(string)
	if !ok {
		e.logger.Warn(
			"username claim not of type string",
			slog.String("claim", e.userNameClaim),
			slog.Any("claims", claim),
		)
		return ""
	}

	return username
}

func (e SubjectExtractor) usernameHasReservedPrefix(username string) bool {
	if strings.HasPrefix(username, SubjectRolePrefix) {
		e.logger.Warn(
			"ignoring username subject with reserved role prefix",
			slog.String("claim", e.userNameClaim),
			slog.String("prefix", SubjectRolePrefix),
		)
		return true
	}
	if strings.HasPrefix(username, SubjectClientPrefix) {
		e.logger.Warn(
			"ignoring username subject with reserved client prefix",
			slog.String("claim", e.userNameClaim),
			slog.String("prefix", SubjectClientPrefix),
		)
		return true
	}

	return false
}
