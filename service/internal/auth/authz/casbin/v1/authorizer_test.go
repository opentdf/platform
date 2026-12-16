package v1

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/service/internal/auth/authz"
	"github.com/opentdf/platform/service/logger"
	pkgauth "github.com/opentdf/platform/service/pkg/auth"
	platformauthz "github.com/opentdf/platform/service/pkg/authz"
	"github.com/stretchr/testify/suite"
)

type AuthorizerSuite struct {
	suite.Suite
	logger *logger.Logger
}

func TestAuthorizerSuite(t *testing.T) {
	suite.Run(t, new(AuthorizerSuite))
}

func (s *AuthorizerSuite) SetupTest() {
	s.logger = logger.CreateTestLogger()
}

func (s *AuthorizerSuite) TestAuthorizeGRPCPathStripsLeadingSlash() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			Issuer:      "https://issuer.example",
			GroupsClaim: "realm_access.roles",
			Csv:         "p, role:unknown, kas.AccessService/Rewrap, read, allow",
		},
	}, s.logger)
	s.Require().NoError(err)

	token := createAuthorizerTestToken(s.T(), map[string]interface{}{
		"realm_access": map[string]interface{}{
			"roles": []interface{}{"standard"},
		},
	})

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  token,
		RPC:    "/kas.AccessService/Rewrap",
		Action: "read",
	})
	s.Require().NoError(err)
	s.True(decision.Allowed, "gRPC path should be allowed after stripping leading slash")
	s.Equal(authz.ModeV1, decision.Mode)
}

func (s *AuthorizerSuite) TestAuthorizeHTTPPathKeepsLeadingSlash() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			GroupsClaim: "realm_access.roles",
			Csv:         "p, role:unknown, /kas/v2/rewrap, write, allow",
		},
	}, s.logger)
	s.Require().NoError(err)

	token := createAuthorizerTestToken(s.T(), map[string]interface{}{
		"realm_access": map[string]interface{}{
			"roles": []interface{}{"standard"},
		},
	})

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  token,
		RPC:    "/kas/v2/rewrap",
		Action: "write",
	})
	s.Require().NoError(err)
	s.True(decision.Allowed, "HTTP path should be allowed with leading slash intact")
	s.Equal(authz.ModeV1, decision.Mode)
}

func (s *AuthorizerSuite) TestAuthorizePolicyServiceGRPCPath() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			GroupsClaim: "realm_access.roles",
			Csv:         "p, role:unknown, policy.*, read, allow",
		},
	}, s.logger)
	s.Require().NoError(err)

	token := createAuthorizerTestToken(s.T(), map[string]interface{}{
		"realm_access": map[string]interface{}{
			"roles": []interface{}{"standard"},
		},
	})

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  token,
		RPC:    "/policy.attributes.AttributesService/GetAttribute",
		Action: "read",
	})
	s.Require().NoError(err)
	s.True(decision.Allowed, "policy.* wildcard should match gRPC path after stripping leading slash")
	s.Equal(authz.ModeV1, decision.Mode)
}

func (s *AuthorizerSuite) TestAuthorizePathHandlingHeuristic() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			GroupsClaim: "realm_access.roles",
			Csv: strings.Join([]string{
				"p, role:unknown, some.Service/Method, read, allow",
				"p, role:unknown, /http/path, read, allow",
			}, "\n"),
		},
	}, s.logger)
	s.Require().NoError(err)

	token := createAuthorizerTestToken(s.T(), map[string]interface{}{
		"realm_access": map[string]interface{}{
			"roles": []interface{}{"test"},
		},
	})

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  token,
		RPC:    "/some.Service/Method",
		Action: "read",
	})
	s.Require().NoError(err)
	s.True(decision.Allowed, "gRPC path should be allowed")

	decision, err = authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  token,
		RPC:    "/http/path",
		Action: "read",
	})
	s.Require().NoError(err)
	s.True(decision.Allowed, "HTTP path should be allowed")
}

func (s *AuthorizerSuite) TestAuthorizeDeniedResultReturnsDeniedDecision() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			Issuer:      "https://issuer.example",
			GroupsClaim: "realm_access.roles",
			Csv:         "p, role:standard, policy.attributes.AttributesService/GetAttribute, write, allow",
		},
		RoleProvider: staticProvider{roles: []string{"role:standard"}},
	}, s.logger)
	s.Require().NoError(err)

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  jwt.New(),
		RPC:    "/policy.attributes.AttributesService/GetAttribute",
		Action: "read",
	})
	s.Require().NoError(err)
	s.Require().NotNil(decision)
	s.False(decision.Allowed)
	s.Equal(authz.ModeV1, decision.Mode)
	s.Equal("v1: denied read policy.attributes.AttributesService/GetAttribute", decision.Reason)
	s.Equal("realm_access.roles", decision.Metadata.GroupsClaim)
}

func (s *AuthorizerSuite) TestAuthorizeAllowedResultReturnsAllowedDecision() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			GroupsClaim: "custom.roles",
			Csv:         "p, role:standard, /kas/v2/rewrap, write, allow",
		},
		RoleProvider: staticProvider{roles: []string{"role:standard"}},
	}, s.logger)
	s.Require().NoError(err)

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  jwt.New(),
		RPC:    "/kas/v2/rewrap",
		Action: "write",
	})
	s.Require().NoError(err)
	s.Require().NotNil(decision)
	s.True(decision.Allowed)
	s.Equal("v1: write /kas/v2/rewrap", decision.Reason)
	s.Equal("custom.roles", decision.Metadata.GroupsClaim)
}

func (s *AuthorizerSuite) TestAuthorizeEnforcementErrorReturnsSystemError() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			GroupsClaim: "realm_access.roles",
			Csv:         "p, role:standard, /kas/v2/rewrap, write, allow",
		},
		RoleProvider: staticProvider{err: errors.New("role provider failed")},
	}, s.logger)
	s.Require().NoError(err)

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  jwt.New(),
		RPC:    "/kas/v2/rewrap",
		Action: "write",
	})
	s.Require().ErrorContains(err, "v1 authorization system error")
	s.Nil(decision)
}

func (s *AuthorizerSuite) TestAuthorize_NilRequest_ReturnsError() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			GroupsClaim: "realm_access.roles",
			Csv:         "p, role:admin, *, *, allow",
		},
	}, s.logger)
	s.Require().NoError(err)

	decision, err := authorizer.Authorize(s.T().Context(), nil)
	s.Require().Error(err)
	s.Nil(decision)
}

func (s *AuthorizerSuite) TestAuthorize_NilToken_ReturnsError() {
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			GroupsClaim: "realm_access.roles",
			Csv:         "p, role:admin, *, *, allow",
		},
	}, s.logger)
	s.Require().NoError(err)

	decision, err := authorizer.Authorize(s.T().Context(), &authz.Request{Token: nil})
	s.Require().Error(err)
	s.Nil(decision)
}

func createAuthorizerTestToken(t *testing.T, claims map[string]interface{}) jwt.Token {
	t.Helper()
	token := jwt.New()
	for k, v := range claims {
		if err := token.Set(k, v); err != nil {
			t.Fatalf("failed to set claim %s: %v", k, err)
		}
	}
	return token
}

type issuerRecordingProvider struct {
	issuer string
}

func (p *issuerRecordingProvider) Roles(_ context.Context, _ jwt.Token, req platformauthz.RoleRequest) ([]string, error) {
	p.issuer = req.Issuer
	return []string{"role:standard"}, nil
}

func (s *AuthorizerSuite) TestAuthorizePassesVerifiedIssuerToRoleProvider() {
	provider := &issuerRecordingProvider{}
	authorizer, err := NewAuthorizer(authz.CasbinV1Config{
		PolicyConfig: authz.PolicyConfig{
			Issuer: "https://primary.example",
			Csv:    "p, role:standard, /kas/v2/rewrap, write, allow",
		},
		RoleProvider: provider,
	}, s.logger)
	s.Require().NoError(err)

	_, err = authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  jwt.New(),
		Issuer: "https://secondary.example",
		RPC:    "/kas/v2/rewrap",
		Action: "write",
	})
	s.Require().NoError(err)
	s.Equal("https://secondary.example", provider.issuer)

	// Without a verified issuer the configured primary issuer is used.
	_, err = authorizer.Authorize(s.T().Context(), &authz.Request{
		Token:  jwt.New(),
		RPC:    "/kas/v2/rewrap",
		Action: "write",
	})
	s.Require().NoError(err)
	s.Equal("https://primary.example", provider.issuer)
}

func (s *AuthorizerSuite) TestAuthorizeIssuerScopeFiltersRolesAndSubject() {
	const secondary = "https://secondary.example"
	newAuthorizer := func(scope pkgauth.IssuerAuthorization) *Authorizer {
		a, err := NewAuthorizer(authz.CasbinV1Config{
			PolicyConfig: authz.PolicyConfig{
				UserNameClaim: "preferred_username",
				Csv: strings.Join([]string{
					"p, role:admin, *, *, allow",
					"p, alice, /kas/v2/rewrap, write, allow",
				}, "\n"),
			},
			RoleProvider: staticProvider{roles: []string{"role:admin"}},
			IssuerScope:  func(string) pkgauth.IssuerAuthorization { return scope },
		}, s.logger)
		s.Require().NoError(err)
		return a
	}
	tok := jwt.New()
	s.Require().NoError(tok.Set(jwt.IssuerKey, secondary))
	s.Require().NoError(tok.Set("preferred_username", "alice"))

	authorize := func(a *Authorizer, rpc string) bool {
		decision, err := a.Authorize(s.T().Context(), &authz.Request{Token: tok, Issuer: secondary, RPC: rpc, Action: "write"})
		s.Require().NoError(err)
		return decision.Allowed
	}

	none := newAuthorizer(pkgauth.IssuerAuthorization{})
	s.False(authorize(none, "/policy.attributes.AttributesService/CreateAttribute"), "roles dropped by default")
	s.False(authorize(none, "/kas/v2/rewrap"), "username subject dropped by default")

	roles := newAuthorizer(pkgauth.IssuerAuthorization{AllowedRoles: []string{"role:admin"}})
	s.True(authorize(roles, "/policy.attributes.AttributesService/CreateAttribute"), "allowlisted role kept")

	subject := newAuthorizer(pkgauth.IssuerAuthorization{TrustSubject: true})
	s.True(authorize(subject, "/kas/v2/rewrap"), "trusted username subject kept")
	s.False(authorize(subject, "/policy.attributes.AttributesService/CreateAttribute"))
}
