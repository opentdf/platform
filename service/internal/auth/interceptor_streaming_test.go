package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
)

type fakeStreamingHandlerConn struct {
	spec   connect.Spec
	header http.Header
	reads  int
}

func (c *fakeStreamingHandlerConn) Spec() connect.Spec           { return c.spec }
func (c *fakeStreamingHandlerConn) Peer() connect.Peer           { return connect.Peer{} }
func (c *fakeStreamingHandlerConn) Receive(any) error            { c.reads++; return nil }
func (c *fakeStreamingHandlerConn) RequestHeader() http.Header   { return c.header }
func (c *fakeStreamingHandlerConn) Send(any) error               { return nil }
func (c *fakeStreamingHandlerConn) ResponseHeader() http.Header  { return make(http.Header) }
func (c *fakeStreamingHandlerConn) ResponseTrailer() http.Header { return make(http.Header) }

func (s *AuthSuite) TestStreamingAuthenticationAndAuthorization() {
	const procedure = "/tagging.pdp.v2.TaggingPDPService/TagStream"
	auth := *s.auth
	auth.enforceDPoP = false
	policy := auth.oidcConfiguration.Policy
	policy.Csv = ""
	// This is the DSP policy entry that grants standard-role tagging access.
	policy.Builtin = builtinPolicy + "\np, role:standard, tagging.pdp.v2.TaggingPDPService/*, *, allow"
	enforcer, err := NewCasbinEnforcer(CasbinConfig{PolicyConfig: policy}, auth.logger)
	s.Require().NoError(err)
	auth.enforcer = enforcer

	sign := func(role string, expiration time.Time, confirmation map[string]string) string {
		token := jwt.New()
		s.Require().NoError(token.Set(jwt.ExpirationKey, expiration))
		s.Require().NoError(token.Set(jwt.IssuerKey, s.server.URL))
		s.Require().NoError(token.Set(jwt.AudienceKey, "test"))
		s.Require().NoError(token.Set("cid", "stream-client"))
		s.Require().NoError(token.Set("realm_access", map[string][]string{"roles": {role}}))
		if confirmation != nil {
			s.Require().NoError(token.Set("cnf", confirmation))
		}
		signed, signErr := jwt.Sign(token, jwt.WithKey(jwa.RS256, s.key))
		s.Require().NoError(signErr)
		return string(signed)
	}
	valid := sign("opentdf-standard", time.Now().Add(time.Hour), nil)
	denied := sign("unmapped-role", time.Now().Add(time.Hour), nil)
	expired := sign("opentdf-standard", time.Now().Add(-time.Hour), nil)
	contextToken := jwt.New()

	dpopRaw, err := rsa.GenerateKey(rand.Reader, 2048)
	s.Require().NoError(err)
	dpopKey, err := jwk.FromRaw(dpopRaw)
	s.Require().NoError(err)
	s.Require().NoError(dpopKey.Set(jwk.AlgorithmKey, jwa.RS256))
	dpopPublic, err := dpopKey.PublicKey()
	s.Require().NoError(err)
	thumbprint, err := dpopKey.Thumbprint(crypto.SHA256)
	s.Require().NoError(err)
	boundToken := sign("opentdf-standard", time.Now().Add(time.Hour), map[string]string{
		"jkt": base64.RawURLEncoding.EncodeToString(thumbprint),
	})
	proof := func(method, path string) string {
		return makeDPoPToken(s.T(), dpopTestCase{
			key: dpopPublic, actualSigningKey: dpopKey, accessToken: []byte(boundToken),
			alg: jwa.RS256, typ: "dpop+jwt", htm: method, htu: path,
		})
	}

	for _, streamType := range []connect.StreamType{
		connect.StreamTypeClient, connect.StreamTypeServer, connect.StreamTypeBidi,
	} {
		for _, tc := range []struct {
			name        string
			header      string
			proof       string
			public      bool
			contextAuth bool
			enforceDPoP bool
			wantCode    connect.Code
		}{
			{name: "missing token", wantCode: connect.CodeUnauthenticated},
			{name: "invalid token", header: "Bearer invalid", wantCode: connect.CodeUnauthenticated},
			{name: "expired token", header: "Bearer " + expired, wantCode: connect.CodeUnauthenticated},
			{name: "denied role", header: "Bearer " + denied, wantCode: connect.CodePermissionDenied},
			{name: "standard role", header: "Bearer " + valid},
			{name: "public route", public: true},
			{name: "context token cannot bypass headers", contextAuth: true, wantCode: connect.CodeUnauthenticated},
			{name: "DPoP required", header: "Bearer " + valid, enforceDPoP: true, wantCode: connect.CodeUnauthenticated},
			{name: "bound token requires proof", header: "DPoP " + boundToken, wantCode: connect.CodeUnauthenticated},
			{name: "valid DPoP", header: "DPoP " + boundToken, proof: proof(http.MethodPost, procedure), enforceDPoP: true},
			{name: "wrong DPoP method", header: "DPoP " + boundToken, proof: proof(http.MethodGet, procedure), wantCode: connect.CodeUnauthenticated},
			{name: "wrong DPoP procedure", header: "DPoP " + boundToken, proof: proof(http.MethodPost, "/other.Service/Method"), wantCode: connect.CodeUnauthenticated},
		} {
			s.Run(streamType.String()+"/"+tc.name, func() {
				a := auth
				a.enforceDPoP = tc.enforceDPoP
				if tc.public {
					a.publicRoutes = append(a.publicRoutes, procedure)
				}
				conn := &fakeStreamingHandlerConn{
					spec:   connect.Spec{Procedure: procedure, StreamType: streamType},
					header: make(http.Header),
				}
				if tc.header != "" {
					conn.header.Set("Authorization", tc.header)
				}
				if tc.proof != "" {
					conn.header.Set("DPoP", tc.proof)
				}
				ctx := s.T().Context()
				if tc.contextAuth {
					ctx = ctxAuth.ContextWithAuthNInfo(ctx, nil, contextToken, "untrusted-context-token")
				}
				called := false
				next := func(ctx context.Context, _ connect.StreamingHandlerConn) error {
					called = true
					if !tc.public {
						s.NotNil(ctxAuth.GetAccessTokenFromContext(ctx, a.logger))
						s.NotEmpty(ctxAuth.GetRawAccessTokenFromContext(ctx, a.logger))
						clientID, clientErr := ctxAuth.GetClientIDFromContext(ctx, true)
						s.Require().NoError(clientErr)
						s.Equal("stream-client", clientID)
						if tc.proof != "" {
							s.NotNil(ctxAuth.GetJWKFromContext(ctx, a.logger))
						}
					}
					return nil
				}
				err := a.ConnectServerInterceptor().WrapStreamingHandler(next)(ctx, conn)
				if tc.wantCode != 0 {
					s.Require().Error(err)
					s.Equal(tc.wantCode, connect.CodeOf(err))
					s.False(called, "rejected streams must not enter the handler")
				} else {
					s.Require().NoError(err)
					s.True(called)
				}
				s.Zero(conn.reads, "authentication must not consume stream messages")
			})
		}
	}
}
