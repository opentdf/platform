package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/creasty/defaults"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/protocol/go/kas"
	internalauthz "github.com/opentdf/platform/service/internal/auth/authz"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestDPoPHTUConfig_NormalizedOrigins(t *testing.T) {
	tests := []struct {
		name    string
		in      []string
		want    []string
		wantErr bool
	}{
		{name: "unset", in: nil, want: nil},
		{name: "https default port and case normalized", in: []string{"HTTPS://Platform.Example.COM:443/"}, want: []string{"https://platform.example.com"}},
		{name: "http non-default port kept", in: []string{"http://localhost:8080"}, want: []string{"http://localhost:8080"}},
		{name: "ipv6 literal", in: []string{"https://[::1]:8443"}, want: []string{"https://[::1]:8443"}},
		{name: "ipv6 literal default port and case normalized", in: []string{"https://[2001:DB8::1]:443"}, want: []string{"https://[2001:db8::1]"}},
		{name: "http default port", in: []string{"http://localhost:80"}, want: []string{"http://localhost"}},
		{name: "whitespace, empty entries and duplicates ignored", in: []string{" https://a.example ", "", "https://a.example:443", "https://b.example"}, want: []string{"https://a.example", "https://b.example"}},
		{name: "missing scheme", in: []string{"platform.example.com"}, wantErr: true},
		{name: "unsupported scheme", in: []string{"wss://platform.example.com"}, wantErr: true},
		{name: "missing host", in: []string{"https://"}, wantErr: true},
		{name: "port without host", in: []string{"https://:443"}, wantErr: true},
		{name: "path", in: []string{"https://platform.example.com/kas"}, wantErr: true},
		{name: "query", in: []string{"https://platform.example.com?x=1"}, wantErr: true},
		{name: "fragment", in: []string{"https://platform.example.com#x"}, wantErr: true},
		{name: "user info", in: []string{"https://user@platform.example.com"}, wantErr: true},
		{name: "invalid port", in: []string{"https://platform.example.com:abc"}, wantErr: true},
		{name: "ipv6 zone identifier", in: []string{"http://[fe80::1%25en0]:8080"}, wantErr: true},
		{name: "host with underscore", in: []string{"http://kas_service:8080"}, want: []string{"http://kas_service:8080"}},
		{name: "wildcard host", in: []string{"https://*.example.com"}, wantErr: true},
		{name: "comma-joined origins", in: []string{"https://a.example,https://b.example"}, wantErr: true},
		{name: "comma-joined hosts", in: []string{"https://a.example,b.example"}, wantErr: true},
		{name: "trailing comma", in: []string{"https://a.example,"}, wantErr: true},
		{name: "semicolon-joined hosts", in: []string{"https://a.example;b.example"}, wantErr: true},
		{name: "space-joined origins", in: []string{"https://a.example https://b.example"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DPoPConfig{HTU: DPoPHTUConfig{Origins: tt.in}}
			got, err := cfg.HTU.normalizedOrigins()
			if tt.wantErr {
				require.Error(t, err)
				require.Error(t, cfg.Validate())
				return
			}
			require.NoError(t, err)
			require.NoError(t, cfg.Validate())
			assert.Equal(t, tt.want, got)
		})
	}
}

// newAuthWithDPoPConfig builds an authenticator against the suite's test IdP
// with the given DPoP settings.
func (s *AuthSuite) newAuthWithDPoPConfig(dpop DPoPConfig) *Authentication {
	return s.newAuthWithDPoPConfigRegistering(dpop, func(_ string, _ any) error { return nil })
}

func (s *AuthSuite) newAuthWithDPoPConfigRegistering(dpop DPoPConfig, wellknownRegistration func(string, any) error) *Authentication {
	policyCfg := internalauthz.PolicyConfig{ClientIDClaim: "cid"}
	s.Require().NoError(defaults.Set(&policyCfg))
	a, err := NewAuthenticator(
		s.T().Context(),
		Config{AuthNConfig: AuthNConfig{
			Issuer:    s.server.URL,
			Audience:  "test",
			DPoPSkew:  time.Hour,
			TokenSkew: time.Minute,
			Policy:    policyCfg,
			DPoP:      dpop,
		}},
		logger.CreateTestLogger(),
		wellknownRegistration,
	)
	s.Require().NoError(err)
	return a
}

// The well-known auth.dpop block advertises the normalized configured origins,
// or an empty list when origins come from the request (DSPX-5635). The value
// must survive structpb conversion, which the well-known service applies.
func (s *AuthSuite) Test_DPoP_HTUOriginsAdvertisedInWellKnown() {
	for _, tc := range []struct {
		name    string
		origins []string
		want    []any
	}{
		{"unset", nil, []any{}},
		{"normalized", []string{" HTTPS://Platform.Example.COM:443 ", "", "http://localhost:8080"}, []any{htuOrigin, "http://localhost:8080"}},
	} {
		s.Run(tc.name, func() {
			registered := map[string]any{}
			s.newAuthWithDPoPConfigRegistering(DPoPConfig{HTU: DPoPHTUConfig{Origins: tc.origins}}, func(namespace string, config any) error {
				registered[namespace] = config
				return nil
			})
			authBlock, ok := registered["auth"].(map[string]any)
			s.Require().True(ok, "auth block registered as a map, got %T", registered["auth"])
			block, ok := authBlock["dpop"].(map[string]any)
			s.Require().True(ok, "auth.dpop block registered as a map, got %T", authBlock["dpop"])
			s.Equal(tc.want, block["htu_origins"])
			_, err := structpb.NewStruct(authBlock)
			s.Require().NoError(err)
		})
	}
}

// dpopBoundCredential is an access token bound to a fresh DPoP key.
type dpopBoundCredential struct {
	key         jwk.Key
	accessToken []byte
}

func (s *AuthSuite) newDPoPBoundCredential() dpopBoundCredential {
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	s.Require().NoError(err)
	key, err := jwk.FromRaw(raw)
	s.Require().NoError(err)
	s.Require().NoError(key.Set(jwk.AlgorithmKey, jwa.RS256))
	thumbprint, err := key.Thumbprint(crypto.SHA256)
	s.Require().NoError(err)

	tok := jwt.New()
	s.Require().NoError(tok.Set(jwt.ExpirationKey, time.Now().Add(time.Hour)))
	s.Require().NoError(tok.Set("iss", s.server.URL))
	s.Require().NoError(tok.Set("aud", "test"))
	s.Require().NoError(tok.Set("cid", "client-htu-origins"))
	s.Require().NoError(tok.Set("cnf", map[string]string{
		"jkt": base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(thumbprint),
	}))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, s.key))
	s.Require().NoError(err)
	return dpopBoundCredential{key: key, accessToken: signed}
}

// proof mints a DPoP proof for htm/htu with a fresh jti.
func (s *AuthSuite) proof(c dpopBoundCredential, htm, htu string) string {
	pub, err := c.key.PublicKey()
	s.Require().NoError(err)
	return makeDPoPToken(s.T(), dpopTestCase{
		key:              pub,
		actualSigningKey: c.key,
		accessToken:      c.accessToken,
		alg:              jwa.RS256,
		typ:              dpopJWTType,
		htm:              htm,
		htu:              htu,
	})
}

var errStopAfterCapture = errors.New("stop after capturing receiver info")

// connectReceiverInfo returns the receiverInfo the Connect interceptor builds
// for a Rewrap request carrying the given Host header.
func (s *AuthSuite) connectReceiverInfo(a *Authentication, host string) receiverInfo {
	var ri receiverInfo
	a._testCheckTokenFunc = func(_ context.Context, _ []string, got receiverInfo, _ []string) (jwt.Token, context.Context, error) {
		ri = got
		return nil, nil, errStopAfterCapture
	}
	defer func() { a._testCheckTokenFunc = nil }()

	req := &authnTestRequest{
		Request:    connect.NewRequest(&kas.RewrapRequest{}),
		procedure:  rewrapProcPath,
		httpMethod: http.MethodPost,
	}
	req.Header().Set("Authorization", "DPoP token")
	req.Header().Set("Host", host)
	next := func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&kas.RewrapResponse{}), nil
	}
	_, err := a.ConnectAuthNInterceptor().WrapUnary(next)(s.T().Context(), req)
	s.Require().Error(err)
	return ri
}

// muxReceiverInfo returns the receiverInfo the HTTP handler builds for req.
func (s *AuthSuite) muxReceiverInfo(a *Authentication, req *http.Request) receiverInfo {
	var ri receiverInfo
	a._testCheckTokenFunc = func(_ context.Context, _ []string, got receiverInfo, _ []string) (jwt.Token, context.Context, error) {
		ri = got
		return nil, nil, errStopAfterCapture
	}
	defer func() { a._testCheckTokenFunc = nil }()

	req.Header.Set("Authorization", "DPoP token")
	a.MuxHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), req)
	return ri
}

func (s *AuthSuite) checkProof(a *Authentication, c dpopBoundCredential, ri receiverInfo, proof string) error {
	_, _, err := a.checkToken(s.T().Context(), []string{"DPoP " + string(c.accessToken)}, ri, []string{proof})
	return err
}

const (
	htuOrigin      = "https://platform.example.com"
	rewrapProcPath = "/kas.AccessService/Rewrap"
)

// With htu origins configured, the Connect interceptor builds the expected
// htu from configuration: a proof for the public URL is accepted whatever Host
// the request arrives with (direct, or rewritten by a proxy), and a proof for
// any other origin is rejected even when the Host header names that origin.
func (s *AuthSuite) Test_ConnectAuthN_HTUOrigins() {
	for _, strict := range []bool{true, false} {
		a := s.newAuthWithDPoPConfig(DPoPConfig{Enforce: true, HTU: DPoPHTUConfig{Strict: strict, Origins: []string{htuOrigin}}})
		c := s.newDPoPBoundCredential()

		for _, tc := range []struct {
			name    string
			host    string
			htu     string
			wantErr bool
		}{
			{"direct", "platform.example.com", htuOrigin + rewrapProcPath, false},
			{"behind proxy with rewritten host", "platform.internal:8080", htuOrigin + rewrapProcPath, false},
			{"proof for other origin, host names that origin", "other.example.com", "https://other.example.com" + rewrapProcPath, true},
			{"proof for other origin, host is public origin", "platform.example.com", "https://other.example.com" + rewrapProcPath, true},
			{"proof for public host over http", "platform.example.com", "http://platform.example.com" + rewrapProcPath, true},
			{"path-only proof", "platform.internal:8080", rewrapProcPath, strict},
		} {
			s.Run(fmt.Sprintf("strict=%t/%s", strict, tc.name), func() {
				ri := s.connectReceiverInfo(a, tc.host)
				s.Equal([]string{htuOrigin + rewrapProcPath}, ri.u)
				err := s.checkProof(a, c, ri, s.proof(c, http.MethodPost, tc.htu))
				if tc.wantErr {
					s.Require().Error(err)
					var proofErr *DPoPProofError
					s.Require().ErrorAs(err, &proofErr)
					s.Contains(err.Error(), "htu")
					return
				}
				s.Require().NoError(err)
			})
		}
	}
}

// With htu origins configured, the HTTP handler ignores the request's Host and
// TLS state when building the expected htu.
func (s *AuthSuite) Test_MuxHandler_HTUOrigins() {
	const path = "/attributes/example/value"

	direct := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, htuOrigin+path, nil)
		r.TLS = &tls.ConnectionState{}
		return r
	}
	proxied := func() *http.Request {
		// TLS terminated upstream; plain HTTP to an internal host name.
		return httptest.NewRequest(http.MethodGet, "http://platform.internal:8080"+path, nil)
	}
	withOrigin := func(origin string) func() *http.Request {
		return func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "https://other.example.com"+path, nil)
			r.TLS = &tls.ConnectionState{}
			r.Header.Set("Origin", origin)
			return r
		}
	}

	for _, strict := range []bool{true, false} {
		a := s.newAuthWithDPoPConfig(DPoPConfig{
			Enforce: true,
			HTU:     DPoPHTUConfig{Strict: strict, Origins: []string{htuOrigin, "http://localhost:8080"}},
		})
		c := s.newDPoPBoundCredential()

		for _, tc := range []struct {
			name    string
			req     func() *http.Request
			htu     string
			wantErr bool
		}{
			{"direct", direct, htuOrigin + path, false},
			{"behind proxy", proxied, htuOrigin + path, false},
			{"second configured origin", proxied, "http://localhost:8080" + path, false},
			{"browser origin header does not affect expected htu", withOrigin("https://app.example.com"), htuOrigin + path, false},
			{"proof for other origin, host names that origin", withOrigin(""), "https://other.example.com" + path, true},
			{"proof for other origin, origin header names that origin", withOrigin("https://other.example.com"), "https://other.example.com" + path, true},
			{"proof for public origin, other path", direct, htuOrigin + "/attributes/other", true},
			{"proof for public host over http, request over tls", direct, "http://platform.example.com" + path, true},
			{"proof for request host, request without tls", proxied, "http://platform.internal:8080" + path, true},
			{"proof for request host over https, request without tls", proxied, "https://platform.internal:8080" + path, true},
			{"path-only proof", proxied, path, strict},
		} {
			s.Run(fmt.Sprintf("strict=%t/%s", strict, tc.name), func() {
				ri := s.muxReceiverInfo(a, tc.req())
				s.ElementsMatch([]string{htuOrigin + path, "http://localhost:8080" + path}, ri.u)
				err := s.checkProof(a, c, ri, s.proof(c, http.MethodGet, tc.htu))
				if tc.wantErr {
					s.Require().Error(err)
					var proofErr *DPoPProofError
					s.Require().ErrorAs(err, &proofErr)
					s.Contains(err.Error(), "htu")
					return
				}
				s.Require().NoError(err)
			})
		}
	}
}

// NewAuthenticator must store the normalized origins: matching a raw padded
// origin on the HTTP route would fall back to the request URL and so trust
// the request Host again.
func (s *AuthSuite) Test_DPoP_HTUOriginsAreNormalized() {
	a := s.newAuthWithDPoPConfig(DPoPConfig{
		Enforce: true,
		HTU:     DPoPHTUConfig{Strict: true, Origins: []string{" HTTPS://Platform.Example.COM:443 ", ""}},
	})
	s.Equal([]string{htuOrigin}, a.dpopHTUOrigins)
	c := s.newDPoPBoundCredential()
	const path = "/attributes/example/value"

	ri := s.connectReceiverInfo(a, "other.example.com")
	s.Equal([]string{htuOrigin + rewrapProcPath}, ri.u)
	s.Require().NoError(s.checkProof(a, c, ri, s.proof(c, http.MethodPost, htuOrigin+rewrapProcPath)))
	s.Require().Error(s.checkProof(a, c, ri, s.proof(c, http.MethodPost, "https://other.example.com"+rewrapProcPath)))

	req := httptest.NewRequest(http.MethodGet, "https://other.example.com"+path, nil)
	req.TLS = &tls.ConnectionState{}
	ri = s.muxReceiverInfo(a, req)
	s.Equal([]string{htuOrigin + path}, ri.u)
	s.Require().NoError(s.checkProof(a, c, ri, s.proof(c, http.MethodGet, htuOrigin+path)))
	s.Require().Error(s.checkProof(a, c, ri, s.proof(c, http.MethodGet, "https://other.example.com"+path)))
}

// In-process reauthorization matches against the in-process Host, not the
// configured public origins; applying them would reject every in-process
// Rewrap reauth.
func (s *AuthSuite) Test_IPCReauth_IgnoresHTUOrigins() {
	a := s.newAuthWithDPoPConfig(DPoPConfig{Enforce: true, HTU: DPoPHTUConfig{Strict: true, Origins: []string{htuOrigin}}})
	var ri receiverInfo
	a._testCheckTokenFunc = func(_ context.Context, _ []string, got receiverInfo, _ []string) (jwt.Token, context.Context, error) {
		ri = got
		return nil, nil, errStopAfterCapture
	}

	header := http.Header{}
	header.Set("Authorization", "DPoP token")
	header.Set("Host", "ipc.local")
	_, err := a.ipcReauthCheck(s.T().Context(), rewrapProcPath, header)
	s.Require().Error(err)
	s.Equal([]string{"http://ipc.local" + rewrapProcPath, "https://ipc.local" + rewrapProcPath}, ri.u)
}

// Without htu origins, the expected htu continues to come from the request so
// existing deployments keep accepting proofs for the URL they are reached at.
func (s *AuthSuite) Test_DPoP_NoHTUOriginsUsesRequestOrigin() {
	a := s.newAuthWithDPoPConfig(DPoPConfig{Enforce: true})
	c := s.newDPoPBoundCredential()

	ri := s.connectReceiverInfo(a, "platform.example.com")
	s.Equal([]string{"http://platform.example.com" + rewrapProcPath, htuOrigin + rewrapProcPath}, ri.u)
	s.Require().NoError(s.checkProof(a, c, ri, s.proof(c, http.MethodPost, htuOrigin+rewrapProcPath)))

	req := httptest.NewRequest(http.MethodGet, htuOrigin+"/attributes/example/value", nil)
	req.TLS = &tls.ConnectionState{}
	ri = s.muxReceiverInfo(a, req)
	s.Equal([]string{htuOrigin + "/attributes/example/value"}, ri.u)
	s.Require().NoError(s.checkProof(a, c, ri, s.proof(c, http.MethodGet, htuOrigin+"/attributes/example/value")))
}

func (s *AuthSuite) Test_NewAuthenticator_RejectsInvalidHTUOrigins() {
	_, err := NewAuthenticator(
		s.T().Context(),
		Config{AuthNConfig: AuthNConfig{
			Issuer:   s.server.URL,
			Audience: "test",
			DPoP:     DPoPConfig{HTU: DPoPHTUConfig{Origins: []string{"https://platform.example.com/kas"}}},
		}},
		logger.CreateTestLogger(),
		func(_ string, _ any) error { return nil },
	)
	s.Require().ErrorContains(err, "server.auth.dpop.htu.origins")
}

func TestDPoPConfig_StrictHTURequiresOrigins(t *testing.T) {
	tests := []struct {
		name       string
		cfg        DPoPConfig
		wantStrict bool
		wantErr    bool
	}{
		{name: "strict without origins", cfg: DPoPConfig{HTU: DPoPHTUConfig{Strict: true}}, wantStrict: true, wantErr: true},
		{name: "strict with only empty entries", cfg: DPoPConfig{HTU: DPoPHTUConfig{Strict: true, Origins: []string{"", " "}}}, wantStrict: true, wantErr: true},
		{name: "strict with origin", cfg: DPoPConfig{HTU: DPoPHTUConfig{Strict: true, Origins: []string{htuOrigin}}}, wantStrict: true},
		{name: "deprecated strict_htu without origins", cfg: DPoPConfig{StrictHTU: true}, wantStrict: true},
		{name: "deprecated strict_htu with origin", cfg: DPoPConfig{StrictHTU: true, HTU: DPoPHTUConfig{Origins: []string{htuOrigin}}}, wantStrict: true},
		{name: "loose without origins", cfg: DPoPConfig{}},
		{name: "loose with origin", cfg: DPoPConfig{HTU: DPoPHTUConfig{Origins: []string{htuOrigin}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wantStrict, tt.cfg.strictHTU())
			err := tt.cfg.Validate()
			if !tt.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "server.auth.dpop.htu.origins")
			assert.Contains(t, err.Error(), "server.auth.dpop.htu.strict")
			assert.Contains(t, err.Error(), "OPENTDF_SERVER_AUTH_DPOP_HTU_ORIGINS")
		})
	}
}

func (s *AuthSuite) Test_NewAuthenticator_StrictHTUWithoutOriginsFails() {
	_, err := NewAuthenticator(
		s.T().Context(),
		Config{AuthNConfig: AuthNConfig{
			Issuer:   s.server.URL,
			Audience: "test",
			DPoP:     DPoPConfig{Enforce: true, HTU: DPoPHTUConfig{Strict: true}},
		}},
		logger.CreateTestLogger(),
		func(_ string, _ any) error { return nil },
	)
	s.Require().ErrorContains(err, "server.auth.dpop.htu.origins must be set")
}

// The deprecated strict_htu keeps its original behavior: it starts without
// htu origins, rejects path-only htu values, and, on Connect routes, matches
// the request's Host.
func (s *AuthSuite) Test_DPoP_DeprecatedStrictHTUWithoutOrigins() {
	a := s.newAuthWithDPoPConfig(DPoPConfig{Enforce: true, StrictHTU: true})
	c := s.newDPoPBoundCredential()

	ri := s.connectReceiverInfo(a, "platform.example.com")
	s.Require().NoError(s.checkProof(a, c, ri, s.proof(c, http.MethodPost, htuOrigin+rewrapProcPath)))
	s.Require().ErrorContains(s.checkProof(a, c, ri, s.proof(c, http.MethodPost, rewrapProcPath)), "htu")
	s.Require().ErrorContains(s.checkProof(a, c, ri, s.proof(c, http.MethodPost, "https://other.example.com"+rewrapProcPath)), "htu")
}

func TestDPoPOrigins(t *testing.T) {
	a := Authentication{}
	assert.Equal(t, []string{"https://req.example"}, a.dpopOrigins("https://req.example"))
	a.dpopHTUOrigins = []string{htuOrigin}
	assert.Equal(t, []string{htuOrigin}, a.dpopOrigins("https://req.example"))
}
