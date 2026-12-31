package sdk

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// testPathPrefix is the path under which test KAS servers are mounted.
const testPathPrefix = "/gateway"

type stubKASResolver struct {
	mu      sync.Mutex
	calls   []KASIdentity
	resolve func(ctx context.Context, id KASIdentity) ([]KASLocation, error)
}

func (r *stubKASResolver) Resolve(ctx context.Context, id KASIdentity) ([]KASLocation, error) {
	r.mu.Lock()
	r.calls = append(r.calls, id)
	r.mu.Unlock()
	return r.resolve(ctx, id)
}

func (r *stubKASResolver) recordedCalls() []KASIdentity {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]KASIdentity, len(r.calls))
	copy(out, r.calls)
	return out
}

type prefixTestKAS struct {
	kasconnect.UnimplementedAccessServiceHandler
	privatePEM string
	publicPEM  string
	kid        string
	// rewrapErr, when set, is returned from every Rewrap call.
	rewrapErr error

	mu    sync.Mutex
	paths []string
}

func newPrefixTestKAS(t *testing.T, kid string) *prefixTestKAS {
	t.Helper()
	pair, err := ocrypto.NewRSAKeyPair(DefaultRSAKeySize)
	require.NoError(t, err)
	pubPEM, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	privPEM, err := pair.PrivateKeyInPemFormat()
	require.NoError(t, err)
	return &prefixTestKAS{
		privatePEM: privPEM,
		publicPEM:  pubPEM,
		kid:        kid,
	}
}

func (k *prefixTestKAS) PublicKey(_ context.Context, _ *connect.Request[kaspb.PublicKeyRequest]) (*connect.Response[kaspb.PublicKeyResponse], error) {
	return connect.NewResponse(&kaspb.PublicKeyResponse{
		PublicKey: k.publicPEM,
		Kid:       k.kid,
	}), nil
}

func (k *prefixTestKAS) Rewrap(_ context.Context, in *connect.Request[kaspb.RewrapRequest]) (*connect.Response[kaspb.RewrapResponse], error) {
	if k.rewrapErr != nil {
		return nil, k.rewrapErr
	}
	tok, err := jwt.ParseInsecure([]byte(in.Msg.GetSignedRequestToken()))
	if err != nil {
		return nil, fmt.Errorf("parse jwt: %w", err)
	}
	rawBody, ok := tok.Get("requestBody")
	if !ok {
		return nil, errors.New("requestBody missing from token")
	}
	bodyStr, ok := rawBody.(string)
	if !ok {
		return nil, errors.New("requestBody not a string")
	}
	var body kaspb.UnsignedRewrapRequest
	if unmarshalErr := protojson.Unmarshal([]byte(bodyStr), &body); unmarshalErr != nil {
		return nil, fmt.Errorf("unmarshal request body: %w", unmarshalErr)
	}

	dec, err := ocrypto.FromPrivatePEM(k.privatePEM)
	if err != nil {
		return nil, fmt.Errorf("kas priv: %w", err)
	}
	enc, err := ocrypto.FromPublicPEM(body.GetClientPublicKey())
	if err != nil {
		return nil, fmt.Errorf("client pub: %w", err)
	}

	resp := &kaspb.RewrapResponse{}
	for _, req := range body.GetRequests() {
		policyResult := &kaspb.PolicyRewrapResult{PolicyId: req.GetPolicy().GetId()}
		for _, kaoReq := range req.GetKeyAccessObjects() {
			kao := kaoReq.GetKeyAccessObject()
			share, decErr := dec.Decrypt(kao.GetWrappedKey())
			if decErr != nil {
				return nil, fmt.Errorf("unwrap: %w", decErr)
			}
			wrapped, encErr := enc.Encrypt(share)
			if encErr != nil {
				return nil, fmt.Errorf("rewrap: %w", encErr)
			}
			policyResult.Results = append(policyResult.Results, &kaspb.KeyAccessRewrapResult{
				Result:            &kaspb.KeyAccessRewrapResult_KasWrappedKey{KasWrappedKey: wrapped},
				Status:            statusPermit,
				KeyAccessObjectId: kaoReq.GetKeyAccessObjectId(),
			})
		}
		resp.Responses = append(resp.Responses, policyResult)
	}
	return connect.NewResponse(resp), nil
}

func (k *prefixTestKAS) recordPath(path string) {
	k.mu.Lock()
	k.paths = append(k.paths, path)
	k.mu.Unlock()
}

func (k *prefixTestKAS) recordedPaths() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]string, len(k.paths))
	copy(out, k.paths)
	return out
}

// mountPrefixKASServer starts an httptest.Server that serves KAS ConnectRPC
// ONLY under prefix (for example "/gateway") when prefix is non-empty, or at
// root when prefix is empty. Requests to any other path return 404.
func mountPrefixKASServer(t *testing.T, kasSvc *prefixTestKAS, prefix string) *httptest.Server {
	t.Helper()
	kasPath, kasHandler := kasconnect.NewAccessServiceHandler(kasSvc)
	innerMux := http.NewServeMux()
	innerMux.Handle(kasPath, kasHandler)

	rootMux := http.NewServeMux()
	if prefix == "" {
		rootMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			kasSvc.recordPath(r.URL.Path)
			innerMux.ServeHTTP(w, r)
		})
	} else {
		stripped := http.StripPrefix(prefix, innerMux)
		rootMux.HandleFunc(prefix+"/", func(w http.ResponseWriter, r *http.Request) {
			kasSvc.recordPath(r.URL.Path)
			stripped.ServeHTTP(w, r)
		})
	}

	srv := httptest.NewServer(rootMux)
	t.Cleanup(srv.Close)
	return srv
}

func newTestSDKForResolver(t *testing.T, platformURL string, extra ...Option) *SDK {
	t.Helper()
	ats := getTokenSource(t)
	opts := append([]Option{
		WithPlatformConfiguration(PlatformConfiguration{
			"platform_endpoint": platformURL,
		}),
		withCustomAccessTokenSource(&ats),
		WithInsecurePlaintextConn(),
	}, extra...)
	client, err := New(platformURL, opts...)
	require.NoError(t, err)
	return client
}

func encryptTestTDF(t *testing.T, client *SDK, kasInfo KASInfo, plaintext []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	_, err := client.CreateTDFContext(
		t.Context(),
		&buf,
		bytes.NewReader(plaintext),
		WithAutoconfigure(false),
		WithKasInformation(kasInfo),
	)
	require.NoError(t, err)
	return buf.Bytes()
}

func TestParseBaseURL_PathPrefixPreservation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		input       string
		expected    string
		expectError bool
	}{
		{
			name:     "root URL without port or slash",
			input:    "https://kas.example",
			expected: "https://kas.example",
		},
		{
			name:     "root URL with port and trailing slash",
			input:    "https://kas.example:8080/",
			expected: "https://kas.example:8080",
		},
		{
			name:     "root URL with port and multiple trailing slashes",
			input:    "https://kas.example:8080///",
			expected: "https://kas.example:8080",
		},
		{
			name:     "root URL with port and /kas",
			input:    "https://kas.example:8080/kas",
			expected: "https://kas.example:8080",
		},
		{
			name:     "root URL with port and /kas/",
			input:    "https://kas.example:8080/kas/",
			expected: "https://kas.example:8080",
		},
		{
			name:     "root URL without port and /kas",
			input:    "https://kas.example/kas",
			expected: "https://kas.example",
		},
		{
			name:     "single path prefix with /kas",
			input:    "https://gw.example/gateway/kas",
			expected: "https://gw.example/gateway",
		},
		{
			name:     "single path prefix with /kas/",
			input:    "https://gw.example/gateway/kas/",
			expected: "https://gw.example/gateway",
		},
		{
			name:     "single path prefix without /kas",
			input:    "https://gw.example/gateway",
			expected: "https://gw.example/gateway",
		},
		{
			name:     "single path prefix with trailing slash",
			input:    "https://gw.example/gateway/",
			expected: "https://gw.example/gateway",
		},
		{
			name:     "multi-segment path prefix with /kas",
			input:    "https://gw.example/prefix/v1/kas",
			expected: "https://gw.example/prefix/v1",
		},
		{
			name:     "multi-segment path prefix with port and /kas/",
			input:    "https://gw.example:8443/prefix/v1/kas/",
			expected: "https://gw.example:8443/prefix/v1",
		},
		{
			name:     "multi-segment path prefix without /kas",
			input:    "https://gw.example/prefix/v1",
			expected: "https://gw.example/prefix/v1",
		},
		{
			name:     "non-kas segment ending in kas is preserved",
			input:    "https://gw.example/mykas",
			expected: "https://gw.example/mykas",
		},
		{
			name:     "kas-prefixed segment is preserved",
			input:    "https://gw.example/kas-east",
			expected: "https://gw.example/kas-east",
		},
		{
			name:     "path after /kas is preserved",
			input:    "https://gw.example/kas/v2",
			expected: "https://gw.example/kas/v2",
		},
		{
			name:     "query and fragment stripped while prefix preserved",
			input:    "https://gw.example/gateway/kas?foo=bar#frag",
			expected: "https://gw.example/gateway",
		},
		{
			name:     "IPv6 with port and path prefix",
			input:    "http://[::1]:8080/gateway/kas",
			expected: "http://[::1]:8080/gateway",
		},
		{
			name:     "IPv6 without port and /kas",
			input:    "http://[::1]/kas",
			expected: "http://[::1]",
		},
		{
			name:        "empty URL",
			input:       "",
			expectError: true,
		},
		{
			name:        "missing scheme",
			input:       "gw.example/gateway/kas",
			expectError: true,
		},
		{
			name:        "missing host",
			input:       "https:///gateway/kas",
			expectError: true,
		},
		{
			name:        "host with only port",
			input:       "http://:8080/kas",
			expectError: true,
		},
		{
			name:        "malformed scheme",
			input:       "://example.com",
			expectError: true,
		},
		{
			name:        "space in host",
			input:       "https://exa mple.com/gateway",
			expectError: true,
		},
		{
			name:        "non-numeric port",
			input:       "https://example.com:notaport/kas",
			expectError: true,
		},
		{
			name:     "IPv6 zone ID stays escaped",
			input:    "http://[fe80::1%25en0]:8080/gateway/kas",
			expected: "http://[fe80::1%25en0]:8080/gateway",
		},
		{
			name:     "userinfo is dropped",
			input:    "https://user:pass@gw.example/gateway/kas",
			expected: "https://gw.example/gateway",
		},
		{
			name:        "dot-dot segment",
			input:       "https://gw.example/gateway/../admin",
			expectError: true,
		},
		{
			name:        "dot-dot segment before kas suffix",
			input:       "https://gw.example/tenantA/../tenantB/kas",
			expectError: true,
		},
		{
			name:        "dot segment",
			input:       "https://gw.example/./gateway",
			expectError: true,
		},
		{
			name:        "empty interior segment",
			input:       "https://gw.example/gateway//kas",
			expectError: true,
		},
		{
			name:        "percent-encoded slash",
			input:       "https://gw.example/gateway%2Fadmin/kas",
			expectError: true,
		},
		{
			name:        "percent-encoded dot-dot",
			input:       "https://gw.example/gateway/%2e%2e/admin",
			expectError: true,
		},
		{
			name:        "percent-encoded backslash",
			input:       "https://gw.example/gateway%5C..%5Cadmin",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := kasBaseURL(tt.input, true)
			if tt.expectError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestParseBaseURL_DefaultDropsPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    string
		expected string
	}{
		{"https://kas.example", "https://kas.example"},
		{"https://kas.example:8080/kas", "https://kas.example:8080"},
		{"https://gw.example/gateway/kas", "https://gw.example"},
		{"https://example.com/kas-ns-inactive-key-test", "https://example.com"},
		{"https://gw.example/api/kas", "https://gw.example"},
		// Paths are not interpreted by default, so dot segments are ignored rather than rejected.
		{"https://gw.example/gateway/../admin", "https://gw.example"},
		{"http://[::1]/kas", "http://[::1]"},
		{"http://[fe80::1%25en0]/kas", "http://[fe80::1%25en0]"},
		{"http://[fe80::1%25en0]:8080/kas", "http://[fe80::1%25en0]:8080"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Parallel()
			got, err := parseBaseURL(tt.input)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestAllowList_PathAware(t *testing.T) {
	t.Parallel()

	allowList, err := newAllowList([]string{
		"https://gw.example/tenantA/kas",
		"https://kas.example",
		"https://legacy.example/kas",
	})
	require.NoError(t, err)

	tests := []struct {
		url       string
		hostOnly  bool
		pathAware bool
	}{
		{"https://gw.example/tenantA/kas", true, true},
		{"https://gw.example/tenantA", true, true},
		{"https://gw.example:443/tenantA/kas/", true, true},
		{"https://gw.example/tenantB/kas", true, false},
		{"https://gw.example/tenantA/sub/kas", true, false},
		{"https://gw.example/tenantA/../admin", true, false},
		{"https://gw.example/tenantA/%2e%2e/admin", true, false},
		{"https://gw.example/kas", true, false},
		{"https://gw.example", true, false},
		{"https://kas.example/anything/kas", true, true},
		{"https://kas.example/anything/../kas", true, false},
		{"https://legacy.example/other", true, true},
		{"https://other.example/tenantA/kas", false, false},
		{"http://gw.example/tenantA/kas", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.hostOnly, allowList.IsAllowed(tt.url), "host-only")
			assert.Equal(t, tt.hostOnly, allowList.allows(tt.url, false), "allows(pathAware=false)")
			assert.Equal(t, tt.pathAware, allowList.allows(tt.url, true), "allows(pathAware=true)")
		})
	}

	t.Run("host-wide entry wins over path entry", func(t *testing.T) {
		t.Parallel()
		al, err := newAllowList([]string{"https://gw.example/tenantA/kas", "https://gw.example"})
		require.NoError(t, err)
		assert.True(t, al.allows("https://gw.example/tenantB/kas", true))

		al, err = newAllowList([]string{"https://gw.example", "https://gw.example/tenantA/kas"})
		require.NoError(t, err)
		assert.True(t, al.allows("https://gw.example/tenantB/kas", true))
	})
}

func TestPathPrefixEndToEnd_DefaultIgnoresPrefix(t *testing.T) {
	// Without WithKASPathPrefixPreservation the SDK keeps dialing host root, so
	// a KAS that is only reachable under a prefix is not found.
	kasSvc := newPrefixTestKAS(t, "prefix-kid")
	srv := mountPrefixKASServer(t, kasSvc, testPathPrefix)
	client := newTestSDKForResolver(t, srv.URL)

	var buf bytes.Buffer
	_, err := client.CreateTDFContext(
		t.Context(),
		&buf,
		bytes.NewReader([]byte("x")),
		WithAutoconfigure(false),
		WithKasInformation(KASInfo{URL: srv.URL + testPathPrefix + "/kas"}),
	)
	require.Error(t, err)
	assert.Empty(t, kasSvc.recordedPaths(), "the prefixed KAS must not be reached without the option")
}

func TestPathPrefixEndToEnd_CreateAndDecrypt(t *testing.T) {
	for _, suffix := range []string{testPathPrefix + "/kas", testPathPrefix} {
		t.Run("kas_url_"+suffix, func(t *testing.T) {
			kasSvc := newPrefixTestKAS(t, "prefix-kid")
			srv := mountPrefixKASServer(t, kasSvc, testPathPrefix)
			client := newTestSDKForResolver(t, srv.URL, WithKASPathPrefixPreservation())

			kasURL := srv.URL + suffix
			plaintext := []byte("path-prefix-end-to-end-secret")

			// CreateTDF with empty PublicKey triggers getPublicKey -> kasBaseURL -> /gateway/kas.AccessService/PublicKey.
			tdfBytes := encryptTestTDF(t, client, KASInfo{URL: kasURL}, plaintext)

			// LoadTDF + Read triggers Rewrap -> kasBaseURL -> /gateway/kas.AccessService/Rewrap.
			reader, err := client.LoadTDF(
				bytes.NewReader(tdfBytes),
				WithKasAllowlist([]string{kasURL}),
			)
			require.NoError(t, err)
			require.NoError(t, reader.Init(t.Context()))

			got, err := io.ReadAll(reader)
			require.NoError(t, err)
			assert.Equal(t, plaintext, got)

			paths := kasSvc.recordedPaths()
			assert.Contains(t, paths, testPathPrefix+kasconnect.AccessServicePublicKeyProcedure)
			assert.Contains(t, paths, testPathPrefix+kasconnect.AccessServiceRewrapProcedure)
		})
	}
}

func TestKASResolver_FailoverAndPathPrefix(t *testing.T) {
	// Candidate 1: unreachable endpoint (closed listener).
	deadSrv := httptest.NewServer(http.NewServeMux())
	deadURL := deadSrv.URL
	deadSrv.Close()

	// Candidate 2: returns HTTP 503.
	var unhealthyHits atomic.Int32
	unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		unhealthyHits.Add(1)
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(unhealthySrv.Close)

	// Candidate 3: healthy KAS mounted strictly under /gateway.
	liveKAS := newPrefixTestKAS(t, "resolver-kid-1")
	liveSrv := mountPrefixKASServer(t, liveKAS, testPathPrefix)

	const logicalKASURI = "https://logical-kas.example/gateway/kas"
	client := newTestSDKForResolver(t, liveSrv.URL)
	plaintext := []byte("resolved-via-failover-to-prefixed-kas")

	tdfBytes := encryptTestTDF(t, client, KASInfo{
		URL:       logicalKASURI,
		PublicKey: liveKAS.publicPEM,
		KID:       liveKAS.kid,
		Algorithm: "rsa:2048",
	}, plaintext)

	resolver := &stubKASResolver{
		resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
			return []KASLocation{
				{BaseURL: deadURL + testPathPrefix + "/kas"},
				{BaseURL: unhealthySrv.URL + testPathPrefix},
				{BaseURL: liveSrv.URL + testPathPrefix + "/kas"},
			}, nil
		},
	}

	reader, err := client.LoadTDF(
		bytes.NewReader(tdfBytes),
		WithKasAllowlist([]string{logicalKASURI}),
		WithKASResolver(resolver),
	)
	require.NoError(t, err)
	require.NoError(t, reader.Init(t.Context()))

	got, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)

	calls := resolver.recordedCalls()
	require.Len(t, calls, 1)
	assert.Equal(t, KASIdentity{
		URI: logicalKASURI,
		KID: "resolver-kid-1",
	}, calls[0])
	assert.Equal(t, int32(1), unhealthyHits.Load(), "candidate 2 should have been tried before candidate 3")
	assert.Contains(t, liveKAS.recordedPaths(), testPathPrefix+kasconnect.AccessServiceRewrapProcedure)
}

func TestKASResolver_AllowlistEnforcedBeforeResolve(t *testing.T) {
	liveKAS := newPrefixTestKAS(t, "allowlist-kid")
	liveSrv := mountPrefixKASServer(t, liveKAS, testPathPrefix)

	const disallowedLogicalURI = "https://untrusted-kas.example/gateway/kas"
	client := newTestSDKForResolver(t, liveSrv.URL)
	tdfBytes := encryptTestTDF(t, client, KASInfo{
		URL:       disallowedLogicalURI,
		PublicKey: liveKAS.publicPEM,
		KID:       liveKAS.kid,
		Algorithm: "rsa:2048",
	}, []byte("must-not-resolve-disallowed-kas"))

	resolver := &stubKASResolver{
		resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
			return []KASLocation{{BaseURL: liveSrv.URL + testPathPrefix}}, nil
		},
	}

	t.Run("LoadTDF", func(t *testing.T) {
		reader, err := client.LoadTDF(
			bytes.NewReader(tdfBytes),
			WithKasAllowlist([]string{"https://trusted-kas.example"}),
			WithKASResolver(resolver),
		)
		require.NoError(t, err)

		err = reader.Init(t.Context())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "KasAllowlist")
		assert.Empty(t, resolver.recordedCalls(), "KASResolver.Resolve must not be called when logical URI fails allowlist")
		assert.Empty(t, liveKAS.recordedPaths(), "resolved KAS must never be dialed when allowlist rejects logical URI")
	})

	t.Run("BulkDecrypt", func(t *testing.T) {
		var out bytes.Buffer
		bulkItem := &BulkTDF{
			Reader: bytes.NewReader(tdfBytes),
			Writer: &out,
		}
		err := client.BulkDecrypt(
			t.Context(),
			WithTDFType(Standard),
			WithTDFs(bulkItem),
			WithBulkKasAllowlist([]string{"https://trusted-kas.example"}),
			WithTDF3DecryptOptions(
				WithKasAllowlist([]string{"https://trusted-kas.example"}),
				WithKASResolver(resolver),
			),
		)
		require.Error(t, err)
		assert.Empty(t, resolver.recordedCalls(), "BulkDecrypt must enforce allowlist before invoking KASResolver")
		assert.Empty(t, liveKAS.recordedPaths())
	})
}

func TestKASResolver_FailClosed(t *testing.T) {
	liveKAS := newPrefixTestKAS(t, "failclosed-kid")
	liveSrv := mountPrefixKASServer(t, liveKAS, testPathPrefix)

	const logicalKASURI = "https://logical-kas.example/gateway/kas"
	client := newTestSDKForResolver(t, liveSrv.URL)
	tdfBytes := encryptTestTDF(t, client, KASInfo{
		URL:       logicalKASURI,
		PublicKey: liveKAS.publicPEM,
		KID:       liveKAS.kid,
		Algorithm: "rsa:2048",
	}, []byte("fail-closed-payload"))

	t.Run("empty locations", func(t *testing.T) {
		resolver := &stubKASResolver{
			resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
				return nil, nil
			},
		}
		reader, err := client.LoadTDF(
			bytes.NewReader(tdfBytes),
			WithKasAllowlist([]string{logicalKASURI}),
			WithKASResolver(resolver),
		)
		require.NoError(t, err)
		err = reader.Init(t.Context())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no locations")
		assert.Len(t, resolver.recordedCalls(), 1)
	})

	t.Run("resolver returns error", func(t *testing.T) {
		errResolver := errors.New("resolver backend unavailable")
		resolver := &stubKASResolver{
			resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
				return nil, errResolver
			},
		}
		reader, err := client.LoadTDF(
			bytes.NewReader(tdfBytes),
			WithKasAllowlist([]string{logicalKASURI}),
			WithKASResolver(resolver),
		)
		require.NoError(t, err)
		err = reader.Init(t.Context())
		require.ErrorIs(t, err, errResolver)
		assert.Len(t, resolver.recordedCalls(), 1)
	})

	t.Run("all candidates fail", func(t *testing.T) {
		deadSrv := httptest.NewServer(http.NewServeMux())
		deadURL := deadSrv.URL
		deadSrv.Close()

		failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "bad gateway", http.StatusBadGateway)
		}))
		t.Cleanup(failingSrv.Close)

		resolver := &stubKASResolver{
			resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
				return []KASLocation{
					{BaseURL: "not-a-valid-url"},
					{BaseURL: deadURL + testPathPrefix},
					{BaseURL: failingSrv.URL + testPathPrefix + "/kas"},
				}, nil
			},
		}
		reader, err := client.LoadTDF(
			bytes.NewReader(tdfBytes),
			WithKasAllowlist([]string{logicalKASURI}),
			WithKASResolver(resolver),
		)
		require.NoError(t, err)
		err = reader.Init(t.Context())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "all resolved KAS locations failed")
	})

	t.Run("context canceled stops dialing", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		resolver := &stubKASResolver{
			resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
				return []KASLocation{
					{BaseURL: liveSrv.URL + testPathPrefix},
				}, nil
			},
		}
		reader, err := client.LoadTDF(
			bytes.NewReader(tdfBytes),
			WithKasAllowlist([]string{logicalKASURI}),
			WithKASResolver(resolver),
		)
		require.NoError(t, err)
		err = reader.Init(ctx)
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, liveKAS.recordedPaths())
	})
}

func TestKASResolver_NilDefaultUnchanged(t *testing.T) {
	rootKAS := newPrefixTestKAS(t, "root-kid")
	rootSrv := mountPrefixKASServer(t, rootKAS, "")
	client := newTestSDKForResolver(t, rootSrv.URL)
	plaintext := []byte("default-nil-resolver-payload")

	// Root-path KAS URL with trailing /kas works directly with nil resolver.
	kasURL := rootSrv.URL + "/kas"
	tdfBytes := encryptTestTDF(t, client, KASInfo{URL: kasURL}, plaintext)

	for _, tc := range []struct {
		name string
		opts []TDFReaderOption
	}{
		{
			name: "omitted WithKASResolver",
			opts: []TDFReaderOption{WithKasAllowlist([]string{kasURL})},
		},
		{
			name: "explicit nil WithKASResolver",
			opts: []TDFReaderOption{WithKasAllowlist([]string{kasURL}), WithKASResolver(nil)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, err := client.LoadTDF(bytes.NewReader(tdfBytes), tc.opts...)
			require.NoError(t, err)
			require.NoError(t, reader.Init(t.Context()))

			got, err := io.ReadAll(reader)
			require.NoError(t, err)
			assert.Equal(t, plaintext, got)
		})
	}
}

func TestPathPrefix_AllowlistIsPathAware(t *testing.T) {
	tenantA := newPrefixTestKAS(t, "tenant-a-kid")
	srv := mountPrefixKASServer(t, tenantA, "/tenantA")
	client := newTestSDKForResolver(t, srv.URL, WithKASPathPrefixPreservation())

	allowed := srv.URL + "/tenantA/kas"
	for _, kaoURL := range []string{
		srv.URL + "/tenantB/kas",
		srv.URL + "/tenantA/../tenantB/kas",
		srv.URL + "/tenantA/%2e%2e/tenantB/kas",
		srv.URL + "/kas",
	} {
		t.Run(kaoURL, func(t *testing.T) {
			tdfBytes := encryptTestTDF(t, client, KASInfo{
				URL:       kaoURL,
				PublicKey: tenantA.publicPEM,
				KID:       tenantA.kid,
				Algorithm: "rsa:2048",
			}, []byte("cross-prefix"))

			t.Run("direct", func(t *testing.T) {
				reader, err := client.LoadTDF(bytes.NewReader(tdfBytes), WithKasAllowlist([]string{allowed}))
				require.NoError(t, err)
				err = reader.Init(t.Context())
				require.Error(t, err)
				assert.Contains(t, err.Error(), "KasAllowlist")
				assert.Empty(t, tenantA.recordedPaths(), "no KAS may be dialed for a cross-prefix KAO")
			})

			t.Run("resolver", func(t *testing.T) {
				// A resolver implies path-aware matching even without the SDK option.
				plainClient := newTestSDKForResolver(t, srv.URL)
				resolver := &stubKASResolver{
					resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
						return []KASLocation{{BaseURL: allowed}}, nil
					},
				}
				reader, err := plainClient.LoadTDF(
					bytes.NewReader(tdfBytes),
					WithKasAllowlist([]string{allowed}),
					WithKASResolver(resolver),
				)
				require.NoError(t, err)
				err = reader.Init(t.Context())
				require.Error(t, err)
				assert.Contains(t, err.Error(), "KasAllowlist")
				assert.Empty(t, resolver.recordedCalls())
			})

			t.Run("bulk", func(t *testing.T) {
				var out bytes.Buffer
				item := &BulkTDF{Reader: bytes.NewReader(tdfBytes), Writer: &out}
				err := client.BulkDecrypt(
					t.Context(),
					WithTDFType(Standard),
					WithTDFs(item),
					WithBulkKasAllowlist([]string{allowed}),
					WithTDF3DecryptOptions(WithKasAllowlist([]string{allowed})),
				)
				require.Error(t, err)
				require.Error(t, item.Error)
				assert.Contains(t, item.Error.Error(), "KasAllowlist")
				assert.Empty(t, tenantA.recordedPaths())
			})
		})
	}

	t.Run("same prefix is allowed", func(t *testing.T) {
		plaintext := []byte("same-prefix")
		tdfBytes := encryptTestTDF(t, client, KASInfo{URL: allowed}, plaintext)
		reader, err := client.LoadTDF(bytes.NewReader(tdfBytes), WithKasAllowlist([]string{allowed}))
		require.NoError(t, err)
		got, err := io.ReadAll(reader)
		require.NoError(t, err)
		assert.Equal(t, plaintext, got)
		assert.Contains(t, tenantA.recordedPaths(), "/tenantA"+kasconnect.AccessServiceRewrapProcedure)
	})
}

func TestKASResolver_NoFailoverOnFinalKASError(t *testing.T) {
	for _, tc := range []struct {
		name string
		code connect.Code
	}{
		{"permission denied", connect.CodePermissionDenied},
		{"invalid argument", connect.CodeInvalidArgument},
		{"unauthenticated", connect.CodeUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denyingKAS := newPrefixTestKAS(t, "deny-kid")
			denyingKAS.rewrapErr = connect.NewError(tc.code, errors.New("kas decision"))
			denyingSrv := mountPrefixKASServer(t, denyingKAS, testPathPrefix)

			backupKAS := newPrefixTestKAS(t, "deny-kid")
			backupKAS.privatePEM, backupKAS.publicPEM = denyingKAS.privatePEM, denyingKAS.publicPEM
			backupSrv := mountPrefixKASServer(t, backupKAS, testPathPrefix)

			const logicalKASURI = "https://logical-kas.example/gateway/kas"
			client := newTestSDKForResolver(t, denyingSrv.URL)
			tdfBytes := encryptTestTDF(t, client, KASInfo{
				URL:       logicalKASURI,
				PublicKey: denyingKAS.publicPEM,
				KID:       denyingKAS.kid,
				Algorithm: "rsa:2048",
			}, []byte("must-not-fail-over"))

			resolver := &stubKASResolver{
				resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
					return []KASLocation{
						{BaseURL: denyingSrv.URL + testPathPrefix},
						{BaseURL: backupSrv.URL + testPathPrefix},
					}, nil
				},
			}
			reader, err := client.LoadTDF(
				bytes.NewReader(tdfBytes),
				WithKasAllowlist([]string{logicalKASURI}),
				WithKASResolver(resolver),
			)
			require.NoError(t, err)
			err = reader.Init(t.Context())
			require.Error(t, err)
			assert.Contains(t, denyingKAS.recordedPaths(), testPathPrefix+kasconnect.AccessServiceRewrapProcedure)
			assert.Empty(t, backupKAS.recordedPaths(), "a final KAS answer must not be retried on another candidate")
		})
	}
}

func TestKASResolver_FailoverOnMisroutedPrefixAndAttemptTimeout(t *testing.T) {
	liveKAS := newPrefixTestKAS(t, "timeout-kid")
	liveSrv := mountPrefixKASServer(t, liveKAS, testPathPrefix)

	// A blackholed candidate: accepts the request and never answers.
	release := make(chan struct{})
	var hangHits atomic.Int32
	hangSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hangHits.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(hangSrv.Close)
	t.Cleanup(func() { close(release) })

	// A candidate that does not serve the KAS API (HTTP 404, e.g. a misrouted prefix).
	var notFoundHits atomic.Int32
	notFoundSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notFoundHits.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(notFoundSrv.Close)

	const logicalKASURI = "https://logical-kas.example/gateway/kas"
	client := newTestSDKForResolver(t, liveSrv.URL)
	plaintext := []byte("attempt-timeout-failover")
	tdfBytes := encryptTestTDF(t, client, KASInfo{
		URL:       logicalKASURI,
		PublicKey: liveKAS.publicPEM,
		KID:       liveKAS.kid,
		Algorithm: "rsa:2048",
	}, plaintext)

	resolver := &stubKASResolver{
		resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
			return []KASLocation{
				{BaseURL: notFoundSrv.URL + "/wrong-prefix"},
				{BaseURL: hangSrv.URL + testPathPrefix, AttemptTimeout: 200 * time.Millisecond},
				{BaseURL: liveSrv.URL + testPathPrefix},
			}, nil
		},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	reader, err := client.LoadTDF(
		bytes.NewReader(tdfBytes),
		WithKasAllowlist([]string{logicalKASURI}),
		WithKASResolver(resolver),
	)
	require.NoError(t, err)
	require.NoError(t, reader.Init(ctx))
	got, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
	assert.Equal(t, int32(1), notFoundHits.Load())
	assert.Equal(t, int32(1), hangHits.Load())
	assert.Contains(t, liveKAS.recordedPaths(), testPathPrefix+kasconnect.AccessServiceRewrapProcedure)
}

func TestGroupRewrapRequestsByKID(t *testing.T) {
	t.Parallel()

	kao := func(id, kid string) *kaspb.UnsignedRewrapRequest_WithKeyAccessObject {
		return &kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
			KeyAccessObjectId: id,
			KeyAccessObject:   &kaspb.KeyAccess{KasUrl: "https://kas.example", Kid: kid},
		}
	}
	policy1 := &kaspb.UnsignedRewrapRequest_WithPolicy{Id: "policy-1"}
	policy2 := &kaspb.UnsignedRewrapRequest_WithPolicy{Id: "policy-2"}

	t.Run("single KID is unchanged", func(t *testing.T) {
		t.Parallel()
		reqs := []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
			{Policy: policy1, KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{kao("kao-0", "kid-1")}},
			{Policy: policy2, KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{kao("kao-0", "kid-1")}},
		}
		groups := groupRewrapRequestsByKID(reqs)
		require.Len(t, groups, 1)
		assert.Equal(t, reqs, groups[0])
	})

	t.Run("mixed KIDs split per KID", func(t *testing.T) {
		t.Parallel()
		reqs := []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
			{Policy: policy1, KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{kao("kao-0", "kid-1"), kao("kao-1", "kid-2")}},
			{Policy: policy2, KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{kao("kao-0", "kid-2")}},
		}
		groups := groupRewrapRequestsByKID(reqs)
		require.Len(t, groups, 2)

		require.Len(t, groups[0], 1)
		assert.Equal(t, "policy-1", groups[0][0].GetPolicy().GetId())
		require.Len(t, groups[0][0].GetKeyAccessObjects(), 1)
		assert.Equal(t, "kid-1", groups[0][0].GetKeyAccessObjects()[0].GetKeyAccessObject().GetKid())

		require.Len(t, groups[1], 2)
		assert.Equal(t, "policy-1", groups[1][0].GetPolicy().GetId())
		assert.Equal(t, "kao-1", groups[1][0].GetKeyAccessObjects()[0].GetKeyAccessObjectId())
		assert.Equal(t, "policy-2", groups[1][1].GetPolicy().GetId())
		for _, req := range groups[1] {
			for _, k := range req.GetKeyAccessObjects() {
				assert.Equal(t, "kid-2", k.GetKeyAccessObject().GetKid())
			}
		}
	})
}

func TestKASResolver_BulkMixedKIDs(t *testing.T) {
	kasA := newPrefixTestKAS(t, "kid-a")
	srvA := mountPrefixKASServer(t, kasA, testPathPrefix)
	kasB := newPrefixTestKAS(t, "kid-b")
	srvB := mountPrefixKASServer(t, kasB, testPathPrefix)

	const logicalKASURI = "https://logical-kas.example/gateway/kas"
	client := newTestSDKForResolver(t, srvA.URL)
	plainA := []byte("payload-for-kid-a")
	plainB := []byte("payload-for-kid-b")
	tdfA := encryptTestTDF(t, client, KASInfo{URL: logicalKASURI, PublicKey: kasA.publicPEM, KID: kasA.kid, Algorithm: "rsa:2048"}, plainA)
	tdfB := encryptTestTDF(t, client, KASInfo{URL: logicalKASURI, PublicKey: kasB.publicPEM, KID: kasB.kid, Algorithm: "rsa:2048"}, plainB)

	resolver := &stubKASResolver{
		resolve: func(_ context.Context, id KASIdentity) ([]KASLocation, error) {
			switch id.KID {
			case kasA.kid:
				return []KASLocation{{BaseURL: srvA.URL + testPathPrefix}}, nil
			case kasB.kid:
				return []KASLocation{{BaseURL: srvB.URL + testPathPrefix}}, nil
			default:
				return nil, fmt.Errorf("unexpected kid %q", id.KID)
			}
		},
	}

	var outA, outB bytes.Buffer
	itemA := &BulkTDF{Reader: bytes.NewReader(tdfA), Writer: &outA}
	itemB := &BulkTDF{Reader: bytes.NewReader(tdfB), Writer: &outB}
	err := client.BulkDecrypt(
		t.Context(),
		WithTDFType(Standard),
		WithTDFs(itemA, itemB),
		WithBulkKasAllowlist([]string{logicalKASURI}),
		WithTDF3DecryptOptions(
			WithKasAllowlist([]string{logicalKASURI}),
			WithKASResolver(resolver),
		),
	)
	require.NoError(t, err)
	assert.Equal(t, plainA, outA.Bytes())
	assert.Equal(t, plainB, outB.Bytes())

	assert.ElementsMatch(t, []KASIdentity{
		{URI: logicalKASURI, KID: kasA.kid},
		{URI: logicalKASURI, KID: kasB.kid},
	}, resolver.recordedCalls())
	assert.Contains(t, kasA.recordedPaths(), testPathPrefix+kasconnect.AccessServiceRewrapProcedure)
	assert.Contains(t, kasB.recordedPaths(), testPathPrefix+kasconnect.AccessServiceRewrapProcedure)
}

func TestKASResolver_BulkAllCandidatesFailIsPerTDF(t *testing.T) {
	deadSrv := httptest.NewServer(http.NewServeMux())
	deadURL := deadSrv.URL
	deadSrv.Close()

	liveKAS := newPrefixTestKAS(t, "bulk-fail-kid")
	liveSrv := mountPrefixKASServer(t, liveKAS, testPathPrefix)

	const logicalKASURI = "https://logical-kas.example/gateway/kas"
	client := newTestSDKForResolver(t, liveSrv.URL)
	tdfBytes := encryptTestTDF(t, client, KASInfo{
		URL:       logicalKASURI,
		PublicKey: liveKAS.publicPEM,
		KID:       liveKAS.kid,
		Algorithm: "rsa:2048",
	}, []byte("bulk-all-fail"))

	resolver := &stubKASResolver{
		resolve: func(_ context.Context, _ KASIdentity) ([]KASLocation, error) {
			return []KASLocation{{BaseURL: deadURL + testPathPrefix}}, nil
		},
	}

	var out bytes.Buffer
	item := &BulkTDF{Reader: bytes.NewReader(tdfBytes), Writer: &out}
	prepared, err := client.PrepareBulkDecrypt(
		t.Context(),
		WithTDFType(Standard),
		WithTDFs(item),
		WithBulkKasAllowlist([]string{logicalKASURI}),
		WithTDF3DecryptOptions(
			WithKasAllowlist([]string{logicalKASURI}),
			WithKASResolver(resolver),
		),
	)
	require.NoError(t, err, "a failing KAS group must fail only its TDFs, as without a resolver")
	require.Error(t, prepared.BulkDecrypt(t.Context()))
	require.Error(t, item.Error)
	assert.Contains(t, item.Error.Error(), "all resolved KAS locations failed")
}
