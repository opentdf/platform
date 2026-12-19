package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockTokenSource implements AccessTokenSource for testing
type mockTokenSource struct {
	token string
	err   error
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type trackedReadCloser struct {
	io.Reader
	closed bool
}

func (r *trackedReadCloser) Close() error {
	r.closed = true
	return nil
}

func emptyResponse(req *http.Request, status int) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: http.NoBody, Request: req}
}

func (m *mockTokenSource) AccessToken(_ context.Context, _ *http.Client) (AccessToken, error) {
	if m.err != nil {
		return "", m.err
	}
	return AccessToken(m.token), nil
}

func (m *mockTokenSource) MakeToken(_ func(jwk.Key) ([]byte, error)) ([]byte, error) {
	// Not used in transport tests
	return nil, nil
}

// mockCredentialTokenSource additionally implements AccessTokenCredentialSource so
// tests can exercise the transport's handling of a caller-declared token scheme
// (Bearer vs. DPoP), matching the SDK's real IdP token sources.
type mockCredentialTokenSource struct {
	mockTokenSource
	tokenType TokenType
}

func (m *mockCredentialTokenSource) AccessTokenCredential(_ context.Context, _ *http.Client) (AccessTokenCredential, error) {
	if m.err != nil {
		return AccessTokenCredential{}, m.err
	}
	return AccessTokenCredential{Token: AccessToken(m.token), Type: m.tokenType}, nil
}

// generateTestKey returns the SDK's production-default signing key (ES256/P-256)
// so the primary tests exercise the same proof path shipped by default. RSA and
// the other supported families are covered by generateTestKeyForAlg.
func generateTestKey(t *testing.T) jwk.Key {
	t.Helper()
	return generateTestKeyForAlg(t, jwa.ES256)
}

// generateTestKeyForAlg generates a signing key for the given JWS algorithm so
// tests can exercise the EC (ES*) proof path in addition to RSA.
func generateTestKeyForAlg(t *testing.T, alg jwa.SignatureAlgorithm) jwk.Key {
	t.Helper()

	var raw any
	var err error
	switch alg { //nolint:exhaustive // test helper supports only the algorithms it needs; default rejects the rest
	case jwa.RS256:
		raw, err = rsa.GenerateKey(rand.Reader, 2048)
	case jwa.ES256:
		raw, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jwa.ES384:
		raw, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		t.Fatalf("unsupported test algorithm %q", alg)
	}
	require.NoError(t, err, "failed to generate raw key")

	key, err := jwk.FromRaw(raw)
	require.NoError(t, err, "failed to create JWK")
	require.NoError(t, key.Set(jwk.AlgorithmKey, alg), "failed to set algorithm")

	return key
}

// parseDPoPProof verifies a proof against key and returns the parsed token. The
// verification algorithm is taken from the key so EC (ES*) proofs are exercised
// as well as RSA. It uses assert (not require) and returns ok=false on failure:
// it runs inside httptest server goroutines, where require's FailNow would call
// runtime.Goexit on the wrong goroutine instead of failing the test cleanly.
func parseDPoPProof(t *testing.T, proofStr string, key jwk.Key) (jwt.Token, bool) {
	t.Helper()

	token, err := jwt.Parse([]byte(proofStr), jwt.WithKey(key.Algorithm(), key))
	if !assert.NoError(t, err, "failed to parse DPoP proof") {
		return nil, false
	}

	return token, true
}

func TestDPoPTransport_AddsProofToRequests(t *testing.T) {
	// Run the full proof path against both the production-default EC key and RSA
	// so a regression in either signing family is caught by a primary test.
	for _, alg := range []jwa.SignatureAlgorithm{jwa.RS256, jwa.ES256} {
		t.Run(alg.String(), func(t *testing.T) {
			testDPoPAddsProofToRequests(t, generateTestKeyForAlg(t, alg))
		})
	}
}

func testDPoPAddsProofToRequests(t *testing.T, key jwk.Key) {
	t.Helper()
	ts := &mockTokenSource{token: "test-access-token"}

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true

		// Verify DPoP header exists
		dpopHeader := r.Header.Get("DPoP")
		if !assert.NotEmpty(t, dpopHeader, "DPoP header not present") {
			return
		}

		// Verify Authorization header
		authHeader := r.Header.Get("Authorization")
		assert.True(t, strings.HasPrefix(authHeader, "DPoP "), "Authorization header = %q, want prefix 'DPoP '", authHeader)

		// Parse and verify the proof
		publicKey, err := key.PublicKey()
		if !assert.NoError(t, err, "failed to get public key") {
			return
		}

		token, ok := parseDPoPProof(t, dpopHeader, publicKey)
		if !ok {
			return
		}

		// Check htm claim
		htm, ok := token.Get("htm")
		assert.True(t, ok && htm == "GET", "htm claim = %v, want 'GET'", htm)

		// Check htu claim (should be normalized)
		htu, ok := token.Get("htu")
		if assert.True(t, ok, "htu claim missing") {
			htuStr, isStr := htu.(string)
			assert.True(t, isStr, "htu claim not a string: %v", htu)
			assert.NotEmpty(t, htuStr, "htu claim is empty")
		}

		// Check ath claim (access token hash)
		if ath, athOK := token.Get("ath"); assert.True(t, athOK, "ath claim missing") {
			expectedHash := sha256.Sum256([]byte("test-access-token"))
			expectedATH := base64.RawURLEncoding.EncodeToString(expectedHash[:])
			assert.Equal(t, expectedATH, ath, "ath claim")
		}

		// Check jti claim
		jti, jtiOK := token.Get("jti")
		assert.True(t, jtiOK && jti != "", "jti claim missing or empty")

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{
		Base:        http.DefaultTransport,
		DPoPKey:     key,
		TokenSource: ts,
	}

	client := &http.Client{Transport: transport}
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err, "failed to create request")

	resp, err := client.Do(req)
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()

	assert.True(t, called, "server handler was not called")
}

// TestDPoPTransport_ProofAlgorithms exercises proof signing and verification for
// each supported asymmetric family, not just RSA. ES* is a distinct jwx signing
// path and ES256/P-256 is the SDK default, so a regression there would otherwise
// ship untested.
func TestDPoPTransport_ProofAlgorithms(t *testing.T) {
	for _, alg := range []jwa.SignatureAlgorithm{jwa.RS256, jwa.ES256, jwa.ES384} {
		t.Run(alg.String(), func(t *testing.T) {
			key := generateTestKeyForAlg(t, alg)
			ts := &mockTokenSource{token: "test-access-token"}

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				publicKey, err := key.PublicKey()
				if !assert.NoError(t, err, "failed to get public key") {
					return
				}
				// Parsing verifies the signature with the EC/RSA public key, so a
				// successful parse proves the proof was correctly signed for alg.
				token, ok := parseDPoPProof(t, r.Header.Get("DPoP"), publicKey)
				if !ok {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, hasATH := token.Get("ath")
				assert.True(t, hasATH, "resource request proof should carry ath")
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: ts}
			client := &http.Client{Transport: transport}

			resp, err := client.Do(mustReq(t, server.URL))
			require.NoError(t, err, "request failed")
			defer resp.Body.Close()
			assert.Equalf(t, http.StatusOK, resp.StatusCode, "final status for %s", alg)
		})
	}
}

func TestDPoPTransport_NonceRetry(t *testing.T) {
	// Exercise the nonce challenge/retry path on both signing families: the retry
	// re-signs the proof, so an EC- or RSA-specific regression there would ship
	// untested if only one algorithm ran.
	for _, alg := range []jwa.SignatureAlgorithm{jwa.RS256, jwa.ES256} {
		t.Run(alg.String(), func(t *testing.T) {
			testDPoPNonceRetry(t, generateTestKeyForAlg(t, alg))
		})
	}
}

func testDPoPNonceRetry(t *testing.T, key jwk.Key) {
	t.Helper()
	ts := &mockTokenSource{token: "test-token"}

	callCount := 0
	nonce := "test-nonce-12345"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++

		dpopHeader := r.Header.Get("DPoP")
		if !assert.NotEmpty(t, dpopHeader, "DPoP header not present") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		publicKey, err := key.PublicKey()
		if !assert.NoError(t, err, "failed to get public key") {
			return
		}

		token, parsed := parseDPoPProof(t, dpopHeader, publicKey)
		if !parsed {
			return
		}

		if callCount == 1 {
			// First request should not have nonce
			_, ok := token.Get("nonce")
			assert.False(t, ok, "first request should not have nonce claim")

			// Send 401 with nonce challenge
			w.Header().Set("DPoP-Nonce", nonce)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		// Second request should have the nonce
		if nonceVal, ok := token.Get("nonce"); assert.True(t, ok, "second request missing nonce claim") {
			assert.Equal(t, nonce, nonceVal, "nonce claim")
		}

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{
		Base:        http.DefaultTransport,
		DPoPKey:     key,
		TokenSource: ts,
	}

	client := &http.Client{Transport: transport}
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err, "failed to create request")

	resp, err := client.Do(req)
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()

	assert.Equal(t, 2, callCount, "expected 2 calls (initial + retry)")
	assert.Equal(t, http.StatusOK, resp.StatusCode, "final status")
}

// TestDPoPTransport_NonceRetryReplaysBodyWithoutGetBody reproduces the failure
// path that ConnectRPC/gRPC clients hit: they set req.Body and ContentLength
// but never set req.GetBody. The first round trip consumes the body; without
// buffering, the nonce retry sends ContentLength=N with an empty body and the
// HTTP/1.x transport aborts with "ContentLength=N with Body length 0".
func TestDPoPTransport_NonceRetryReplaysBodyWithoutGetBody(t *testing.T) {
	key := generateTestKey(t)
	ts := &mockTokenSource{token: "test-token"}

	const expectedBody = `{"foo":"bar"}`
	nonce := "test-nonce-12345"
	var receivedBodies []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err, "call %d: read body", len(receivedBodies)+1) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		receivedBodies = append(receivedBodies, string(body))

		if len(receivedBodies) == 1 {
			w.Header().Set("DPoP-Nonce", nonce)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{
		Base:        http.DefaultTransport,
		DPoPKey:     key,
		TokenSource: ts,
	}

	client := &http.Client{Transport: transport}

	req, err := http.NewRequest(http.MethodPost, server.URL, nil)
	require.NoError(t, err, "create request")
	bodyBytes := []byte(expectedBody)
	req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	req.ContentLength = int64(len(bodyBytes))
	// GetBody intentionally NOT set — mirrors ConnectRPC/gRPC generated clients.

	resp, err := client.Do(req)
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()

	require.Len(t, receivedBodies, 2, "expected 2 calls (initial + retry)")
	for i, got := range receivedBodies {
		assert.JSONEqf(t, expectedBody, got, "call %d body", i+1)
	}
	assert.Equal(t, http.StatusOK, resp.StatusCode, "final status")
}

// TestDPoPTransport_NonceRetryReplaysConnectUnaryBody is the end-to-end
// regression for the bug that broke every body-bearing otdfctl/SDK call when
// the platform enables the DPoP-Nonce challenge (RFC 9449 §8): the nonce
// retry would re-issue the request with an exhausted body, and net/http
// would abort with "ContentLength=N with Body length 0". This exercises a
// real Connect-go unary client (the production code path), not a hand-built
// http.Request.
func TestDPoPTransport_NonceRetryReplaysConnectUnaryBody(t *testing.T) {
	key := generateTestKey(t)
	ts := &mockTokenSource{token: "test-token"}

	const nonce = "test-nonce-12345"
	var (
		mu             sync.Mutex
		receivedBodies [][]byte
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/kas.AccessService/PublicKey", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err, "read body") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		mu.Lock()
		receivedBodies = append(receivedBodies, append([]byte(nil), body...))
		callNum := len(receivedBodies)
		mu.Unlock()

		if callNum == 1 {
			w.Header().Set("DPoP-Nonce", nonce)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	httpClient := &http.Client{Transport: &DPoPTransport{
		Base:        http.DefaultTransport,
		DPoPKey:     key,
		TokenSource: ts,
	}}

	client := kasconnect.NewAccessServiceClient(httpClient, server.URL)

	// A non-trivial body — mirrors what otdfctl sends for any unary RPC with
	// payload (e.g. policy attributes value key assign, KAS Rewrap).
	//nolint:staticcheck // PublicKey remains supported during the deprecation period.
	resp, err := client.PublicKey(t.Context(), connect.NewRequest(&kas.PublicKeyRequest{
		Algorithm: "rsa:2048",
		Fmt:       "pem",
	}))
	require.NoError(t, err, "unary call failed")
	require.NotNil(t, resp, "nil response")

	mu.Lock()
	defer mu.Unlock()

	require.Len(t, receivedBodies, 2, "expected 2 calls (initial + retry)")
	require.NotEmpty(t, receivedBodies[0], "first call body was empty — Connect-go did not send a payload")
	assert.Equal(t, receivedBodies[0], receivedBodies[1], "retry body differs from initial body")
}

// aliasedRewindCloser mirrors connectrpc.com/connect v1.20.0's payloadCloser:
// GetBody rewinds and returns the exact same io.ReadCloser instance as Body.
type aliasedRewindCloser struct {
	mu         sync.Mutex
	reader     *bytes.Reader
	closeCount int
}

func (a *aliasedRewindCloser) Read(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reader.Read(p)
}

func (a *aliasedRewindCloser) Close() error {
	a.mu.Lock()
	a.closeCount++
	a.mu.Unlock()
	return nil
}

func (a *aliasedRewindCloser) Rewind() {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.reader.Seek(0, io.SeekStart)
}

// TestDPoPTransport_NonceRetryReplaysAliasedGetBody reproduces the body-loss
// race with connectrpc.com/connect v1.20.0: its unary GetBody rewinds and
// returns the same *payloadCloser as req.Body. When a server answers 401 with
// DPoP-Nonce before reading the request body, net/http's first-attempt
// writeLoop can still read req1.Body after retryWithNonce has called GetBody(),
// draining the shared reader so the retry sends 0 bytes against a non-zero
// ContentLength ("http: ContentLength=N with Body length 0").
func TestDPoPTransport_NonceRetryReplaysAliasedGetBody(t *testing.T) {
	key := generateTestKey(t)
	const payload = "connect-unary-request-bytes"

	var (
		calls     int
		firstBody io.ReadCloser
		retryBody []byte
	)
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			// Return 401 before the first attempt's writeLoop has drained r.Body.
			firstBody = r.Body
			resp := emptyResponse(r, http.StatusUnauthorized)
			resp.Header.Set("DPoP-Nonce", "challenge-nonce")
			return resp, nil
		}
		// Simulate first attempt's writeLoop draining firstBody after
		// retryWithNonce called GetBody() and before the retry reads r.Body.
		_, err := io.ReadAll(firstBody)
		require.NoError(t, err)
		require.NoError(t, firstBody.Close())

		retryBody, err = io.ReadAll(r.Body)
		require.NoError(t, err)
		require.NoError(t, r.Body.Close())
		return emptyResponse(r, http.StatusOK), nil
	})

	transport := &DPoPTransport{
		Base:        base,
		DPoPKey:     key,
		TokenSource: &mockTokenSource{token: "dpop-token"},
	}

	shared := &aliasedRewindCloser{reader: bytes.NewReader([]byte(payload))}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://platform.example/kas.AccessService/PublicKey", nil)
	require.NoError(t, err)
	req.Body = shared
	req.ContentLength = int64(len(payload))
	req.GetBody = func() (io.ReadCloser, error) {
		shared.Rewind()
		return shared, nil
	}

	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, 2, calls)
	assert.Equal(t, payload, string(retryBody), "retry must receive full payload even when first attempt drains its body after GetBody")
	assert.Equal(t, 1, shared.closeCount, "identical aliased body must be closed once, not double-closed")
}

// gatedBody lets the first chunk of a request body flow (flushing the HTTP
// request headers onto the wire) and then holds net/http's writeLoop mid-body
// until release is closed. It intentionally does not implement io.WriterTo so
// net/http reads through Read.
type gatedBody struct {
	inner     io.ReadCloser
	firstMax  int
	didFirst  bool
	blocked   chan struct{}
	release   <-chan struct{}
	done      chan struct{}
	blockOnce sync.Once
	doneOnce  sync.Once
}

func (g *gatedBody) Read(p []byte) (int, error) {
	if !g.didFirst {
		g.didFirst = true
		if len(p) > g.firstMax {
			p = p[:g.firstMax]
		}
		return g.inner.Read(p)
	}
	g.blockOnce.Do(func() { close(g.blocked) })
	<-g.release
	n, err := g.inner.Read(p)
	if errors.Is(err, io.EOF) {
		g.markDone()
	}
	return n, err
}

func (g *gatedBody) Close() error {
	g.markDone()
	return g.inner.Close()
}

func (g *gatedBody) markDone() {
	g.doneOnce.Do(func() { close(g.done) })
}

// TestDPoPTransport_NonceRetryReplaysConnectUnaryEarly401 exercises a real
// Connect-go unary client over real HTTP/1.1 against a server that flushes an
// early 401 + DPoP-Nonce via full-duplex mode without reading r.Body, while
// coordinating net/http's first-attempt writeLoop so it is demonstrably still
// active mid-body when the retry begins.
func TestDPoPTransport_NonceRetryReplaysConnectUnaryEarly401(t *testing.T) {
	key := generateTestKey(t)
	pubKey, err := key.PublicKey()
	require.NoError(t, err)
	ts := &mockTokenSource{token: "test-token"}

	const nonce = "early-401-nonce"
	wantAlgo := strings.Repeat("a", 16*1024)

	var (
		mu        sync.Mutex
		retryBody []byte
	)
	blocked := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	var releaseOnce sync.Once
	unblockFirst := func() { releaseOnce.Do(func() { close(release) }) }

	mux := http.NewServeMux()
	mux.HandleFunc("/kas.AccessService/PublicKey", func(w http.ResponseWriter, r *http.Request) {
		proof, ok := parseDPoPProof(t, r.Header.Get("DPoP"), pubKey)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gotNonce, _ := proof.Get("nonce")
		if gotNonce != nonce {
			// Wait until attempt 1's writeLoop has flushed the first chunk and
			// parked mid-body inside gatedBody.Read before sending 401 and
			// closing the connection. Otherwise, closing with unread body bytes
			// on Linux can emit a TCP RST that aborts writeLoop's second socket
			// write before gatedBody reaches the mid-body gate.
			select {
			case <-blocked:
			case <-r.Context().Done():
				return
			case <-time.After(5 * time.Second):
				assert.Fail(t, "timed out waiting for first attempt writeLoop to reach mid-body gate before 401")
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			// Enable full duplex and flush the 401 immediately WITHOUT reading
			// or letting net/http drain r.Body.
			rc := http.NewResponseController(w)
			assert.NoError(t, rc.EnableFullDuplex())
			w.Header().Set("DPoP-Nonce", nonce)
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusUnauthorized)
			assert.NoError(t, rc.Flush())
			return
		}
		body, readErr := io.ReadAll(r.Body)
		if !assert.NoError(t, readErr) || !assert.NotEmpty(t, body) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		mu.Lock()
		retryBody = append([]byte(nil), body...)
		mu.Unlock()

		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	baseTransport := &http.Transport{}
	defer baseTransport.CloseIdleConnections()
	defer unblockFirst()

	var calls atomic.Int32
	coordBase := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		attempt := calls.Add(1)
		if attempt == 1 {
			r = r.Clone(r.Context())
			r.Body = &gatedBody{
				inner:    r.Body,
				firstMax: 8 * 1024, // exceeds net/http's 4 KiB bufio.Writer so headers flush immediately
				blocked:  blocked,
				release:  release,
				done:     done,
			}
			return baseTransport.RoundTrip(r)
		}

		// Confirm attempt 1's writeLoop is actively blocked mid-body when the
		// retry begins, then release it and wait for it to finish draining its
		// body before forwarding the retry. With an aliased GetBody, attempt 1
		// would drain the rewound shared payloadCloser here and attempt 2 would
		// abort with "http: ContentLength=N with Body length 0".
		select {
		case <-blocked:
		case <-time.After(5 * time.Second):
			return nil, errors.New("timed out waiting for first attempt writeLoop to reach mid-body gate")
		}
		select {
		case <-done:
			return nil, errors.New("first attempt writeLoop already finished before retry began")
		default:
		}
		unblockFirst()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			return nil, errors.New("timed out waiting for first attempt writeLoop to finish after release")
		}

		return baseTransport.RoundTrip(r)
	})

	httpClient := &http.Client{Transport: &DPoPTransport{
		Base:        coordBase,
		DPoPKey:     key,
		TokenSource: ts,
	}}
	client := kasconnect.NewAccessServiceClient(httpClient, server.URL)
	resp, err := client.PublicKey(t.Context(), connect.NewRequest(&kas.PublicKeyRequest{
		Algorithm: wantAlgo,
		Fmt:       "pem",
	}))
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, int32(2), calls.Load(), "expected initial attempt + nonce retry")

	mu.Lock()
	defer mu.Unlock()
	assert.Contains(t, string(retryBody), wantAlgo, "retry must deliver the complete request payload")
}

// uncomparableSliceReader is a value-type io.Reader containing a slice. When
// wrapped with io.NopCloser, the outer nopCloser struct has a statically
// comparable type (its field is an interface), but comparing two instances
// with == panics at runtime unless value-level comparability is checked.
type uncomparableSliceReader struct {
	data []byte
	off  *int
}

func (r uncomparableSliceReader) Read(p []byte) (int, error) {
	if *r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[*r.off:])
	*r.off += n
	return n, nil
}

// comparablePlainReader is a comparable value-type io.Reader that does not
// implement io.WriterTo, so io.NopCloser wraps it in the same concrete
// nopCloser type as uncomparableSliceReader.
type comparablePlainReader struct {
	r *bytes.Reader
}

func (r comparablePlainReader) Read(p []byte) (int, error) {
	return r.r.Read(p)
}

// uncomparableReadCloser is a value-type io.ReadCloser holding a slice and
// close callback (both uncomparable) so tests can verify probe closure when
// uncomparable bodies are conservatively buffered.
type uncomparableReadCloser struct {
	data    []byte
	off     *int
	closeFn func() error
}

func (r uncomparableReadCloser) Read(p []byte) (int, error) {
	if *r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[*r.off:])
	*r.off += n
	return n, nil
}

func (r uncomparableReadCloser) Close() error {
	if r.closeFn != nil {
		return r.closeFn()
	}
	return nil
}

func TestCheckBodyAlias(t *testing.T) {
	off1, off2 := 0, 0
	uncompA := io.NopCloser(uncomparableSliceReader{data: []byte("abc"), off: &off1})
	uncompB := io.NopCloser(uncomparableSliceReader{data: []byte("abc"), off: &off2})

	r1 := bytes.NewReader([]byte("abc"))
	r2 := bytes.NewReader([]byte("abc"))
	compA := io.NopCloser(comparablePlainReader{r: r1})
	compB := io.NopCloser(comparablePlainReader{r: r2})
	compASame := io.NopCloser(comparablePlainReader{r: r1})

	shared := &aliasedRewindCloser{reader: bytes.NewReader([]byte("abc"))}

	aliased, identical := checkBodyAlias(nil, compA)
	assert.False(t, aliased)
	assert.False(t, identical)

	aliased, identical = checkBodyAlias(compA, nil)
	assert.False(t, aliased)
	assert.False(t, identical)

	aliased, identical = checkBodyAlias(shared, shared)
	assert.True(t, aliased)
	assert.True(t, identical)

	aliased, identical = checkBodyAlias(compA, compASame)
	assert.True(t, aliased)
	assert.True(t, identical)

	aliased, identical = checkBodyAlias(compA, compB)
	assert.False(t, aliased)
	assert.False(t, identical)

	assert.NotPanics(t, func() {
		a, id := checkBodyAlias(uncompA, uncompB)
		assert.True(t, a, "two uncomparable wrapped readers should conservatively report aliased without panicking")
		assert.False(t, id, "uncomparable wrapped readers are not proven identical")
	})
	assert.NotPanics(t, func() {
		a, id := checkBodyAlias(uncompA, compA)
		assert.False(t, a, "comparable vs uncomparable wrapped readers cannot be identical")
		assert.False(t, id)
	})
}

func TestDPoPTransport_UncomparableWrappedGetBodyDoesNotPanic(t *testing.T) {
	const payload = "wrapped-uncomparable-body"

	t.Run("nopCloser wrapping uncomparable reader", func(t *testing.T) {
		key := generateTestKey(t)
		var (
			calls     int
			retryBody []byte
		)
		base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, r.Body.Close())
			if calls == 1 {
				resp := emptyResponse(r, http.StatusUnauthorized)
				resp.Header.Set("DPoP-Nonce", "challenge-nonce")
				return resp, nil
			}
			retryBody = body
			return emptyResponse(r, http.StatusOK), nil
		})

		transport := &DPoPTransport{
			Base:        base,
			DPoPKey:     key,
			TokenSource: &mockTokenSource{token: "dpop-token"},
		}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://platform.example/resource", nil)
		require.NoError(t, err)
		off := 0
		req.Body = io.NopCloser(uncomparableSliceReader{data: []byte(payload), off: &off})
		req.ContentLength = int64(len(payload))
		req.GetBody = func() (io.ReadCloser, error) {
			o := 0
			return io.NopCloser(uncomparableSliceReader{data: []byte(payload), off: &o}), nil
		}

		var resp *http.Response
		require.NotPanics(t, func() {
			resp, err = transport.RoundTrip(req)
		})
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, 2, calls)
		assert.Equal(t, payload, string(retryBody))
	})

	t.Run("distinct uncomparable probe is closed after buffering", func(t *testing.T) {
		key := generateTestKey(t)
		var (
			calls       int
			retryBody   []byte
			origClosed  int
			probeClosed int
		)
		base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, r.Body.Close())
			if calls == 1 {
				resp := emptyResponse(r, http.StatusUnauthorized)
				resp.Header.Set("DPoP-Nonce", "challenge-nonce")
				return resp, nil
			}
			retryBody = body
			return emptyResponse(r, http.StatusOK), nil
		})

		transport := &DPoPTransport{
			Base:        base,
			DPoPKey:     key,
			TokenSource: &mockTokenSource{token: "dpop-token"},
		}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://platform.example/resource", nil)
		require.NoError(t, err)
		off := 0
		req.Body = uncomparableReadCloser{
			data: []byte(payload),
			off:  &off,
			closeFn: func() error {
				origClosed++
				return nil
			},
		}
		req.ContentLength = int64(len(payload))
		req.GetBody = func() (io.ReadCloser, error) {
			o := 0
			return uncomparableReadCloser{
				data: []byte(payload),
				off:  &o,
				closeFn: func() error {
					probeClosed++
					return nil
				},
			}, nil
		}

		var resp *http.Response
		require.NotPanics(t, func() {
			resp, err = transport.RoundTrip(req)
		})
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, 2, calls)
		assert.Equal(t, payload, string(retryBody))
		assert.Equal(t, 1, origClosed, "original uncomparable body must be closed after buffering")
		assert.Equal(t, 1, probeClosed, "distinct uncomparable probe must be closed after buffering")
	})
}

func TestDPoPTransport_GetBodyProbeErrorDoesNotBuffer(t *testing.T) {
	t.Run("no challenge streams original body unbuffered", func(t *testing.T) {
		key := generateTestKey(t)
		original := &trackedReadCloser{Reader: strings.NewReader("streaming-payload")}
		var calls int

		base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			assert.Same(t, original, r.Body, "original body should be passed through without buffering")
			assert.Nil(t, r.GetBody, "failed probe should clear GetBody on clone")
			got, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			assert.Equal(t, "streaming-payload", string(got))
			require.NoError(t, r.Body.Close())
			return emptyResponse(r, http.StatusOK), nil
		})

		transport := &DPoPTransport{
			Base:        base,
			DPoPKey:     key,
			TokenSource: &mockTokenSource{token: "dpop-token"},
		}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://storage.invalid/part", nil)
		require.NoError(t, err)
		req.Body = original
		// Large declared ContentLength proves bufferRequestBody was not called
		// (allocating 1 GiB would be immediately obvious or OOM).
		req.ContentLength = 1 << 30
		req.GetBody = func() (io.ReadCloser, error) {
			return nil, errors.New("file unlinked")
		}

		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, 1, calls)
		assert.True(t, original.closed)
		assert.NotNil(t, req.GetBody, "caller's original request must not be mutated")
	})

	t.Run("nonce challenge declines retry and caches nonce", func(t *testing.T) {
		key := generateTestKey(t)
		original := &trackedReadCloser{Reader: strings.NewReader("streaming-payload")}
		var calls int

		base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			assert.Same(t, original, r.Body, "original body should be passed through without buffering")
			assert.Nil(t, r.GetBody, "failed probe should clear GetBody on clone")
			_, err := io.Copy(io.Discard, r.Body)
			require.NoError(t, err)
			require.NoError(t, r.Body.Close())
			resp := emptyResponse(r, http.StatusUnauthorized)
			resp.Header.Set("DPoP-Nonce", "fresh-nonce")
			return resp, nil
		})

		transport := &DPoPTransport{
			Base:        base,
			DPoPKey:     key,
			TokenSource: &mockTokenSource{token: "dpop-token"},
		}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://storage.invalid/part", nil)
		require.NoError(t, err)
		req.Body = original
		req.ContentLength = 1 << 30
		req.GetBody = func() (io.ReadCloser, error) {
			return nil, errors.New("file unlinked")
		}

		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Equal(t, 1, calls, "must decline nonce retry when probe failed")
		assert.Equal(t, "fresh-nonce", transport.getCachedNonce("https://storage.invalid"))
	})

	t.Run("nil probe body declines retry without panic", func(t *testing.T) {
		key := generateTestKey(t)
		original := &trackedReadCloser{Reader: strings.NewReader("streaming-payload")}
		var calls int

		base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			assert.Same(t, original, r.Body)
			assert.Nil(t, r.GetBody)
			_, err := io.Copy(io.Discard, r.Body)
			require.NoError(t, err)
			require.NoError(t, r.Body.Close())
			resp := emptyResponse(r, http.StatusUnauthorized)
			resp.Header.Set("DPoP-Nonce", "nil-probe-nonce")
			return resp, nil
		})

		transport := &DPoPTransport{
			Base:        base,
			DPoPKey:     key,
			TokenSource: &mockTokenSource{token: "dpop-token"},
		}

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://storage.invalid/part", nil)
		require.NoError(t, err)
		req.Body = original
		req.ContentLength = 1 << 30
		req.GetBody = func() (io.ReadCloser, error) {
			return nil, nil //nolint:nilnil // intentionally exercises degenerate GetBody returning (nil, nil)
		}

		var resp *http.Response
		require.NotPanics(t, func() {
			resp, err = transport.RoundTrip(req)
		})
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Equal(t, 1, calls)
		assert.Equal(t, "nil-probe-nonce", transport.getCachedNonce("https://storage.invalid"))
	})
}

func TestDPoPTransport_URINormalization(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		expected string
	}{
		{
			name:     "https default port",
			url:      "https://example.com:443/path",
			expected: "https://example.com/path",
		},
		{
			name:     "http default port",
			url:      "http://example.com:80/path",
			expected: "http://example.com/path",
		},
		{
			name:     "https non-default port",
			url:      "https://example.com:8443/path",
			expected: "https://example.com:8443/path",
		},
		{
			name:     "uppercase scheme and host",
			url:      "HTTPS://EXAMPLE.COM/Path",
			expected: "https://example.com/Path",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := generateTestKey(t)
			ts := &mockTokenSource{token: "test-token"}

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dpopHeader := r.Header.Get("DPoP")
				publicKey, err := key.PublicKey()
				if !assert.NoError(t, err, "failed to get public key") {
					return
				}

				token, ok := parseDPoPProof(t, dpopHeader, publicKey)
				if !ok {
					return
				}

				htu, ok := token.Get("htu")
				if !assert.True(t, ok, "htu claim missing") {
					return
				}

				// The htu should have normalized the URL
				htuStr, isStr := htu.(string)
				if !assert.Truef(t, isStr, "htu claim is not a string: %T", htu) {
					return
				}
				assert.Contains(t, htuStr, "/path", "htu = %s, want to contain normalized path", htuStr)

				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			transport := &DPoPTransport{
				Base:        http.DefaultTransport,
				DPoPKey:     key,
				TokenSource: ts,
			}

			client := &http.Client{Transport: transport}

			// Use the server URL but replace path
			testURL := server.URL + "/path"
			req, err := http.NewRequest(http.MethodGet, testURL, nil)
			require.NoError(t, err, "failed to create request")

			resp, err := client.Do(req)
			require.NoError(t, err, "request failed")
			resp.Body.Close()
		})
	}
}

func TestDPoPTransport_TokenEndpointNoATH(t *testing.T) {
	key := generateTestKey(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dpopHeader := r.Header.Get("DPoP")
		if !assert.NotEmpty(t, dpopHeader, "DPoP header not present") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		publicKey, err := key.PublicKey()
		if !assert.NoError(t, err, "failed to get public key") {
			return
		}

		token, ok := parseDPoPProof(t, dpopHeader, publicKey)
		if !ok {
			return
		}

		// Token endpoint requests should NOT have ath claim
		_, hasATH := token.Get("ath")
		assert.False(t, hasATH, "token endpoint request should not have ath claim")

		// Should not have Authorization header for token endpoint
		assert.Empty(t, r.Header.Get("Authorization"), "token endpoint should not have Authorization header")

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{
		Base:          http.DefaultTransport,
		DPoPKey:       key,
		TokenSource:   &mockTokenSource{token: "test-token"},
		TokenEndpoint: server.URL,
	}

	client := &http.Client{Transport: transport}
	req, err := http.NewRequest(http.MethodPost, server.URL, nil)
	require.NoError(t, err, "failed to create request")

	resp, err := client.Do(req)
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()
}

// TestDPoPTransport_BearerTokenSourceSkipsProof verifies that a token source
// reporting a Bearer scheme (via AccessTokenCredentialSource) is honored on a
// resource request: the transport sends Authorization: Bearer and no DPoP proof,
// matching the credential interceptor rather than forcing the bearer token onto
// DPoP (which a bearer-token resource server would reject).
func TestDPoPTransport_BearerTokenSourceSkipsProof(t *testing.T) {
	key := generateTestKey(t)
	ts := &mockCredentialTokenSource{
		mockTokenSource: mockTokenSource{token: "bearer-access-token"},
		tokenType:       TokenTypeBearer,
	}

	var called int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&called, 1)
		assert.Empty(t, r.Header.Get("DPoP"), "bearer request must not carry a DPoP proof")
		assert.Equal(t, "Bearer bearer-access-token", r.Header.Get("Authorization"), "Authorization header")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: ts}
	client := &http.Client{Transport: transport}

	resp, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "final status")
	assert.Equal(t, int32(1), atomic.LoadInt32(&called), "server should be called exactly once")
}

func TestDPoPTransport_BearerStreamsOneShotBody(t *testing.T) {
	key := generateTestKey(t)
	ts := &mockCredentialTokenSource{mockTokenSource: mockTokenSource{token: "bearer-token"}, tokenType: TokenTypeBearer}
	var calls int
	var original io.ReadCloser
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, original, r.Body, "Bearer body should be passed through")
		require.Nil(t, r.GetBody)
		require.Equal(t, "Bearer bearer-token", r.Header.Get("Authorization"))
		require.Empty(t, r.Header.Get("DPoP"))
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, "upload part", string(body))
		require.NoError(t, r.Body.Close())
		resp := emptyResponse(r, http.StatusUnauthorized)
		resp.Header.Set("DPoP-Nonce", "challenge")
		return resp, nil
	})
	transport := &DPoPTransport{Base: base, DPoPKey: key, TokenSource: ts}
	req, err := http.NewRequest(http.MethodPut, "https://storage.invalid/part", nil)
	require.NoError(t, err)
	original = io.NopCloser(strings.NewReader("upload part"))
	req.Body = original
	req.ContentLength = int64(len("upload part"))
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, 1, calls)
}

func TestDPoPTransport_ClosesBodyOnCredentialError(t *testing.T) {
	key := generateTestKey(t)
	transport := &DPoPTransport{DPoPKey: key, TokenSource: &mockTokenSource{err: errors.New("token unavailable")}}
	body := &trackedReadCloser{Reader: strings.NewReader("upload part")}
	req, err := http.NewRequest(http.MethodPut, "https://storage.invalid/part", nil)
	require.NoError(t, err)
	req.Body = body
	req.ContentLength = int64(len("upload part"))
	_, err = transport.RoundTrip(req)
	require.ErrorContains(t, err, "token unavailable")
	require.True(t, body.closed)
}

// failAfterTokenSource returns a token for the first ok calls, then err. It
// simulates a token refresh that fails between the first attempt and a retry.
type failAfterTokenSource struct {
	mockTokenSource
	ok    int
	calls int
}

func (f *failAfterTokenSource) AccessToken(_ context.Context, _ *http.Client) (AccessToken, error) {
	f.calls++
	if f.calls > f.ok {
		return "", f.err
	}
	return AccessToken(f.token), nil
}

func nonceChallengeBase(t *testing.T) http.RoundTripper {
	t.Helper()
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}
		resp := emptyResponse(r, http.StatusUnauthorized)
		resp.Header.Set("DPoP-Nonce", "challenge")
		return resp, nil
	})
}

func TestDPoPTransport_RetryCredentialErrorWithoutBody(t *testing.T) {
	ts := &failAfterTokenSource{mockTokenSource: mockTokenSource{token: "t", err: errors.New("refresh failed")}, ok: 1}
	transport := &DPoPTransport{Base: nonceChallengeBase(t), DPoPKey: generateTestKey(t), TokenSource: ts}
	req, err := http.NewRequest(http.MethodGet, "https://example.invalid/resource", nil)
	require.NoError(t, err)
	require.Nil(t, req.Body)
	_, err = transport.RoundTrip(req)
	require.ErrorContains(t, err, "failed to get access token for nonce retry")
	require.ErrorContains(t, err, "refresh failed")
}

func TestDPoPTransport_RetryCredentialErrorClosesReplayBody(t *testing.T) {
	ts := &failAfterTokenSource{mockTokenSource: mockTokenSource{token: "t", err: errors.New("refresh failed")}, ok: 1}
	transport := &DPoPTransport{Base: nonceChallengeBase(t), DPoPKey: generateTestKey(t), TokenSource: ts}
	req, err := http.NewRequest(http.MethodPut, "https://example.invalid/part", strings.NewReader("replayable"))
	require.NoError(t, err)
	var replay *trackedReadCloser
	req.GetBody = func() (io.ReadCloser, error) {
		replay = &trackedReadCloser{Reader: strings.NewReader("replayable")}
		return replay, nil
	}
	_, err = transport.RoundTrip(req)
	require.ErrorContains(t, err, "failed to get access token for nonce retry")
	require.NotNil(t, replay, "retry should request a fresh body")
	require.True(t, replay.closed)
}

func TestDPoPTransport_ClosesBodyOnBearerCredentialError(t *testing.T) {
	ts := &mockCredentialTokenSource{mockTokenSource: mockTokenSource{err: errors.New("token unavailable")}, tokenType: TokenTypeBearer}
	transport := &DPoPTransport{DPoPKey: generateTestKey(t), TokenSource: ts}
	body := &trackedReadCloser{Reader: strings.NewReader("upload part")}
	req, err := http.NewRequest(http.MethodPut, "https://storage.invalid/part", nil)
	require.NoError(t, err)
	req.Body = body
	req.ContentLength = int64(len("upload part"))
	_, err = transport.RoundTrip(req)
	require.ErrorContains(t, err, "token unavailable")
	require.True(t, body.closed)
}

func TestDPoPTransport_ClosesBodyOnProofError(t *testing.T) {
	rawKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	// Without an alg the key cannot sign, so proof generation fails.
	key, err := jwk.FromRaw(rawKey)
	require.NoError(t, err)
	transport := &DPoPTransport{DPoPKey: key, TokenSource: &mockTokenSource{token: "t"}}
	body := &trackedReadCloser{Reader: strings.NewReader("upload part")}
	req, err := http.NewRequest(http.MethodPut, "https://storage.invalid/part", nil)
	require.NoError(t, err)
	req.Body = body
	req.ContentLength = int64(len("upload part"))
	// A GetBody skips bufferRequestBody, which would otherwise close body itself;
	// only RoundTrip's deferred close can then mark it closed.
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("upload part")), nil
	}
	_, err = transport.RoundTrip(req)
	require.ErrorContains(t, err, "failed to add DPoP proof")
	require.True(t, body.closed)
}

func TestDPoPTransport_NilKeyClosesBody(t *testing.T) {
	transport := &DPoPTransport{}
	body := &trackedReadCloser{Reader: strings.NewReader("upload part")}
	req, err := http.NewRequest(http.MethodPut, "https://storage.invalid/part", nil)
	require.NoError(t, err)
	req.Body = body
	_, err = transport.RoundTrip(req)
	require.Error(t, err)
	require.True(t, body.closed)
}

func TestDPoPTransport_UsesExistingGetBody(t *testing.T) {
	key := generateTestKey(t)
	var calls int
	var original io.ReadCloser
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			require.Equal(t, original, r.Body, "replayable body should be passed through")
		}
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, "replayable", string(body))
		require.NoError(t, r.Body.Close())
		resp := emptyResponse(r, http.StatusOK)
		if calls == 1 {
			resp.StatusCode = http.StatusUnauthorized
			resp.Header.Set("DPoP-Nonce", "challenge")
		}
		return resp, nil
	})
	transport := &DPoPTransport{Base: base, DPoPKey: key, TokenSource: &mockTokenSource{token: "dpop-token"}}
	req, err := http.NewRequest(http.MethodPut, "https://storage.invalid/part", strings.NewReader("replayable"))
	require.NoError(t, err)
	require.NotNil(t, req.GetBody)
	original = req.Body
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, 2, calls)
}

func TestBufferRequestBodyLengths(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		length int64
	}{
		{"exact", "abc", 3},
		{"short", "abc", 5},
		{"long", "abc", 1},
		{"zero", "abc", 0},
		{"unknown", "abc", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, "https://example.com", nil)
			require.NoError(t, err)
			req.Body = io.NopCloser(strings.NewReader(tc.body))
			req.ContentLength = tc.length
			require.NoError(t, bufferRequestBody(req))
			if tc.length < 0 {
				require.Nil(t, req.GetBody)
				return
			}
			for _, body := range []io.ReadCloser{req.Body, func() io.ReadCloser {
				body, getErr := req.GetBody()
				require.NoError(t, getErr)
				return body
			}()} {
				got, readErr := io.ReadAll(body)
				require.NoError(t, readErr)
				require.Equal(t, tc.body, string(got))
				require.NoError(t, body.Close())
			}
		})
	}
}

type errReader struct {
	data []byte
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

type errCloser struct {
	io.Reader
	closeErr error
	closed   bool
}

func (c *errCloser) Close() error {
	c.closed = true
	return c.closeErr
}

func TestBufferRequestBodyErrors(t *testing.T) {
	readErr := errors.New("read failed")
	closeErr := errors.New("close failed")
	for _, tc := range []struct {
		name    string
		body    *errCloser
		length  int64
		wantErr error
		wantMsg string
	}{
		{"read error within length", &errCloser{Reader: &errReader{data: []byte("ab"), err: readErr}}, 5, readErr, "buffering DPoP request body"},
		{"read error past length", &errCloser{Reader: &errReader{data: []byte("abc"), err: readErr}}, 2, readErr, "buffering DPoP request body"},
		{"read error unknown length", &errCloser{Reader: &errReader{data: []byte("abc"), err: readErr}}, 0, readErr, "buffering DPoP request body"},
		{"close error", &errCloser{Reader: strings.NewReader("abc"), closeErr: closeErr}, 3, closeErr, "closing DPoP request body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, "https://example.com", nil)
			require.NoError(t, err)
			req.Body = tc.body
			req.ContentLength = tc.length
			err = bufferRequestBody(req)
			require.ErrorIs(t, err, tc.wantErr)
			require.ErrorContains(t, err, tc.wantMsg)
			require.True(t, tc.body.closed)
			require.Equal(t, http.NoBody, req.Body)
			require.Nil(t, req.GetBody)
		})
	}
}

// TestDPoPTransport_DPoPCredentialSourceSignsProof verifies that a credential
// source reporting the DPoP scheme keeps the full sender-constrained behavior:
// a proof with an ath claim and Authorization: DPoP.
func TestDPoPTransport_DPoPCredentialSourceSignsProof(t *testing.T) {
	key := generateTestKey(t)
	ts := &mockCredentialTokenSource{
		mockTokenSource: mockTokenSource{token: "dpop-access-token"},
		tokenType:       TokenTypeDPoP,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.True(t, strings.HasPrefix(r.Header.Get("Authorization"), "DPoP "), "Authorization = %q, want DPoP scheme", r.Header.Get("Authorization"))

		publicKey, err := key.PublicKey()
		if !assert.NoError(t, err, "failed to get public key") {
			return
		}
		token, ok := parseDPoPProof(t, r.Header.Get("DPoP"), publicKey)
		if !ok {
			return
		}
		if ath, athOK := token.Get("ath"); assert.True(t, athOK, "DPoP request proof should carry ath") {
			expected := sha256.Sum256([]byte("dpop-access-token"))
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(expected[:]), ath, "ath claim")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: ts}
	client := &http.Client{Transport: transport}

	resp, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "final status")
}

// TestDPoPTransport_BearerStripsInheritedProof verifies the bearer path drops any
// DPoP header already present on the request, so a retry clone (which inherits the
// prior attempt's headers) can never send a bearer token alongside a stale proof.
func TestDPoPTransport_BearerStripsInheritedProof(t *testing.T) {
	key := generateTestKey(t)
	transport := &DPoPTransport{
		Base:    http.DefaultTransport,
		DPoPKey: key,
		TokenSource: &mockCredentialTokenSource{
			mockTokenSource: mockTokenSource{token: "bearer-access-token"},
			tokenType:       TokenTypeBearer,
		},
	}

	req, err := http.NewRequest(http.MethodGet, "https://example.com/resource", nil)
	require.NoError(t, err, "create request")
	req.Header.Set("DPoP", "stale-proof")

	require.NoError(t, transport.addDPoPProof(req, "", false, AccessTokenCredential{Token: "bearer-access-token", Type: TokenTypeBearer}), "addDPoPProof")
	assert.Empty(t, req.Header.Get("DPoP"), "inherited DPoP proof should be stripped for a bearer request")
	assert.Equal(t, "Bearer bearer-access-token", req.Header.Get("Authorization"), "Authorization header")
}

func mustReq(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	require.NoError(t, err, "create request")
	return req
}

// TestNormalizeURI exercises the RFC 9449 HTTP URI normalization directly so that
// default-port stripping, scheme/host lowercasing, and query/fragment removal are
// each asserted (the integration test only checks the path substring).
func TestNormalizeURI(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{"https default port stripped", "https://example.com:443/path", "https://example.com/path"},
		{"http default port stripped", "http://example.com:80/path", "http://example.com/path"},
		{"https non-default port kept", "https://example.com:8443/path", "https://example.com:8443/path"},
		{"http non-default port kept", "http://example.com:8080/path", "http://example.com:8080/path"},
		{"scheme and host lowercased, path preserved", "HTTPS://EXAMPLE.COM/Path", "https://example.com/Path"},
		{"escaped reserved path preserved", "https://example.com/a%2Fb", "https://example.com/a%2Fb"},
		{"query and fragment dropped", "https://example.com/p?a=b#frag", "https://example.com/p"},
		{"empty path normalized to slash", "https://example.com", "https://example.com/"},
		{"uppercase host with default port", "HTTPS://EXAMPLE.COM:443/Path", "https://example.com/Path"},
		{"ipv6 default port stripped", "https://[::1]:443/path", "https://[::1]/path"},
		{"ipv6 non-default port kept", "https://[::1]:8443/path", "https://[::1]:8443/path"},
		{"ipv6 literal ending in 443 kept", "https://[fe80::443]/path", "https://[fe80::443]/path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			require.NoErrorf(t, err, "parse %q", tt.url)
			assert.Equalf(t, tt.want, normalizeURI(u), "normalizeURI(%q)", tt.url)
		})
	}
}

// TestGetOrigin exercises origin extraction, ensuring default ports are stripped
// (so a URL with an explicit :443 shares a nonce-cache key with one without) and
// IPv6 literals keep their brackets.
func TestGetOrigin(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{"no port", "https://example.com/path", "https://example.com"},
		{"default https port stripped", "https://example.com:443/path", "https://example.com"},
		{"default http port stripped", "http://example.com:80/path", "http://example.com"},
		{"non-default port kept", "https://example.com:8443/path", "https://example.com:8443"},
		{"scheme and host lowercased", "HTTPS://EXAMPLE.COM:443/p", "https://example.com"},
		{"ipv6 default port stripped", "https://[::1]:443/path", "https://[::1]"},
		{"ipv6 non-default port kept", "https://[::1]:8443/path", "https://[::1]:8443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			require.NoErrorf(t, err, "parse %q", tt.url)
			assert.Equalf(t, tt.want, getOrigin(u), "getOrigin(%q)", tt.url)
		})
	}
}

// TestIsTokenEndpointRequest_PortNormalization confirms token-endpoint detection
// treats an explicit default port as equivalent to no port.
func TestIsTokenEndpointRequest_PortNormalization(t *testing.T) {
	transport := &DPoPTransport{TokenEndpoint: "https://example.com/token"}

	withPort, err := url.Parse("https://example.com:443/token")
	require.NoError(t, err, "parse url with port")
	assert.True(t, transport.isTokenEndpointRequest(withPort), "explicit :443 should match configured endpoint")

	other, err := url.Parse("https://example.com/other")
	require.NoError(t, err, "parse url with different path")
	assert.False(t, transport.isTokenEndpointRequest(other), "different path should not match")
}

// TestDPoPTransport_TokenSourceErrorAborts verifies that a token-fetch failure
// aborts the request with an error and never reaches the network — DPoP auth must
// fail closed rather than send a proof bound to no access token.
func TestDPoPTransport_TokenSourceErrorAborts(t *testing.T) {
	key := generateTestKey(t)
	ts := &mockTokenSource{err: errors.New("token fetch failed")}

	var called int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&called, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: ts}
	client := &http.Client{Transport: transport}

	resp, err := client.Do(mustReq(t, server.URL))
	if err == nil {
		resp.Body.Close()
		require.Fail(t, "expected error when token source fails, got nil")
	}
	assert.Zero(t, atomic.LoadInt32(&called), "server should not be called when token fetch fails")
}

// TestDPoPTransport_NoRetryOnPlain401 verifies that a 401 without a DPoP-Nonce
// header (a genuine auth failure) is propagated unchanged and not retried.
func TestDPoPTransport_NoRetryOnPlain401(t *testing.T) {
	key := generateTestKey(t)
	var callCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&callCount, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: &mockTokenSource{token: "t"}}
	client := &http.Client{Transport: transport}

	resp, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "status")
	assert.Equal(t, int32(1), atomic.LoadInt32(&callCount), "expected exactly 1 call (no retry)")
}

// TestDPoPTransport_TokenEndpointNonceRetryOn400 verifies the RFC 9449 §8 case
// for the authorization server: the token endpoint challenges a missing nonce
// with 400 (not 401) plus a DPoP-Nonce header, and the transport must retry once
// with the supplied nonce. TokenEndpoint is set so the request is treated as a
// token request (no ath claim), mirroring the otdfctl validation flow.
func TestDPoPTransport_TokenEndpointNonceRetryOn400(t *testing.T) {
	key := generateTestKey(t)
	const nonce = "as-issued-nonce"

	var callCount int32
	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&callCount, 1)

		publicKey, err := key.PublicKey()
		if !assert.NoError(t, err, "failed to get public key") {
			return
		}
		token, parsed := parseDPoPProof(t, r.Header.Get("DPoP"), publicKey)
		if !parsed {
			return
		}
		// Token-endpoint requests never carry an ath claim.
		_, hasATH := token.Get("ath")
		assert.False(t, hasATH, "token endpoint proof must not carry ath")

		if n == 1 {
			_, ok := token.Get("nonce")
			assert.False(t, ok, "first request should not carry a nonce")
			w.Header().Set("DPoP-Nonce", nonce)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if nonceVal, ok := token.Get("nonce"); assert.True(t, ok, "retry missing nonce claim") {
			assert.Equal(t, nonce, nonceVal, "nonce claim")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	serverURL = server.URL

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenEndpoint: serverURL}
	client := &http.Client{Transport: transport}

	resp, err := client.Do(mustReq(t, serverURL))
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "final status")
	assert.Equal(t, int32(2), atomic.LoadInt32(&callCount), "expected 2 calls (initial 400 + retry)")
}

// TestDPoPTransport_NilKeyErrors verifies the zero-value / direct-construction
// guard: RoundTrip returns an error instead of nil-panicking when DPoPKey is nil.
func TestDPoPTransport_NilKeyErrors(t *testing.T) {
	transport := &DPoPTransport{Base: http.DefaultTransport}
	client := &http.Client{Transport: transport}

	_, err := client.Do(mustReq(t, "http://example.com"))
	require.Error(t, err, "expected an error when the DPoP key is nil")
}

// TestNewDPoPHTTPClient_InvalidTokenEndpoint verifies the constructor rejects an
// unparseable token endpoint rather than silently misclassifying token requests.
func TestNewDPoPHTTPClient_InvalidTokenEndpoint(t *testing.T) {
	key := generateTestKey(t)

	_, err := NewDPoPHTTPClient(nil, key, nil, "://missing-scheme")
	require.Error(t, err, "expected an error for an unparseable token endpoint")
}

// TestDPoPTransport_NoRetryOnPlain400 verifies that a 400 without a DPoP-Nonce
// header (an ordinary bad request) is propagated unchanged and not retried.
func TestDPoPTransport_NoRetryOnPlain400(t *testing.T) {
	key := generateTestKey(t)
	var callCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&callCount, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: &mockTokenSource{token: "t"}}
	client := &http.Client{Transport: transport}

	resp, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "request failed")
	defer resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "status")
	assert.Equal(t, int32(1), atomic.LoadInt32(&callCount), "expected exactly 1 call (no retry)")
}

// slowClientTokenSource fetches from url using the client the transport supplies,
// so a test can assert the transport applies its configured timeout to the
// internal access-token fetch.
type slowClientTokenSource struct{ url string }

func (s *slowClientTokenSource) AccessToken(_ context.Context, client *http.Client) (AccessToken, error) {
	resp, err := client.Get(s.url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	return AccessToken("token"), nil
}

func (s *slowClientTokenSource) MakeToken(_ func(jwk.Key) ([]byte, error)) ([]byte, error) {
	return nil, nil
}

// TestDPoPTransport_TokenFetchHonorsClientTimeout verifies that NewDPoPHTTPClient
// propagates the base client's Timeout to the internal access-token fetch, so a
// hung IdP cannot stall a resource request indefinitely.
func TestDPoPTransport_TokenFetchHonorsClientTimeout(t *testing.T) {
	key := generateTestKey(t)

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer resource.Close()

	base := &http.Client{Timeout: 50 * time.Millisecond}
	client, err := NewDPoPHTTPClient(base, key, &slowClientTokenSource{url: slow.URL}, "")
	require.NoError(t, err, "failed to build DPoP client")

	_, err = client.Do(mustReq(t, resource.URL))
	require.Error(t, err, "expected the token fetch to hit the configured timeout")
}

// TestDPoPTransport_NoRetryWhenNonceUnchanged verifies the loop-prevention guard:
// when the server returns a 401 echoing the nonce the client already sent, the
// transport does not retry.
func TestDPoPTransport_NoRetryWhenNonceUnchanged(t *testing.T) {
	key := generateTestKey(t)
	const nonce = "stable-nonce"
	var callCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&callCount, 1)
		w.Header().Set("DPoP-Nonce", nonce)
		if n == 1 {
			// Prime the client's nonce cache via a successful response.
			w.WriteHeader(http.StatusOK)
			return
		}
		// Second request already carries this nonce; returning it again must not retry.
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: &mockTokenSource{token: "t"}}
	client := &http.Client{Transport: transport}

	resp1, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "first request failed")
	resp1.Body.Close()

	resp2, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "second request failed")
	resp2.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode, "status")
	assert.Equal(t, int32(2), atomic.LoadInt32(&callCount), "expected 2 calls (no retry on unchanged nonce)")
}

// TestDPoPTransport_RetryOnRotatedNonce verifies that when the server rotates its
// nonce (returns a 401 with a nonce different from the cached one), the transport
// retries with the fresh nonce — the RFC 9449 §8 case the original guard missed.
func TestDPoPTransport_RetryOnRotatedNonce(t *testing.T) {
	key := generateTestKey(t)
	const (
		nonce1 = "nonce-1"
		nonce2 = "nonce-2"
	)
	var callCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&callCount, 1) {
		case 1:
			w.Header().Set("DPoP-Nonce", nonce1) // prime cache via success
			w.WriteHeader(http.StatusOK)
		case 2:
			w.Header().Set("DPoP-Nonce", nonce2) // rotate with a challenge
			w.WriteHeader(http.StatusUnauthorized)
		default:
			pub, err := key.PublicKey()
			assert.NoError(t, err, "public key")
			tok, ok := parseDPoPProof(t, r.Header.Get("DPoP"), pub)
			if !ok {
				return
			}
			got, _ := tok.Get("nonce")
			assert.Equalf(t, nonce2, got, "retry nonce")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: &mockTokenSource{token: "t"}}
	client := &http.Client{Transport: transport}

	resp1, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "first request failed")
	resp1.Body.Close()

	resp2, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "second request failed")
	resp2.Body.Close()
	assert.Equal(t, http.StatusOK, resp2.StatusCode, "status after rotated-nonce retry")
	assert.Equal(t, int32(3), atomic.LoadInt32(&callCount), "expected 3 calls (prime + challenge + retry)")
}

// TestDPoPTransport_CachesNonceFromRetrySuccess verifies that a nonce the server
// rotates onto the successful *retry* response is cached and reused by the next
// request. An early return on the retry path would drop it, forcing a fresh
// 401/retry round-trip every time.
func TestDPoPTransport_CachesNonceFromRetrySuccess(t *testing.T) {
	key := generateTestKey(t)
	const (
		challengeNonce = "challenge-nonce"
		rotatedNonce   = "rotated-on-success"
	)
	nonceOf := func(r *http.Request) string {
		pub, err := key.PublicKey()
		// assert (not require) because this runs on the httptest server goroutine,
		// where t.FailNow via require is unsafe.
		assert.NoError(t, err, "public key") //nolint:testifylint // require unsafe off the test goroutine
		tok, ok := parseDPoPProof(t, r.Header.Get("DPoP"), pub)
		if !ok {
			return ""
		}
		got, _ := tok.Get("nonce")
		s, _ := got.(string)
		return s
	}
	var callCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&callCount, 1) {
		case 1:
			// Initial request carries no nonce; challenge for one.
			w.Header().Set("DPoP-Nonce", challengeNonce)
			w.WriteHeader(http.StatusUnauthorized)
		case 2:
			// Retry carries the challenge nonce; succeed but rotate the nonce.
			assert.Equal(t, challengeNonce, nonceOf(r), "retry nonce")
			w.Header().Set("DPoP-Nonce", rotatedNonce)
			w.WriteHeader(http.StatusOK)
		default:
			// Next request must reuse the nonce rotated on the successful retry.
			assert.Equal(t, rotatedNonce, nonceOf(r), "next-request nonce")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: &mockTokenSource{token: "t"}}
	client := &http.Client{Transport: transport}

	resp1, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "first request failed")
	resp1.Body.Close()
	assert.Equal(t, http.StatusOK, resp1.StatusCode, "status after challenge retry")

	resp2, err := client.Do(mustReq(t, server.URL))
	require.NoError(t, err, "second request failed")
	resp2.Body.Close()
	assert.Equal(t, http.StatusOK, resp2.StatusCode, "status")
	assert.Equal(t, int32(3), atomic.LoadInt32(&callCount), "expected 3 calls (challenge + retry + reuse)")
}

// TestDPoPTransport_ConcurrentRequests drives many requests through one shared
// transport so the race detector covers the lazy nonce-map init and nonce cache.
func TestDPoPTransport_ConcurrentRequests(t *testing.T) {
	key := generateTestKey(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("DPoP") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("DPoP-Nonce", "rotating")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport := &DPoPTransport{Base: http.DefaultTransport, DPoPKey: key, TokenSource: &mockTokenSource{token: "t"}}
	client := &http.Client{Transport: transport}

	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			resp, err := client.Do(mustReq(t, server.URL))
			if err != nil {
				errs <- err
				return
			}
			resp.Body.Close()
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err, "concurrent request failed")
	}
}
