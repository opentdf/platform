package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	connectv2 "connectrpc.com/connect/v2"
	"github.com/creasty/defaults"
	"github.com/go-chi/cors"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/opentdf/platform/service/internal/auth"
	"github.com/opentdf/platform/service/internal/auth/authz"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestMergeStringSlices(t *testing.T) {
	tests := []struct {
		name       string
		base       []string
		additional []string
		want       []string
	}{
		{
			name:       "empty additional returns base",
			base:       []string{"A", "B"},
			additional: nil,
			want:       []string{"A", "B"},
		},
		{
			name:       "empty base returns additional",
			base:       nil,
			additional: []string{"A", "B"},
			want:       []string{"A", "B"},
		},
		{
			name:       "merge without duplicates",
			base:       []string{"A", "B"},
			additional: []string{"C", "D"},
			want:       []string{"A", "B", "C", "D"},
		},
		{
			name:       "merge with duplicates removed",
			base:       []string{"A", "B", "C"},
			additional: []string{"B", "D"},
			want:       []string{"A", "B", "C", "D"},
		},
		{
			name:       "both empty returns nil",
			base:       nil,
			additional: nil,
			want:       nil,
		},
		{
			name:       "preserves order - base first then additional",
			base:       []string{"Z", "A"},
			additional: []string{"M", "B"},
			want:       []string{"Z", "A", "M", "B"},
		},
		{
			name:       "deduplicates within base",
			base:       []string{"A", "B", "A"},
			additional: []string{"C"},
			want:       []string{"A", "B", "C"},
		},
		{
			name:       "case sensitive comparison",
			base:       []string{"Accept"},
			additional: []string{"accept", "ACCEPT"},
			want:       []string{"Accept", "accept", "ACCEPT"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mergeStringSlices(tt.base, tt.additional)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNewHTTPServer_PprofRequiresAuthentication(t *testing.T) {
	server, err := newHTTPServer(Config{
		Auth:        auth.Config{Enabled: true},
		EnablePprof: true,
	}, http.NotFoundHandler(), http.NotFoundHandler(), &auth.Authentication{}, logger.CreateTestLogger())
	require.NoError(t, err)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)
	server.Handler.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "missing authorization header")
}

func TestPprofHandler(t *testing.T) {
	fallback := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := pprofHandler(fallback)

	tests := []struct {
		name       string
		target     string
		wantStatus int
	}{
		{
			name:       "serves profiling index",
			target:     "/debug/pprof/",
			wantStatus: http.StatusOK,
		},
		{
			name:       "rejects long CPU profile",
			target:     "/debug/pprof/profile?seconds=31",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "rejects long trace",
			target:     "/debug/pprof/trace?seconds=30.1",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "rejects long delta profile",
			target:     "/debug/pprof/goroutine?seconds=60",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "preserves invalid duration default",
			target:     "/debug/pprof/?seconds=invalid",
			wantStatus: http.StatusOK,
		},
		{
			name:       "passes through non-profiling request",
			target:     "/healthz",
			wantStatus: http.StatusNoContent,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.target, nil)

			handler.ServeHTTP(recorder, request)

			assert.Equal(t, test.wantStatus, recorder.Code)
		})
	}
}

func TestPprofHandlerRejectsBodyDuration(t *testing.T) {
	fallback := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := pprofHandler(fallback)

	t.Run("URL encoded", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodPost, "/debug/pprof/profile", strings.NewReader("seconds=31"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recorder := httptest.NewRecorder()

		handler.ServeHTTP(recorder, request)

		assert.Equal(t, http.StatusBadRequest, recorder.Code)
	})

	t.Run("multipart", func(t *testing.T) {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		require.NoError(t, writer.WriteField("seconds", "31"))
		require.NoError(t, writer.Close())

		request := httptest.NewRequest(http.MethodPost, "/debug/pprof/trace", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		recorder := httptest.NewRecorder()

		handler.ServeHTTP(recorder, request)

		assert.Equal(t, http.StatusBadRequest, recorder.Code)
	})
}

func TestPprofHandlerRejectsOversizedBody(t *testing.T) {
	fallback := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := pprofHandler(fallback)

	t.Run("URL encoded", func(t *testing.T) {
		body := "seconds=1&padding=" + strings.Repeat("x", int(maxPprofFormBodyBytes))
		request := httptest.NewRequest(http.MethodPost, "/debug/pprof/profile", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recorder := httptest.NewRecorder()

		handler.ServeHTTP(recorder, request)

		assert.Equal(t, http.StatusRequestEntityTooLarge, recorder.Code)
	})

	t.Run("multipart", func(t *testing.T) {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		require.NoError(t, writer.WriteField("seconds", "1"))
		require.NoError(t, writer.WriteField("padding", strings.Repeat("x", int(maxPprofFormBodyBytes))))
		require.NoError(t, writer.Close())

		request := httptest.NewRequest(http.MethodPost, "/debug/pprof/trace", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		recorder := httptest.NewRecorder()

		handler.ServeHTTP(recorder, request)

		assert.Equal(t, http.StatusRequestEntityTooLarge, recorder.Code)
	})
}

func TestPprofHandlerPreservesSymbolPostBody(t *testing.T) {
	programCounter := reflect.ValueOf(TestPprofHandlerPreservesSymbolPostBody).Pointer()
	request := httptest.NewRequest(http.MethodPost, "/debug/pprof/symbol", strings.NewReader(fmt.Sprintf("%#x", programCounter)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()

	pprofHandler(http.NotFoundHandler()).ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "TestPprofHandlerPreservesSymbolPostBody")
}

func Test_OpenTDFServer_RegisterReflectionHandlers_Enabled_RegistersOnlyExternalHandlers(t *testing.T) {
	server := newReflectionTestServer(t, true)

	assertReflectionHandlerRegistration(t, server.ConnectRPC.Mux, true)
	assertReflectionHandlerRegistration(t, server.ConnectRPCInProcess.Mux, false)
}

func Test_OpenTDFServer_RegisterReflectionHandlers_Disabled_RegistersNoReflectionHandlers(t *testing.T) {
	server := newReflectionTestServer(t, false)

	assertReflectionHandlerRegistration(t, server.ConnectRPC.Mux, false)
	assertReflectionHandlerRegistration(t, server.ConnectRPCInProcess.Mux, false)
}

func newReflectionTestServer(t *testing.T, reflectionEnabled bool) *OpenTDFServer {
	t.Helper()

	server, err := NewOpenTDFServer(Config{
		GRPC: GRPCConfig{ReflectionEnabled: reflectionEnabled},
	}, logger.CreateTestLogger(), nil)
	require.NoError(t, err)

	server.registerReflectionHandlers()
	return server
}

func assertReflectionHandlerRegistration(t *testing.T, mux *http.ServeMux, wantRegistered bool) {
	t.Helper()

	reflectionPaths := []string{
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
	}

	for _, path := range reflectionPaths {
		request := httptest.NewRequest(http.MethodPost, path, nil)
		_, pattern := mux.Handler(request)
		assert.Equal(t, wantRegistered, pattern != "", "unexpected registration for %s", path)
	}
}

func TestCORSConfig_EffectiveMethods(t *testing.T) {
	tests := []struct {
		name string
		cfg  CORSConfig
		want []string
	}{
		{
			name: "no additional methods",
			cfg: CORSConfig{
				AllowedMethods:    []string{"GET", "POST"},
				AdditionalMethods: nil,
			},
			want: []string{"GET", "POST"},
		},
		{
			name: "with additional methods",
			cfg: CORSConfig{
				AllowedMethods:    []string{"GET", "POST"},
				AdditionalMethods: []string{"PUT", "DELETE"},
			},
			want: []string{"GET", "POST", "PUT", "DELETE"},
		},
		{
			name: "additional methods with duplicate",
			cfg: CORSConfig{
				AllowedMethods:    []string{"GET", "POST", "PUT"},
				AdditionalMethods: []string{"PUT", "DELETE"},
			},
			want: []string{"GET", "POST", "PUT", "DELETE"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.cfg.EffectiveMethods()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestMergeHeaderSlices(t *testing.T) {
	tests := []struct {
		name       string
		base       []string
		additional []string
		want       []string
	}{
		{
			name:       "empty additional returns base",
			base:       []string{"Authorization", "Content-Type"},
			additional: nil,
			want:       []string{"Authorization", "Content-Type"},
		},
		{
			name:       "empty base returns additional",
			base:       nil,
			additional: []string{"Authorization", "Content-Type"},
			want:       []string{"Authorization", "Content-Type"},
		},
		{
			name:       "merge without duplicates",
			base:       []string{"Authorization"},
			additional: []string{"Content-Type"},
			want:       []string{"Authorization", "Content-Type"},
		},
		{
			name:       "case-insensitive deduplication preserves first occurrence",
			base:       []string{"Authorization"},
			additional: []string{"authorization", "AUTHORIZATION"},
			want:       []string{"Authorization"},
		},
		{
			name:       "mixed case duplicates - base wins",
			base:       []string{"Content-Type", "Accept"},
			additional: []string{"content-type", "X-Custom"},
			want:       []string{"Content-Type", "Accept", "X-Custom"},
		},
		{
			name:       "both empty returns nil",
			base:       nil,
			additional: nil,
			want:       nil,
		},
		{
			name:       "preserves order - base first then additional",
			base:       []string{"X-First", "X-Second"},
			additional: []string{"X-Third", "X-Fourth"},
			want:       []string{"X-First", "X-Second", "X-Third", "X-Fourth"},
		},
		{
			name:       "deduplicates within base (case-insensitive)",
			base:       []string{"Accept", "accept", "ACCEPT"},
			additional: []string{"Content-Type"},
			want:       []string{"Accept", "Content-Type"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mergeHeaderSlices(tt.base, tt.additional)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCORSConfig_EffectiveHeaders(t *testing.T) {
	tests := []struct {
		name string
		cfg  CORSConfig
		want []string
	}{
		{
			name: "no additional headers",
			cfg: CORSConfig{
				AllowedHeaders:    []string{"Authorization", "Content-Type"},
				AdditionalHeaders: nil,
			},
			want: []string{"Authorization", "Content-Type"},
		},
		{
			name: "with additional headers",
			cfg: CORSConfig{
				AllowedHeaders:    []string{"Authorization", "Content-Type"},
				AdditionalHeaders: []string{"X-Custom-Header"},
			},
			want: []string{"Authorization", "Content-Type", "X-Custom-Header"},
		},
		{
			name: "additional header already in base is deduplicated",
			cfg: CORSConfig{
				AllowedHeaders:    []string{"Authorization", "Content-Type"},
				AdditionalHeaders: []string{"X-Custom", "Content-Type"},
			},
			want: []string{"Authorization", "Content-Type", "X-Custom"},
		},
		{
			name: "case-insensitive deduplication - base casing preserved",
			cfg: CORSConfig{
				AllowedHeaders:    []string{"Authorization", "Content-Type"},
				AdditionalHeaders: []string{"authorization", "content-type", "X-New"},
			},
			want: []string{"Authorization", "Content-Type", "X-New"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.cfg.EffectiveHeaders()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCORSConfig_EffectiveExposedHeaders(t *testing.T) {
	tests := []struct {
		name string
		cfg  CORSConfig
		want []string
	}{
		{
			name: "no additional exposed headers",
			cfg: CORSConfig{
				ExposedHeaders:           []string{"Link"},
				AdditionalExposedHeaders: nil,
			},
			want: []string{"Link"},
		},
		{
			name: "with additional exposed headers",
			cfg: CORSConfig{
				ExposedHeaders:           []string{"Link"},
				AdditionalExposedHeaders: []string{"X-Custom-Exposed"},
			},
			want: []string{"Link", "X-Custom-Exposed"},
		},
		{
			name: "empty base with additional",
			cfg: CORSConfig{
				ExposedHeaders:           nil,
				AdditionalExposedHeaders: []string{"X-Custom-Exposed"},
			},
			want: []string{"X-Custom-Exposed"},
		},
		{
			name: "case-insensitive deduplication for exposed headers",
			cfg: CORSConfig{
				ExposedHeaders:           []string{"Link", "X-Request-Id"},
				AdditionalExposedHeaders: []string{"link", "x-request-id", "X-New-Header"},
			},
			want: []string{"Link", "X-Request-Id", "X-New-Header"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.cfg.EffectiveExposedHeaders()
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestCORSMiddleware_WildcardOrigin tests that the CORS middleware correctly handles
// wildcard origin configuration with credentials enabled. Per CORS spec, when
// credentials are allowed, the response must reflect the actual origin, not "*".
func TestCORSMiddleware_WildcardOrigin(t *testing.T) {
	// Configure CORS the same way as newHTTPServer does
	cfg := CORSConfig{
		Enabled:          true,
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           3600,
	}

	// Create the CORS handler using the same pattern as server.go
	corsHandler := cors.New(cors.Options{
		AllowOriginFunc: func(_ *http.Request, origin string) bool {
			for _, allowedOrigin := range cfg.AllowedOrigins {
				if allowedOrigin == "*" {
					return true
				}
				if strings.EqualFold(origin, allowedOrigin) {
					return true
				}
			}
			return false
		},
		AllowedMethods:   cfg.EffectiveMethods(),
		AllowedHeaders:   cfg.EffectiveHeaders(),
		ExposedHeaders:   cfg.EffectiveExposedHeaders(),
		AllowCredentials: cfg.AllowCredentials,
		MaxAge:           cfg.MaxAge,
	})

	// Create a simple handler wrapped with CORS
	handler := corsHandler.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	tests := []struct {
		name           string
		origin         string
		method         string
		requestHeaders string
		wantOrigin     string
		wantCreds      string
	}{
		{
			name:           "preflight from localhost:3000",
			origin:         "http://localhost:3000",
			method:         http.MethodOptions,
			requestHeaders: "authorization,content-type",
			wantOrigin:     "http://localhost:3000",
			wantCreds:      "true",
		},
		{
			name:           "preflight from example.com",
			origin:         "https://example.com",
			method:         http.MethodOptions,
			requestHeaders: "authorization",
			wantOrigin:     "https://example.com",
			wantCreds:      "true",
		},
		{
			name:           "preflight from arbitrary origin",
			origin:         "https://any-site.io",
			method:         http.MethodOptions,
			requestHeaders: "content-type",
			wantOrigin:     "https://any-site.io",
			wantCreds:      "true",
		},
		{
			name:       "actual request from localhost",
			origin:     "http://localhost:3000",
			method:     http.MethodGet,
			wantOrigin: "http://localhost:3000",
			wantCreds:  "true",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/test", nil)
			req.Header.Set("Origin", tt.origin)
			if tt.method == http.MethodOptions {
				req.Header.Set("Access-Control-Request-Method", "POST")
				if tt.requestHeaders != "" {
					req.Header.Set("Access-Control-Request-Headers", tt.requestHeaders)
				}
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			// Verify origin is reflected back (not "*" since credentials are enabled)
			gotOrigin := rr.Header().Get("Access-Control-Allow-Origin")
			require.Equal(t, tt.wantOrigin, gotOrigin,
				"Origin should be reflected back, not '*', when credentials are enabled")

			// Verify credentials header
			gotCreds := rr.Header().Get("Access-Control-Allow-Credentials")
			require.Equal(t, tt.wantCreds, gotCreds)

			// For preflight, verify allowed headers
			if tt.method == http.MethodOptions {
				gotHeaders := rr.Header().Get("Access-Control-Allow-Headers")
				require.NotEmpty(t, gotHeaders, "Preflight should include allowed headers")
			}
		})
	}
}

// TestCORSMiddleware_WildcardWithSpecificOrigins tests that wildcard takes precedence
// when mixed with specific origins - all origins are allowed if "*" is in the list.
func TestCORSMiddleware_WildcardWithSpecificOrigins(t *testing.T) {
	cfg := CORSConfig{
		AllowedOrigins:   []string{"https://specific.com", "*", "https://another.com"},
		AllowedMethods:   []string{"GET", "POST"},
		AllowedHeaders:   []string{"Authorization"},
		AllowCredentials: true,
	}

	corsHandler := cors.New(cors.Options{
		AllowOriginFunc: func(_ *http.Request, origin string) bool {
			for _, allowedOrigin := range cfg.AllowedOrigins {
				if allowedOrigin == "*" {
					return true
				}
				if strings.EqualFold(origin, allowedOrigin) {
					return true
				}
			}
			return false
		},
		AllowedMethods:   cfg.AllowedMethods,
		AllowedHeaders:   cfg.AllowedHeaders,
		AllowCredentials: cfg.AllowCredentials,
	})

	handler := corsHandler.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// When "*" is in the list, ANY origin should be allowed
	tests := []struct {
		name       string
		origin     string
		wantOrigin string
	}{
		{
			name:       "specific origin still works",
			origin:     "https://specific.com",
			wantOrigin: "https://specific.com",
		},
		{
			name:       "random origin allowed due to wildcard",
			origin:     "https://random-site.io",
			wantOrigin: "https://random-site.io",
		},
		{
			name:       "evil origin also allowed due to wildcard",
			origin:     "https://evil.com",
			wantOrigin: "https://evil.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodOptions, "/test", nil)
			req.Header.Set("Origin", tt.origin)
			req.Header.Set("Access-Control-Request-Method", "GET")

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			gotOrigin := rr.Header().Get("Access-Control-Allow-Origin")
			assert.Equal(t, tt.wantOrigin, gotOrigin,
				"Wildcard in list should allow ALL origins")
		})
	}
}

// TestCORSMiddleware_SpecificOrigins tests CORS with specific origin list (not wildcard)
func TestCORSMiddleware_SpecificOrigins(t *testing.T) {
	cfg := CORSConfig{
		Enabled:          true,
		AllowedOrigins:   []string{"https://allowed.com", "https://also-allowed.com"},
		AllowedMethods:   []string{"GET", "POST"},
		AllowedHeaders:   []string{"Authorization"},
		AllowCredentials: true,
	}

	corsHandler := cors.New(cors.Options{
		AllowOriginFunc: func(_ *http.Request, origin string) bool {
			for _, allowedOrigin := range cfg.AllowedOrigins {
				if allowedOrigin == "*" {
					return true
				}
				if strings.EqualFold(origin, allowedOrigin) {
					return true
				}
			}
			return false
		},
		AllowedMethods:   cfg.AllowedMethods,
		AllowedHeaders:   cfg.AllowedHeaders,
		AllowCredentials: cfg.AllowCredentials,
	})

	handler := corsHandler.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	tests := []struct {
		name       string
		origin     string
		wantOrigin string
	}{
		{
			name:       "allowed origin",
			origin:     "https://allowed.com",
			wantOrigin: "https://allowed.com",
		},
		{
			name:       "also allowed origin",
			origin:     "https://also-allowed.com",
			wantOrigin: "https://also-allowed.com",
		},
		{
			name:       "disallowed origin - no CORS headers",
			origin:     "https://evil.com",
			wantOrigin: "", // No Access-Control-Allow-Origin header
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodOptions, "/test", nil)
			req.Header.Set("Origin", tt.origin)
			req.Header.Set("Access-Control-Request-Method", "GET")

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			gotOrigin := rr.Header().Get("Access-Control-Allow-Origin")
			assert.Equal(t, tt.wantOrigin, gotOrigin)
		})
	}
}

// noopInterceptor returns a connect.UnaryInterceptorFunc that passes through.
func noopInterceptor() connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return next(ctx, req)
		}
	})
}

func noopServerInterceptor() connectv2.ServerInterceptor {
	return func(next connectv2.ServerFunc) connectv2.ServerFunc { return next }
}

// testConnectRPCInterceptors builds newConnectRPC inputs with no-op v2 forms
// for each v1 interceptor.
func testConnectRPCInterceptors(authInts, extraInts []connect.Interceptor) connectRPCInterceptors {
	ints := connectRPCInterceptors{
		auth:        authInts,
		requestIP:   noopInterceptor(),
		requestIPV2: noopServerInterceptor(),
	}
	for range authInts {
		ints.authV2 = append(ints.authV2, noopServerInterceptor())
	}
	for i, extra := range extraInts {
		ints.extras = append(ints.extras, ExtraInterceptor{Name: strconv.Itoa(i), V1: extra, V2: noopServerInterceptor()})
	}
	return ints
}

func TestNewConnectRPC(t *testing.T) {
	testLogger := logger.CreateTestLogger()

	tests := []struct {
		name            string
		authEnabled     bool
		authInts        []connect.Interceptor
		extraInts       []connect.Interceptor
		wantErr         bool
		wantIntLen      int
		wantDescription string
	}{
		{
			name:            "auth enabled with extras",
			authEnabled:     true,
			authInts:        []connect.Interceptor{noopInterceptor(), noopInterceptor()},
			extraInts:       []connect.Interceptor{noopInterceptor(), noopInterceptor()},
			wantIntLen:      4,
			wantDescription: "1 trace + 1 auth group + 1 validation/audit + 1 extras",
		},
		{
			name:            "auth enabled no extras",
			authEnabled:     true,
			authInts:        []connect.Interceptor{noopInterceptor(), noopInterceptor()},
			extraInts:       nil,
			wantIntLen:      3,
			wantDescription: "1 trace + 1 auth group + 1 validation/audit",
		},
		{
			name:            "auth disabled no extras",
			authEnabled:     false,
			extraInts:       nil,
			wantIntLen:      2,
			wantDescription: "1 trace + 1 validation/audit only",
		},
		{
			name:            "auth disabled with extras",
			authEnabled:     false,
			extraInts:       []connect.Interceptor{noopInterceptor()},
			wantIntLen:      3,
			wantDescription: "1 trace + 1 extras + 1 validation/audit",
		},
		{
			name:        "auth enabled but no auth interceptors returns error",
			authEnabled: true,
			extraInts:   nil,
			wantErr:     true,
		},
		{
			name:        "auth enabled with extras but no auth interceptors returns error",
			authEnabled: true,
			extraInts:   []connect.Interceptor{noopInterceptor()},
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{
				Auth: auth.Config{Enabled: tt.authEnabled},
			}

			result, err := newConnectRPC(cfg, testConnectRPCInterceptors(tt.authInts, tt.extraInts), testLogger)
			if tt.wantErr {
				require.Error(t, err)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.NotNil(t, result.Mux, "Mux must be initialized")
			assert.Len(t, result.Interceptors, tt.wantIntLen, tt.wantDescription)
		})
	}
}

func TestNewConnectRPC_InterceptorOrdering(t *testing.T) {
	testLogger := logger.CreateTestLogger()

	var callOrder []string

	makeInterceptor := func(name string) connect.Interceptor {
		return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				callOrder = append(callOrder, name)
				return next(ctx, req)
			}
		})
	}

	tests := []struct {
		name        string
		authEnabled bool
		authInts    []connect.Interceptor
		extras      []connect.Interceptor
		wantOrder   []string
	}{
		{
			name:        "extras run after auth interceptors",
			authEnabled: true,
			authInts:    []connect.Interceptor{makeInterceptor("auth1"), makeInterceptor("auth2")},
			extras:      []connect.Interceptor{makeInterceptor("extra1"), makeInterceptor("extra2")},
			wantOrder:   []string{"auth1", "auth2", "extra1", "extra2"},
		},
		{
			name:        "extras run after defaults without auth",
			authEnabled: false,
			extras:      []connect.Interceptor{makeInterceptor("extra1"), makeInterceptor("extra2")},
			wantOrder:   []string{"extra1", "extra2"},
		},
		{
			name:        "single extra runs after auth",
			authEnabled: true,
			authInts:    []connect.Interceptor{makeInterceptor("auth1"), makeInterceptor("auth2")},
			extras:      []connect.Interceptor{makeInterceptor("extra1")},
			wantOrder:   []string{"auth1", "auth2", "extra1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			callOrder = nil

			cfg := Config{Auth: auth.Config{Enabled: tt.authEnabled}}
			result, err := newConnectRPC(cfg, testConnectRPCInterceptors(tt.authInts, tt.extras), testLogger)
			require.NoError(t, err)

			// Register a minimal unary handler to exercise the interceptor chain
			handler := connect.NewUnaryHandler(
				"/test.v1.TestService/Method",
				func(_ context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
					return connect.NewResponse(&emptypb.Empty{}), nil
				},
				result.Interceptors...,
			)
			result.Mux.Handle("/test.v1.TestService/", handler)

			// Send a connect-protocol unary request
			req := httptest.NewRequest(http.MethodPost, "/test.v1.TestService/Method", strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Connect-Protocol-Version", "1")
			rr := httptest.NewRecorder()
			result.Mux.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, "handler should succeed")
			assert.Equal(t, tt.wantOrder, callOrder,
				"extra interceptors must run after built-in interceptors")
		})
	}
}

func TestRouteConnectRPCRequests_StoresHTTPMethod(t *testing.T) {
	var (
		gotMethod string
		gotOK     bool
	)
	record := func(status int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod, gotOK = auth.HTTPMethodFromContext(r.Context())
			w.WriteHeader(status)
		})
	}
	router := routeConnectRPCRequests(record(http.StatusNoContent), record(http.StatusNotFound))

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			gotMethod, gotOK = "", false
			rr := httptest.NewRecorder()

			router.ServeHTTP(rr, httptest.NewRequest(method, "/test.v1.TestService/Method", nil))

			assert.Equal(t, http.StatusNoContent, rr.Code, "RPC paths route to the Connect handler")
			assert.True(t, gotOK)
			assert.Equal(t, method, gotMethod)
		})
	}

	t.Run("other HTTP routes", func(t *testing.T) {
		gotMethod, gotOK = "", false
		rr := httptest.NewRecorder()

		router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/healthz", nil))

		assert.Equal(t, http.StatusNotFound, rr.Code)
		assert.False(t, gotOK, "only Connect requests carry the stored method")
	})
}

func TestExternalConnectRequestGates(t *testing.T) {
	enabled := Config{Auth: auth.Config{Enabled: true}}

	assert.Empty(t, externalConnectRequestGates(Config{}, &auth.Authentication{}), "auth disabled")
	assert.Empty(t, externalConnectRequestGates(enabled, nil), "no authenticator")
	assert.Len(t, externalConnectRequestGates(enabled, &auth.Authentication{}), 1)
}

// newTestOIDCServer serves OIDC discovery and a signing public key.
func newTestOIDCServer(t *testing.T) *httptest.Server {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := jwk.Import(&private.PublicKey)
	require.NoError(t, err)
	keys := jwk.NewSet()
	require.NoError(t, keys.AddKey(public))
	payload, err := json.Marshal(keys)
	require.NoError(t, err)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, srv.URL, srv.URL+"/jwks")
		case "/jwks":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestNewOpenTDFServer_AuthenticatesConnectRequestsBeforeDecoding(t *testing.T) {
	const procedure = "/test.v1.TestService/Method"
	undecodable := []byte{0xff, 0xff, 0xff, 0xff}

	tests := []struct {
		name        string
		authEnabled bool
		wantStatus  int
	}{
		{"auth enabled rejects before decoding", true, http.StatusUnauthorized},
		{"auth disabled decodes the body", false, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{WellKnownConfigRegister: func(string, any) error { return nil }}
			if tt.authEnabled {
				policyCfg := authz.PolicyConfig{}
				require.NoError(t, defaults.Set(&policyCfg))
				cfg.Auth = auth.Config{
					Enabled: true,
					AuthNConfig: auth.AuthNConfig{
						Issuer:   newTestOIDCServer(t).URL,
						Audience: "test",
						Policy:   policyCfg,
					},
				}
			}
			srv, err := NewOpenTDFServer(cfg, logger.CreateTestLogger(), nil)
			require.NoError(t, err)

			var called atomic.Bool
			newHandler := func(opts []connect.HandlerOption) http.Handler {
				return connect.NewUnaryHandler(
					procedure,
					func(context.Context, *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
						called.Store(true)
						return connect.NewResponse(&emptypb.Empty{}), nil
					},
					opts...,
				)
			}
			srv.ConnectRPC.Mux.Handle("/test.v1.TestService/", newHandler(srv.ConnectRPC.Interceptors))

			req := httptest.NewRequest(http.MethodPost, procedure, bytes.NewReader(undecodable))
			req.Header.Set("Content-Type", "application/proto")
			rr := httptest.NewRecorder()
			srv.HTTPServer.Handler.ServeHTTP(rr, req)

			assert.Equal(t, tt.wantStatus, rr.Code)
			assert.False(t, called.Load())

			// The in-process server keeps decoding before its IPC interceptor.
			ipcReq := httptest.NewRequest(http.MethodPost, procedure, bytes.NewReader(undecodable))
			ipcReq.Header.Set("Content-Type", "application/proto")
			ipcRR := httptest.NewRecorder()
			newHandler(srv.ConnectRPCInProcess.Interceptors).ServeHTTP(ipcRR, ipcReq)

			assert.Equal(t, http.StatusBadRequest, ipcRR.Code)
			assert.False(t, called.Load())
		})
	}
}
