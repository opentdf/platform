package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// LoginWithRecoverablePKCE starts an isolated localhost callback server. Unlike
// the upstream CLI helper it never exits the process, and honors cancellation.
func LoginWithRecoverablePKCE(ctx context.Context, host, clientID string, insecure bool) (*oauth2.Token, error) {
	tok, _, err := LoginWithRecoverablePKCEPinned(ctx, host, clientID, insecure)
	return tok, err
}

// LoginWithRecoverablePKCEPinned returns the verified token endpoint for safe refreshes.
func LoginWithRecoverablePKCEPinned(ctx context.Context, host, clientID string, insecure bool) (*oauth2.Token, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	pc, err := tuiPlatformConfiguration(ctx, host, insecure)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", errors.New("could not read platform authentication configuration")
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	token, err := recoverableCodeFlow(ctx, pc.authzEndpoint, pc.tokenEndpoint, clientID, insecure, insecure || isLoopbackEndpoint(host), openLoginBrowser)
	if err != nil {
		return nil, "", err
	}
	return token, pc.tokenEndpoint, nil
}

func openLoginBrowser(ctx context.Context, address string) (<-chan error, error) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", address)
	case "linux":
		cmd = exec.CommandContext(ctx, "xdg-open", address)
	case "windows":
		cmd = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", address)
	default:
		return nil, errors.New("browser launch is not supported on this platform")
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("could not open browser")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done, nil
}

type loginResult struct {
	token *oauth2.Token
	err   error
}

func recoverableCodeFlow(ctx context.Context, authURL, tokenURL, clientID string, insecure, allowHTTP bool, openBrowser func(context.Context, string) (<-chan error, error)) (*oauth2.Token, error) {
	if clientID == "" {
		return nil, errors.New("public client ID is required")
	}
	if !safeOIDCEndpoint(authURL, allowHTTP) || !safeOIDCEndpoint(tokenURL, allowHTTP) {
		return nil, errors.New("unsafe authentication endpoint configuration")
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("could not start localhost login listener")
	}
	defer listener.Close()
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("could not determine localhost login port")
	}
	const stateBytes = 32
	bytes := make([]byte, stateBytes)
	if _, err := rand.Read(bytes); err != nil {
		return nil, errors.New("could not start secure login")
	}
	state := base64.RawURLEncoding.EncodeToString(bytes)
	verifier := oauth2.GenerateVerifier()
	conf := oauth2.Config{ClientID: clientID, Scopes: []string{"openid", "profile", "email"}, RedirectURL: "http://localhost:" + strconv.Itoa(address.Port) + authCallbackPath, Endpoint: oauth2.Endpoint{AuthURL: authURL, TokenURL: tokenURL}}
	results := make(chan loginResult, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(authCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(state)) != 1 {
			http.Error(w, "Invalid login state", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("error") != "" {
			http.Error(w, "Login was not completed. Return to the terminal.", http.StatusBadRequest)
			select {
			case results <- loginResult{err: errors.New("browser login was declined or failed")}:
			default:
			}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			return
		}
		exchangeCtx := context.WithValue(r.Context(), oauth2.HTTPClient, tuiHTTPClient(insecure))
		token, err := conf.Exchange(exchangeCtx, code, oauth2.VerifierOption(verifier))
		if err != nil {
			http.Error(w, "Login failed. Return to the terminal.", http.StatusBadRequest)
			select {
			case results <- loginResult{err: errors.New("authorization code exchange failed")}:
			default:
			}
			return
		}
		const success = "Login complete. Return to the terminal."
		w.Header().Set("Content-Length", strconv.Itoa(len(success)))
		_, _ = fmt.Fprint(w, success)
		if flusher, canFlush := w.(http.Flusher); canFlush {
			flusher.Flush()
		}
		select {
		case results <- loginResult{token: token}:
		default:
		}
	})
	const headerTimeout = 5 * time.Second
	server := &http.Server{Handler: mux, ReadHeaderTimeout: headerTimeout, BaseContext: func(net.Listener) context.Context { return ctx }}
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Serve(listener) }()
	defer server.Close()
	browserDone, err := openBrowser(ctx, conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("could not open browser; check your browser configuration")
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-serverErr:
			return nil, errors.New("localhost login listener stopped unexpectedly")
		case result := <-results:
			return result.token, result.err
		case err := <-browserDone:
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, errors.New("could not open browser; check your browser configuration")
			}
			browserDone = nil
		}
	}
}

// Only explicitly insecure or loopback platform profiles may use cleartext IdPs.
func isLoopbackEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Discovery endpoints must not introduce browser handlers, credentials, or
// parameters that can override the flow's own state, redirect, or PKCE values.
func safeOIDCEndpoint(raw string, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme != "https" && (!allowHTTP || u.Scheme != "http") {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	for key := range query {
		switch strings.ToLower(key) {
		case "client_id", "client_secret", "redirect_uri", "response_type", "scope", "state", "code", "code_challenge", "code_challenge_method", "code_verifier", "access_token", "refresh_token", "id_token":
			return false
		}
	}
	return true
}
