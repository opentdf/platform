package httputil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http/httptrace"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"
)

// InitializationStage identifies a read performed before a client is ready.
type InitializationStage string

const (
	InitializationHealth                InitializationStage = "health"
	InitializationPlatformConfiguration InitializationStage = "platform_configuration"
	InitializationOIDCDiscovery         InitializationStage = "oidc_discovery"
	initializationBackoff                                   = 250 * time.Millisecond
)

// InitializationOptions bounds safe metadata reads. It must not be used for token
// requests or resource operations. The zero value performs one attempt using the
// caller's context and HTTP client timeout.
type InitializationOptions struct {
	AttemptTimeout time.Duration
	Retry          bool
	Logger         *slog.Logger
}

// Read performs a metadata read, with at most one retry for a transient transport
// failure. Each attempt has its own timeout within ctx. A retry waits 250–500 ms,
// and cancellation interrupts both requests and backoff. Diagnostics contain only
// stage, outcome, error class, and timings, without request or error contents.
func (o InitializationOptions) Read(ctx context.Context, stage InitializationStage, read func(context.Context) error) error {
	var previous error
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return errors.Join(previous, err)
		}
		attemptCtx, cancel := o.attemptContext(ctx)
		timings := newInitializationTimings()
		attemptCtx = httptrace.WithClientTrace(attemptCtx, timings.trace())
		err := read(attemptCtx)
		cancel()
		retry := err != nil && o.Retry && attempt == 1 && ctx.Err() == nil && transientInitializationError(err)
		o.logAttempt(ctx, stage, attempt, timings, err, retry)
		if err == nil {
			return nil
		}
		if !retry {
			return errors.Join(previous, err)
		}
		previous = err
		delay := initializationBackoff + rand.N(initializationBackoff+1) //nolint:gosec // Jitter does not require cryptographic randomness.
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(previous, ctx.Err())
		case <-timer.C:
		}
	}
}

func (o InitializationOptions) attemptContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if o.AttemptTimeout > 0 {
		return context.WithTimeout(ctx, o.AttemptTimeout)
	}
	return context.WithCancel(ctx)
}

func transientInitializationError(err error) bool {
	// Application responses, including service-side deadlines, are not evidence
	// of a failed transport. Retrying them could hide a service regression.
	if connect.IsWireError(err) {
		return false
	}
	switch initializationErrorClass(err) {
	case "timeout", "dns_temporary", "connection_reset", "truncated_read":
		return true
	default:
		return false
	}
}

func initializationErrorClass(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var certErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var invalidCert x509.CertificateInvalidError
	var hostnameErr x509.HostnameError
	var recordErr tls.RecordHeaderError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuthority) || errors.As(err, &invalidCert) ||
		errors.As(err, &hostnameErr) || errors.As(err, &recordErr) {
		return "tls"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsTemporary {
		return "dns_temporary"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return "connection_reset"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "truncated_read"
	}
	return "other"
}

func (o InitializationOptions) logAttempt(ctx context.Context, stage InitializationStage, attempt int, timings *initializationTimings, err error, retry bool) {
	logger := o.Logger
	if logger == nil {
		logger = slog.Default()
	}
	level, outcome := slog.LevelDebug, "success"
	if err != nil {
		level, outcome = slog.LevelWarn, "failure"
		if retry {
			outcome = "retry"
		}
	} else if attempt > 1 {
		level = slog.LevelInfo
	}
	attrs := []slog.Attr{
		slog.String("event", "sdk_initialization"),
		slog.String("stage", string(stage)),
		slog.Int("attempt", attempt),
		slog.String("outcome", outcome),
		slog.String("error_class", initializationErrorClass(err)),
	}
	attrs = append(attrs, timings.attributes()...)
	logger.LogAttrs(ctx, level, "sdk initialization", attrs...)
}

type initializationTimings struct {
	mu            sync.Mutex
	start         time.Time
	dnsStart      time.Time
	tlsStart      time.Time
	connectStarts map[string]time.Time
	values        map[string]time.Duration
}

func newInitializationTimings() *initializationTimings {
	return &initializationTimings{
		start:         time.Now(),
		connectStarts: make(map[string]time.Time),
		values:        make(map[string]time.Duration),
	}
}

func (t *initializationTimings) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.dnsStart = time.Now()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.values["dns_ms"] += time.Since(t.dnsStart)
		},
		ConnectStart: func(network, addr string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.connectStarts[network+addr] = time.Now()
		},
		ConnectDone: func(network, addr string, _ error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if start, ok := t.connectStarts[network+addr]; ok {
				t.values["connect_ms"] += time.Since(start)
			}
		},
		TLSHandshakeStart: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.tlsStart = time.Now()
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.values["tls_ms"] += time.Since(t.tlsStart)
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.values["response_ms"] = time.Since(t.start)
		},
	}
}

func (t *initializationTimings) attributes() []slog.Attr {
	t.mu.Lock()
	defer t.mu.Unlock()
	attrs := []slog.Attr{slog.Int64("elapsed_ms", time.Since(t.start).Milliseconds())}
	for _, name := range []string{"dns_ms", "connect_ms", "tls_ms", "response_ms"} {
		if elapsed, ok := t.values[name]; ok {
			attrs = append(attrs, slog.Int64(name, elapsed.Milliseconds()))
		}
	}
	return attrs
}
