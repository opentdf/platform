package httputil

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitializationRecovery(t *testing.T) {
	for name, failure := range map[string]error{
		"timeout": &url.Error{Op: "Get", URL: "https://user:secret@example.org/private", Err: context.DeadlineExceeded},
		"dns":     &net.DNSError{IsTemporary: true},
		"reset":   syscall.ECONNRESET,
		"body":    io.ErrUnexpectedEOF,
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			opts := InitializationOptions{Retry: true, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
			attempts := 0
			err := opts.Read(t.Context(), InitializationOIDCDiscovery, func(context.Context) error {
				attempts++
				if attempts == 1 {
					return failure
				}
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, 2, attempts)
			assert.NotContains(t, logs.String(), "secret")
			assert.NotContains(t, logs.String(), "example.org")
			decoder := json.NewDecoder(&logs)
			for _, outcome := range []string{"retry", "success"} {
				var record map[string]any
				require.NoError(t, decoder.Decode(&record))
				assert.Equal(t, "sdk_initialization", record["event"])
				assert.Equal(t, outcome, record["outcome"])
				assert.Contains(t, record, "elapsed_ms")
			}
		})
	}
}

func TestInitializationExhaustion(t *testing.T) {
	opts := InitializationOptions{Retry: true}
	attempts := 0
	err := opts.Read(t.Context(), InitializationHealth, func(context.Context) error {
		attempts++
		if attempts == 1 {
			return io.ErrUnexpectedEOF
		}
		return syscall.ECONNRESET
	})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.ErrorIs(t, err, syscall.ECONNRESET)
	assert.Equal(t, 2, attempts)
}

func TestInitializationPermanentFailures(t *testing.T) {
	for name, failure := range map[string]error{
		"canceled": context.Canceled,
		"tls":      x509.UnknownAuthorityError{},
		"schema":   &json.SyntaxError{},
		"dns":      &net.DNSError{IsNotFound: true},
		"refused":  syscall.ECONNREFUSED,
		"other":    errors.New("invalid configuration"),
	} {
		t.Run(name, func(t *testing.T) {
			attempts := 0
			err := (InitializationOptions{Retry: true}).Read(t.Context(), InitializationOIDCDiscovery, func(context.Context) error {
				attempts++
				return failure
			})
			require.ErrorIs(t, err, failure)
			assert.Equal(t, 1, attempts)
		})
	}
}

func TestInitializationRetryDisabled(t *testing.T) {
	attempts := 0
	err := (InitializationOptions{}).Read(t.Context(), InitializationHealth, func(context.Context) error {
		attempts++
		return io.ErrUnexpectedEOF
	})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assert.Equal(t, 1, attempts)
}

type cancelOnWrite struct{ cancel context.CancelFunc }

func (w cancelOnWrite) Write(p []byte) (int, error) {
	w.cancel()
	return len(p), nil
}

func TestInitializationBackoffCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := InitializationOptions{Retry: true, Logger: slog.New(slog.NewJSONHandler(cancelOnWrite{cancel}, nil))}
	attempts := 0
	start := time.Now()
	err := opts.Read(ctx, InitializationHealth, func(context.Context) error {
		attempts++
		return io.ErrUnexpectedEOF
	})
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assert.Equal(t, 1, attempts)
	assert.Less(t, time.Since(start), initializationBackoff)
}

func TestInitializationAttemptTimeout(t *testing.T) {
	opts := InitializationOptions{Retry: true, AttemptTimeout: 10 * time.Millisecond}
	attempts := 0
	err := opts.Read(t.Context(), InitializationOIDCDiscovery, func(ctx context.Context) error {
		attempts++
		<-ctx.Done()
		return ctx.Err()
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, 2, attempts)
}

func TestInitializationTotalBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	attempts := 0
	err := (InitializationOptions{Retry: true}).Read(ctx, InitializationHealth, func(ctx context.Context) error {
		attempts++
		<-ctx.Done()
		return ctx.Err()
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, 1, attempts)
}
