package release_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/opentdf/platform/service/pkg/kas/release"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubHook struct {
	name   string
	before func(ctx context.Context, r release.Request) (release.Verdict, error)
	after  func(ctx context.Context, r release.Request, released bool)
}

func (s *stubHook) Name() string { return s.name }

func (s *stubHook) BeforeRelease(ctx context.Context, r release.Request) (release.Verdict, error) {
	if s.before != nil {
		return s.before(ctx, r)
	}
	return release.Verdict{Allow: true}, nil
}

func (s *stubHook) AfterRelease(ctx context.Context, r release.Request, released bool) {
	if s.after != nil {
		s.after(ctx, r, released)
	}
}

func TestChain_EmptyAndNil(t *testing.T) {
	var nilChain *release.Chain
	assert.True(t, nilChain.IsEmpty())
	assert.Equal(t, 0, nilChain.Len())
	assert.Nil(t, nilChain.Hooks())

	verdict, err := nilChain.BeforeRelease(t.Context(), release.Request{})
	require.NoError(t, err)
	assert.True(t, verdict.Allow)
	nilChain.AfterRelease(t.Context(), release.Request{}, true)

	emptyChain := release.NewChain(nil, nil)
	assert.True(t, emptyChain.IsEmpty())
	assert.Equal(t, 0, emptyChain.Len())

	verdict, hookName, err := emptyChain.Evaluate(t.Context(), release.Request{})
	require.NoError(t, err)
	assert.True(t, verdict.Allow)
	assert.Empty(t, hookName)
}

func TestChain_OrderingAndFailClosedOnDeny(t *testing.T) {
	var calls []string

	h1 := &stubHook{
		name: "hook-1",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			calls = append(calls, "before:hook-1")
			return release.Verdict{Allow: true}, nil
		},
	}
	h2 := &stubHook{
		name: "hook-2",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			calls = append(calls, "before:hook-2")
			return release.Verdict{Allow: false, Reason: "DESTINATION_NOT_ALLOWED"}, nil
		},
	}
	h3 := &stubHook{
		name: "hook-3",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			calls = append(calls, "before:hook-3")
			return release.Verdict{Allow: true}, nil
		},
	}

	chain := release.NewChain(h1, h2, h3)
	require.Equal(t, 3, chain.Len())

	verdict, hookName, err := chain.Evaluate(t.Context(), release.Request{KeyID: "kid-1"})
	require.NoError(t, err)
	assert.False(t, verdict.Allow)
	assert.Equal(t, "DESTINATION_NOT_ALLOWED", verdict.Reason)
	assert.Equal(t, "hook-2", hookName)
	assert.Equal(t, []string{"before:hook-1", "before:hook-2"}, calls)
}

func TestChain_FailClosedOnError(t *testing.T) {
	sentinel := errors.New("audit sink down")
	var calls []string

	h1 := &stubHook{
		name: "allow-first",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			calls = append(calls, "allow-first")
			return release.Verdict{Allow: true}, nil
		},
	}
	h2 := &stubHook{
		name: "audit-gate",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			calls = append(calls, "audit-gate")
			// Even if a buggy hook sets Allow=true alongside an error, Chain must fail closed.
			return release.Verdict{Allow: true, Reason: "AUDIT_UNAVAILABLE"}, sentinel
		},
	}
	h3 := &stubHook{
		name: "never-reached",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			calls = append(calls, "never-reached")
			return release.Verdict{Allow: true}, nil
		},
	}

	chain := release.NewChain(h1, h2, h3)
	verdict, hookName, err := chain.Evaluate(t.Context(), release.Request{})
	require.ErrorIs(t, err, sentinel)
	assert.False(t, verdict.Allow)
	assert.Equal(t, "AUDIT_UNAVAILABLE", verdict.Reason)
	assert.Equal(t, "audit-gate", hookName)
	assert.Equal(t, []string{"allow-first", "audit-gate"}, calls)
}

func TestChain_AllAllowAndAfterReleaseOrder(t *testing.T) {
	var events []string

	makeHook := func(name string) *stubHook {
		return &stubHook{
			name: name,
			before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
				events = append(events, "before:"+name)
				return release.Verdict{Allow: true}, nil
			},
			after: func(_ context.Context, _ release.Request, released bool) {
				if released {
					events = append(events, "after-true:"+name)
				} else {
					events = append(events, "after-false:"+name)
				}
			},
		}
	}

	chain := release.NewChain(makeHook("h1"), makeHook("h2"), makeHook("h3"))
	verdict, err := chain.BeforeRelease(t.Context(), release.Request{KeyID: "kid-1"})
	require.NoError(t, err)
	assert.True(t, verdict.Allow)

	chain.AfterRelease(t.Context(), release.Request{KeyID: "kid-1"}, true)
	chain.AfterRelease(t.Context(), release.Request{KeyID: "kid-1"}, false)

	assert.Equal(t, []string{
		"before:h1",
		"before:h2",
		"before:h3",
		"after-true:h1",
		"after-true:h2",
		"after-true:h3",
		"after-false:h1",
		"after-false:h2",
		"after-false:h3",
	}, events)
}

func TestHookRegistry(t *testing.T) {
	hookA := &stubHook{name: "test-registry-a"}
	hookB := &stubHook{name: "test-registry-b"}

	t.Cleanup(func() {
		release.UnregisterHook("test-registry-a")
		release.UnregisterHook("test-registry-b")
	})

	require.ErrorIs(t, release.RegisterHook("", hookA), release.ErrInvalidHook)
	require.ErrorIs(t, release.RegisterHook("   ", hookA), release.ErrInvalidHook)
	require.ErrorIs(t, release.RegisterHook("test-registry-a", nil), release.ErrInvalidHook)

	require.NoError(t, release.RegisterHook("test-registry-a", hookA))
	require.NoError(t, release.RegisterHook("test-registry-b", hookB))
	require.ErrorIs(t, release.RegisterHook("test-registry-a", hookA), release.ErrHookAlreadyRegistered)

	got, ok := release.LookupHook("test-registry-a")
	require.True(t, ok)
	assert.Equal(t, hookA, got)

	_, ok = release.LookupHook("does-not-exist")
	assert.False(t, ok)

	registered := release.RegisteredHooks()
	assert.Contains(t, registered, "test-registry-a")
	assert.Contains(t, registered, "test-registry-b")

	resolved, err := release.ResolveHooks([]string{"test-registry-b", "test-registry-a"})
	require.NoError(t, err)
	require.Len(t, resolved, 2)
	assert.Equal(t, hookB, resolved[0])
	assert.Equal(t, hookA, resolved[1])

	_, err = release.ResolveHooks([]string{"test-registry-a", "missing-hook"})
	require.ErrorIs(t, err, release.ErrHookNotFound)

	_, err = release.ResolveHooks([]string{""})
	require.ErrorIs(t, err, release.ErrHookNotFound)

	resolved, err = release.ResolveHooks(nil)
	require.NoError(t, err)
	assert.Nil(t, resolved)
}

func TestHookRegistry_ConcurrentAccess(t *testing.T) {
	hookName := "test-concurrent-hook"
	h := &stubHook{name: hookName}
	require.NoError(t, release.RegisterHook(hookName, h))
	t.Cleanup(func() { release.UnregisterHook(hookName) })

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				got, ok := release.LookupHook(hookName)
				assert.True(t, ok)
				assert.Equal(t, h, got)
				_ = release.RegisteredHooks()
			}
		}()
	}
	wg.Wait()
}

func TestChain_RollsBackAllowedHooksOnDenyErrorOrPanic(t *testing.T) {
	sentinel := errors.New("audit sink down")
	tests := []struct {
		name      string
		stop      func() (release.Verdict, error)
		wantErrIs error
	}{
		{
			name: "deny",
			stop: func() (release.Verdict, error) {
				return release.Verdict{Allow: false, Reason: "REVOKED"}, nil
			},
		},
		{
			name: "error",
			stop: func() (release.Verdict, error) {
				return release.Verdict{Allow: true}, sentinel
			},
			wantErrIs: sentinel,
		},
		{
			name: "panic",
			stop: func() (release.Verdict, error) {
				panic("boom")
			},
			wantErrIs: release.ErrHookPanicked,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var events []string
			allowing := func(name string) *stubHook {
				return &stubHook{
					name: name,
					before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
						events = append(events, "before:"+name)
						return release.Verdict{Allow: true}, nil
					},
					after: func(_ context.Context, _ release.Request, released bool) {
						assert.False(t, released)
						events = append(events, "after:"+name)
					},
				}
			}
			stopper := &stubHook{
				name: "stopper",
				before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
					events = append(events, "before:stopper")
					return tt.stop()
				},
				after: func(_ context.Context, _ release.Request, _ bool) {
					events = append(events, "after:stopper")
				},
			}

			chain := release.NewChain(allowing("h1"), allowing("h2"), stopper, allowing("h4"))
			verdict, hookName, err := chain.Evaluate(t.Context(), release.Request{})
			if tt.wantErrIs != nil {
				require.ErrorIs(t, err, tt.wantErrIs)
			} else {
				require.NoError(t, err)
			}
			assert.False(t, verdict.Allow)
			assert.Equal(t, "stopper", hookName)

			// Allowed hooks are rolled back in reverse order. The stopping hook
			// and the hooks after it get no AfterRelease.
			assert.Equal(t, []string{
				"before:h1",
				"before:h2",
				"before:stopper",
				"after:h2",
				"after:h1",
			}, events)
		})
	}
}

func TestChain_FirstHookDenyHasNothingToRollBack(t *testing.T) {
	var afterCalls int
	h := &stubHook{
		name: "deny-first",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			return release.Verdict{Allow: false}, nil
		},
		after: func(_ context.Context, _ release.Request, _ bool) { afterCalls++ },
	}
	verdict, hookName, err := release.NewChain(h).Evaluate(t.Context(), release.Request{})
	require.NoError(t, err)
	assert.False(t, verdict.Allow)
	assert.Equal(t, "deny-first", hookName)
	assert.Zero(t, afterCalls)
}

func TestChain_AfterReleaseAndRollbackRecoverPanics(t *testing.T) {
	t.Run("rollback continues after panicking hook", func(t *testing.T) {
		var rolledBack []string
		h1 := &stubHook{
			name:   "h1",
			before: func(_ context.Context, _ release.Request) (release.Verdict, error) { return release.Verdict{Allow: true}, nil },
			after:  func(_ context.Context, _ release.Request, released bool) { assert.False(t, released); rolledBack = append(rolledBack, "h1") },
		}
		h2 := &stubHook{
			name:   "h2",
			before: func(_ context.Context, _ release.Request) (release.Verdict, error) { return release.Verdict{Allow: true}, nil },
			after:  func(_ context.Context, _ release.Request, _ bool) { panic("rollback boom") },
		}
		stopper := &stubHook{
			name:   "stopper",
			before: func(_ context.Context, _ release.Request) (release.Verdict, error) { return release.Verdict{Allow: false}, nil },
		}
		verdict, hookName, err := release.NewChain(h1, h2, stopper).Evaluate(t.Context(), release.Request{})
		require.NoError(t, err)
		assert.False(t, verdict.Allow)
		assert.Equal(t, "stopper", hookName)
		assert.Equal(t, []string{"h1"}, rolledBack)
	})

	t.Run("AfterRelease notifies remaining hooks after panic", func(t *testing.T) {
		var notified []string
		h1 := &stubHook{
			name:  "h1",
			after: func(_ context.Context, _ release.Request, _ bool) { panic("after boom") },
		}
		h2 := &stubHook{
			name:  "h2",
			after: func(_ context.Context, _ release.Request, released bool) { assert.True(t, released); notified = append(notified, "h2") },
		}
		require.NotPanics(t, func() {
			release.NewChain(h1, h2).AfterRelease(t.Context(), release.Request{}, true)
		})
		assert.Equal(t, []string{"h2"}, notified)
	})
}
