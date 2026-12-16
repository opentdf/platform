package release

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/lestrrat-go/jwx/v2/jwt"
	authzv2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
)

var (
	// ErrInvalidHook indicates a nil hook or empty hook name was supplied.
	ErrInvalidHook = errors.New("invalid release hook")
	// ErrHookAlreadyRegistered indicates a hook name is already registered.
	ErrHookAlreadyRegistered = errors.New("release hook already registered")
	// ErrHookNotFound indicates a configured hook name was not found in the registry.
	ErrHookNotFound = errors.New("release hook not found")
	// ErrHookPanicked indicates a hook panicked in BeforeRelease.
	ErrHookPanicked = errors.New("release hook panicked")
)

// Request carries the rewrap context evaluated by a Hook for a single key
// access object (KAO).
//
// Hooks run per KAO, after KAS has unwrapped the DEK, verified the policy
// binding (HMAC) against the policy body, and received a PDP Permit for the
// policy, and before KAS encapsulates the DEK to ClientPublicKey. A Request
// therefore never carries a policy whose binding failed verification, and a
// hook denial only stops the hand-off of the key to the client.
type Request struct {
	// KAO is the key access object being released, as sent by the client.
	KAO *kaspb.UnsignedRewrapRequest_WithKeyAccessObject
	// Policy is the policy whose binding has been verified for this KAO.
	Policy *kaspb.UnsignedRewrapRequest_WithPolicy
	// Token is the caller's verified access token, if available.
	Token jwt.Token
	// ClientPublicKey is the PEM public key the DEK will be encapsulated to.
	ClientPublicKey string
	// Decision is the PDP decision for Policy. For policies with no data
	// attributes KAS does not call the PDP and Decision is a synthetic
	// DECISION_PERMIT with no resource ID or obligations.
	Decision *authzv2.ResourceDecision
	// KeyID is the KAO's kid as sent by the client. It is empty for legacy
	// "wrapped" KAOs without a kid, where KAS resolves the key by trying each
	// legacy key.
	KeyID string
}

// Verdict is the fail-closed outcome returned by a Hook's BeforeRelease check.
// Only Allow == true with a nil error permits key release to proceed.
type Verdict struct {
	Allow bool
	// Reason is an operator-facing reason for a denial or failure, for example
	// DESTINATION_NOT_ALLOWED, AUDIT_UNAVAILABLE or REVOKED. KAS records it in
	// audit metadata (release_hook_reason) and logs, truncated to 128 bytes. It
	// is never returned to the client, which receives a generic error.
	Reason string
}

// Hook enforces an opt-in gate around the release of an unwrapped DEK to a
// rewrap client.
//
// Contract:
//   - BeforeRelease is called once per KAO, in chain order. Returning an error,
//     or Allow == false, denies release (fail closed) and stops the chain; later
//     hooks are not called.
//   - AfterRelease is called exactly once for every hook whose BeforeRelease
//     returned Allow == true with a nil error. released reports whether KAS
//     handed the key to the client. If a later hook denies or fails, the hooks
//     that already allowed get AfterRelease(released=false) so they can roll
//     back any pending-release state.
//   - A hook that denied or failed does not get AfterRelease for that request.
//   - Hooks must be safe for concurrent use. A panic in BeforeRelease is
//     treated as an error.
type Hook interface {
	Name() string
	BeforeRelease(ctx context.Context, r Request) (Verdict, error)
	AfterRelease(ctx context.Context, r Request, released bool)
}

// Chain executes an ordered sequence of Hooks with fail-closed semantics.
type Chain struct {
	hooks []Hook
}

var _ Hook = (*Chain)(nil)

// NewChain constructs a Chain from hooks in execution order, ignoring nil entries.
func NewChain(hooks ...Hook) *Chain {
	filtered := make([]Hook, 0, len(hooks))
	for _, h := range hooks {
		if h != nil {
			filtered = append(filtered, h)
		}
	}
	return &Chain{hooks: filtered}
}

// Name implements Hook.
func (*Chain) Name() string {
	return "chain"
}

// Len returns the number of hooks in the chain.
func (c *Chain) Len() int {
	if c == nil {
		return 0
	}
	return len(c.hooks)
}

// IsEmpty reports whether the chain has no hooks.
func (c *Chain) IsEmpty() bool {
	return c.Len() == 0
}

// Hooks returns a shallow copy of the hooks in execution order.
func (c *Chain) Hooks() []Hook {
	if c == nil || len(c.hooks) == 0 {
		return nil
	}
	out := make([]Hook, len(c.hooks))
	copy(out, c.hooks)
	return out
}

// Evaluate runs BeforeRelease hooks in order, stopping immediately on the first
// denial (Allow == false) or error (fail-closed). It returns the verdict, the
// name of the hook that stopped the chain (empty when allowed), and any error.
//
// When Evaluate denies or fails, it has already called AfterRelease(false) on
// every earlier hook that allowed, in reverse order. When Evaluate allows, the
// caller must call AfterRelease exactly once with the release outcome.
func (c *Chain) Evaluate(ctx context.Context, r Request) (Verdict, string, error) {
	if c == nil || len(c.hooks) == 0 {
		return Verdict{Allow: true}, "", nil
	}
	for i, h := range c.hooks {
		verdict, err := callBeforeRelease(ctx, h, r)
		if err != nil || !verdict.Allow {
			c.rollback(ctx, r, i)
			if err != nil {
				return Verdict{Allow: false, Reason: verdict.Reason}, h.Name(), fmt.Errorf("release hook %q failed: %w", h.Name(), err)
			}
			return Verdict{Allow: false, Reason: verdict.Reason}, h.Name(), nil
		}
	}
	return Verdict{Allow: true}, "", nil
}

// BeforeRelease implements Hook by delegating to Evaluate.
func (c *Chain) BeforeRelease(ctx context.Context, r Request) (Verdict, error) {
	verdict, _, err := c.Evaluate(ctx, r)
	return verdict, err
}

// AfterRelease notifies every hook in order after a release attempt that the
// chain allowed. released reports whether the key was handed to the client.
// Panics in a hook's AfterRelease are recovered so remaining hooks are still
// notified.
func (c *Chain) AfterRelease(ctx context.Context, r Request, released bool) {
	if c == nil || len(c.hooks) == 0 {
		return
	}
	for _, h := range c.hooks {
		callAfterRelease(ctx, h, r, released)
	}
}

// rollback notifies hooks[0:stopped], which all allowed, that the key was not
// released. Panics in one hook's AfterRelease are recovered so earlier hooks
// are still rolled back.
func (c *Chain) rollback(ctx context.Context, r Request, stopped int) {
	for i := stopped - 1; i >= 0; i-- {
		callAfterRelease(ctx, c.hooks[i], r, false)
	}
}

func callAfterRelease(ctx context.Context, h Hook, r Request, released bool) {
	defer func() {
		_ = recover()
	}()
	h.AfterRelease(ctx, r, released)
}

// callBeforeRelease converts a panic in a hook into an error so the chain
// fails closed and earlier hooks are still rolled back.
func callBeforeRelease(ctx context.Context, h Hook, r Request) (Verdict, error) {
	var verdict Verdict
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				verdict = Verdict{}
				err = fmt.Errorf("%w: %v", ErrHookPanicked, p)
			}
		}()
		verdict, err = h.BeforeRelease(ctx, r)
	}()
	return verdict, err
}

var (
	registryMu   sync.RWMutex
	hookRegistry = make(map[string]Hook)
)

// RegisterHook registers a named Hook for config-driven selection via
// services.kas.release_hooks. Hook names must be non-empty and unique.
func RegisterHook(name string, hook Hook) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || hook == nil {
		return ErrInvalidHook
	}

	registryMu.Lock()
	defer registryMu.Unlock()

	if _, exists := hookRegistry[trimmed]; exists {
		return fmt.Errorf("%w: %q", ErrHookAlreadyRegistered, trimmed)
	}
	hookRegistry[trimmed] = hook
	return nil
}

// UnregisterHook removes a named Hook from the registry.
func UnregisterHook(name string) {
	registryMu.Lock()
	defer registryMu.Unlock()
	delete(hookRegistry, strings.TrimSpace(name))
}

// LookupHook looks up a registered Hook by name.
func LookupHook(name string) (Hook, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	h, ok := hookRegistry[strings.TrimSpace(name)]
	return h, ok
}

// RegisteredHooks returns the sorted list of registered hook names.
func RegisteredHooks() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()

	names := make([]string, 0, len(hookRegistry))
	for name := range hookRegistry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ResolveHooks resolves an ordered slice of hook names from the registry.
// It fails closed if any name is empty or not registered.
func ResolveHooks(names []string) ([]Hook, error) {
	if len(names) == 0 {
		return nil, nil
	}
	resolved := make([]Hook, 0, len(names))
	for _, rawName := range names {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return nil, fmt.Errorf("%w: empty hook name", ErrHookNotFound)
		}
		h, ok := LookupHook(name)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrHookNotFound, name)
		}
		resolved = append(resolved, h)
	}
	return resolved, nil
}
