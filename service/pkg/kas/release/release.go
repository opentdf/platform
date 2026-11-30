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
	"github.com/opentdf/platform/protocol/go/entity"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
)

var (
	// ErrInvalidHook indicates a nil hook or empty hook name was supplied.
	ErrInvalidHook = errors.New("invalid release hook")
	// ErrHookAlreadyRegistered indicates a hook name is already registered.
	ErrHookAlreadyRegistered = errors.New("release hook already registered")
	// ErrHookNotFound indicates a configured hook name was not found in the registry.
	ErrHookNotFound = errors.New("release hook not found")
)

// Request carries the rewrap context evaluated by a KeyReleaseHook after PDP
// Permit and before KAS unwraps or derives the DEK.
type Request struct {
	KAO             *kaspb.UnsignedRewrapRequest_WithKeyAccessObject
	Policy          *kaspb.UnsignedRewrapRequest_WithPolicy
	EntityChain     *entity.EntityChain
	Token           jwt.Token
	ClientPublicKey string
	Decision        *authzv2.ResourceDecision
	KeyID           string
}

// Verdict is the fail-closed outcome returned by a Hook's BeforeRelease check.
// Only Allow == true with a nil error permits key release to proceed.
type Verdict struct {
	Allow  bool
	Reason string // e.g. DESTINATION_NOT_CERTIFIED, AUDIT_UNAVAILABLE, REVOKED
}

// Hook enforces an opt-in pre-release gate and post-release notification around
// KAS key unwrap and rewrap.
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
func (c *Chain) Evaluate(ctx context.Context, r Request) (Verdict, string, error) {
	if c == nil || len(c.hooks) == 0 {
		return Verdict{Allow: true}, "", nil
	}
	for _, h := range c.hooks {
		verdict, err := h.BeforeRelease(ctx, r)
		if err != nil {
			return Verdict{Allow: false, Reason: verdict.Reason}, h.Name(), fmt.Errorf("release hook %q failed: %w", h.Name(), err)
		}
		if !verdict.Allow {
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

// AfterRelease notifies every hook in order after a key unwrap/rewrap attempt.
func (c *Chain) AfterRelease(ctx context.Context, r Request, released bool) {
	if c == nil || len(c.hooks) == 0 {
		return
	}
	for _, h := range c.hooks {
		h.AfterRelease(ctx, r, released)
	}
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
