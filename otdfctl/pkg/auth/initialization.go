package auth

import (
	"context"
	"time"

	"github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/httputil"
)

const (
	InitializationTimeout        = 45 * time.Second
	InitializationAttemptTimeout = 15 * time.Second
)

// NewInitializationContext bounds CLI startup without changing the context used
// by resource operations or a later token refresh.
func NewInitializationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, InitializationTimeout)
}

// InitializationSDKOptions applies the CLI's metadata policy to SDK construction.
// The supplied context is shared with credential validation for the command.
func InitializationSDKOptions(ctx context.Context) []sdk.Option {
	return []sdk.Option{
		sdk.WithInitializationContext(ctx),
		sdk.WithInitializationAttemptTimeout(InitializationAttemptTimeout),
		sdk.WithInitializationRetry(true),
	}
}

func initializationOptions() httputil.InitializationOptions {
	return httputil.InitializationOptions{AttemptTimeout: InitializationAttemptTimeout, Retry: true}
}
