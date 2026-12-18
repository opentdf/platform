package tui

import (
	"context"
	"errors"

	"github.com/opentdf/platform/otdfctl/tui/console"
)

// Only the connector's explicitly safe error type may be shown; arbitrary
// errors can contain credentials, terminal escapes, or remote response text.
func connectionError(err error) string {
	if errors.Is(err, context.Canceled) {
		return "Connection canceled. Select a profile to retry."
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "Connection timed out. Check the endpoint and retry."
	}
	var safe console.ConnectionError
	if errors.As(err, &safe) {
		if text := safeText(string(safe)); text != "" {
			return text
		}
	}
	return "Connection failed. Check the profile or press b to sign in."
}

func profileListError(err error) string {
	var safe console.ConnectionError
	if errors.As(err, &safe) {
		if text := safeText(string(safe)); text != "" {
			return text
		}
	}
	return "Could not list profiles. Press p to retry."
}
