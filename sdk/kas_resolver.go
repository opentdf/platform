package sdk

import (
	"context"
	"time"
)

// KASIdentity identifies a logical Key Access Server from a TDF manifest's
// Key Access Object. URI is the logical KAS URI recorded in the KAO. KID is
// the key identifier recorded in the KAO, if any.
//
// The SDK splits rewrap batches so that every KAO covered by a single Resolve
// call shares the same URI and KID.
type KASIdentity struct {
	URI string
	KID string
}

// KASLocation describes a candidate network endpoint for reaching a KAS.
// BaseURL may include a non-empty path prefix (for example,
// "https://gw.example/gateway" or "https://gw.example/gateway/kas"); a
// trailing "/kas" segment is stripped before the ConnectRPC procedure path is
// appended. BaseURLs containing "." or ".." segments, empty segments, or
// percent-encoded "/", "\" or "." are rejected.
//
// AttemptTimeout, when positive, bounds a single rewrap attempt against this
// location. If it expires while the caller's context is still live, the SDK
// moves on to the next candidate.
type KASLocation struct {
	BaseURL        string
	AttemptTimeout time.Duration
}

// KASResolver resolves a logical KAS identity into an ordered list of
// candidate network locations to dial.
//
// A KASResolver is trusted code. The KAS allowlist is evaluated against
// KASIdentity.URI before Resolve is called, but the BaseURLs a resolver
// returns are not allowlist-checked, pinned, or otherwise verified: every
// candidate the SDK dials receives the caller's access token, DPoP proof and
// signed rewrap request. Only install resolvers that are trusted to decide
// where those credentials are sent.
//
// Candidates are tried in order. The SDK moves to the next candidate only on
// transport or availability failures (connection errors, HTTP 502/503/504,
// HTTP 404 from an endpoint that does not serve the KAS API, or an expired
// AttemptTimeout). Any other response from a KAS, such as a permission
// denial or an invalid-request error, is final and is returned without
// trying further candidates.
type KASResolver interface {
	Resolve(ctx context.Context, id KASIdentity) ([]KASLocation, error)
}
