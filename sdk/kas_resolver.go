package sdk

import "context"

// KASIdentity identifies a logical Key Access Server from a TDF manifest's
// Key Access Object. URI is the logical KAS URI recorded in the KAO; KID and
// SPKISHA256 carry optional key-identity hints when available.
type KASIdentity struct {
	URI        string
	KID        string
	SPKISHA256 string
}

// KASLocation describes a candidate network endpoint for reaching a KAS.
// BaseURL may include a non-empty path prefix (for example,
// "https://gw.example/tdflite" or "https://gw.example/tdflite/kas").
type KASLocation struct {
	BaseURL string
}

// KASResolver resolves a logical KAS identity into an ordered list of
// candidate network locations to dial. Callers evaluate the KAS allowlist
// against KASIdentity.URI before calling Resolve, so a resolver cannot bypass
// allowlist enforcement.
type KASResolver interface {
	Resolve(ctx context.Context, id KASIdentity) ([]KASLocation, error)
}
