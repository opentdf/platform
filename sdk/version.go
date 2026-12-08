package sdk

const (
	// The latest version of TDF Spec currently targeted by the SDK.
	// By default, new files will conform to this version of the spec
	// and, where possible, older versions will still be readable.
	TDFSpecVersion = "4.3.0"

	// The three-part semantic version number of this SDK
	Version = "0.36.0" // x-release-please-version
)

// SupportedFeatures returns a list of optional features supported by this SDK build.
// Used by xtest integration harness for feature detection.
//
// These strings are part of the stable API surface. The xtest harness silently
// SKIPs (rather than fails) tests gated on an unknown feature string, so removing
// or renaming a feature here must be coordinated with opentdf/tests before merging
// to avoid quietly disabling coverage.
func SupportedFeatures() []string {
	return []string{
		"dpop",                 // RFC 9449 DPoP (Demonstrating Proof-of-Possession)
		"dpop_nonce_challenge", // RFC 9449 §8 server-issued DPoP-Nonce challenge/retry
		"connectrpc",           // Connect RPC protocol support
		"session-key-mlkem",    // Explicit ML-KEM-768 / ML-KEM-1024 rewrap session encryption
		"session-encryption-mechanism-default-mlkem", // Default omitted rewrap session encryption to mlkem:1024 with rsa:4096 fallback
		"session-key-rsa4096",                        // RSA-4096 rewrap session encryption support
	}
}
