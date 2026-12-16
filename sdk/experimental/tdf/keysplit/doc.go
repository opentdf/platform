// Experimental: This package is EXPERIMENTAL and may change or be removed at any time
// Package keysplit provides key splitting functionality for TDF (Trusted Data Format) encryption.
//
// This package extracts the key splitting logic from the main SDK granter functionality,
// providing a clean API for:
//   - Analyzing policy attributes and their associated KAS (Key Access Server) mapped keys
//   - Creating cryptographic key splits based on attribute rules (allOf, anyOf, hierarchy)
//   - Collecting public keys for the assigned KAS servers
//
// The package implements XOR-based secret sharing for key splitting, where the original
// Data Encryption Key (DEK) can be reconstructed by XORing all the split keys together.
//
// # Attribute Resolution Hierarchy
//
// The package respects the attribute key mapping hierarchy:
//  1. Value-level mapped keys (most specific)
//  2. Definition-level mapped keys
//  3. Namespace-level mapped keys (least specific)
//
// # Attribute Rules
//
// Different attribute rule types determine how splits are created:
//   - allOf: Each value gets its own split (all must be satisfied)
//   - anyOf: All values share the same split (any can satisfy)
//   - hierarchy: Ordered evaluation with precedence
//
// The splitter does not discover a Base Key. Obtain it separately, for example
// with SDK.GetBaseKey, and pass it using WithDefaultKAS for the fallback.
//
// # Basic Usage
//
//	splitter := keysplit.NewXORSplitter(
//		keysplit.WithDefaultKAS(baseKey),
//	)
//
//	// Generate splits from policy attributes and DEK
//	result, err := splitter.GenerateSplits(ctx, policyValues, dek)
//	if err != nil {
//		return err
//	}
//
//	// Use result.Splits and result.KASPublicKeys to process the assignments.
//	_ = result
package keysplit
