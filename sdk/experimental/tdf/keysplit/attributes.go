// Experimental: This package is EXPERIMENTAL and may change or be removed at any time

package keysplit

import (
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/sdk"
)

const unknownAlgorithm = "unknown"

// resolveAttributeGrants follows the hierarchy: value → definition → namespace
// Returns the most specific mapped keys available for the given attribute value
func resolveAttributeGrants(value *policy.Value) (*AttributeGrant, error) {
	if value == nil {
		return nil, fmt.Errorf("%w: value is nil", ErrNoAttributes)
	}

	// 1. Check for mapped keys at VALUE level (most specific)
	if hasValidGrants(value.GetKasKeys()) {
		slog.Debug("found mapped keys at value level", slog.String("fqn", value.GetFqn()))
		if err := validateMappedKeys(value.GetKasKeys(), value.GetFqn()); err != nil {
			return nil, err
		}
		grants := extractKASGrants(value.GetKasKeys())
		return &AttributeGrant{
			Level:     ValueLevel,
			Attribute: value.GetAttribute(),
			KASGrants: grants,
		}, nil
	}

	// 2. Check for mapped keys at DEFINITION level
	def := value.GetAttribute()
	if def != nil && hasValidGrants(def.GetKasKeys()) {
		slog.Debug("found mapped keys at definition level",
			slog.String("fqn", value.GetFqn()),
			slog.String("def_fqn", def.GetFqn()))
		if err := validateMappedKeys(def.GetKasKeys(), value.GetFqn()); err != nil {
			return nil, err
		}
		grants := extractKASGrants(def.GetKasKeys())
		return &AttributeGrant{
			Level:     DefinitionLevel,
			Attribute: def,
			KASGrants: grants,
		}, nil
	}

	// 3. Check for mapped keys at NAMESPACE level (least specific)
	if def != nil && def.GetNamespace() != nil {
		ns := def.GetNamespace()
		if hasValidGrants(ns.GetKasKeys()) {
			slog.Debug("found mapped keys at namespace level",
				slog.String("fqn", value.GetFqn()),
				slog.String("ns_fqn", ns.GetFqn()))
			if err := validateMappedKeys(ns.GetKasKeys(), value.GetFqn()); err != nil {
				return nil, err
			}
			grants := extractKASGrants(ns.GetKasKeys())
			return &AttributeGrant{
				Level:     NamespaceLevel,
				Attribute: def,
				KASGrants: grants,
			}, nil
		}
	}

	return nil, fmt.Errorf("%w: no mapped keys found for attribute %s", ErrNoKASFound, value.GetFqn())
}

// hasValidGrants checks for mapped keys.
func hasValidGrants(kasKeys []*policy.SimpleKasKey) bool {
	return len(kasKeys) > 0
}

func validateMappedKeys(keys []*policy.SimpleKasKey, fqn string) error {
	for _, key := range keys {
		pub := key.GetPublicKey()
		if key.GetKasUri() == "" || pub.GetKid() == "" || pub.GetPem() == "" {
			return fmt.Errorf("invalid mapped key for attribute %s", fqn)
		}
		endpoint, err := url.Parse(key.GetKasUri())
		if err != nil || endpoint.Hostname() == "" ||
			(!strings.EqualFold(endpoint.Scheme, "http") && !strings.EqualFold(endpoint.Scheme, "https")) {
			return fmt.Errorf("invalid mapped key KAS URL for attribute %s: %q", fqn, key.GetKasUri())
		}
	}
	return nil
}

// extractKASGrants converts mapped keys to internal KASGrant structures
func extractKASGrants(kasKeys []*policy.SimpleKasKey) []KASGrant {
	var result []KASGrant
	seen := make(map[string]bool) // Track unique KAS URLs

	// Process mapped keys.
	for _, k := range kasKeys {
		if k == nil || k.GetKasUri() == "" {
			slog.Debug("skipping invalid KAS key", slog.Any("key", k))
			continue
		}

		kasURL := k.GetKasUri()
		if seen[kasURL] {
			continue // Skip duplicates
		}

		pubKey := k.GetPublicKey()
		if pubKey == nil || pubKey.GetKid() == "" || pubKey.GetPem() == "" {
			slog.Debug("skipping KAS key with invalid public key",
				slog.String("kas", kasURL),
				slog.Any("pubkey", pubKey))
			continue
		}

		result = append(result, KASGrant{
			URL:       kasURL,
			PublicKey: pubKey,
		})
		seen[kasURL] = true

		slog.Debug("extracted mapped KAS key",
			slog.String("kas", kasURL),
			slog.String("kid", pubKey.GetKid()),
			slog.String("alg", formatAlgorithm(pubKey.GetAlgorithm())))
	}

	return result
}

// formatAlgorithm converts policy algorithm enum to string
func formatAlgorithm(alg policy.Algorithm) string {
	kt, err := sdk.PolicyAlgorithmToKeyType(alg)
	if err != nil {
		return unknownAlgorithm
	}
	return string(kt)
}

// collectAllPublicKeys gathers all public keys from a set of split assignments
func collectAllPublicKeys(assignments []SplitAssignment) map[string]KASPublicKey {
	allKeys := make(map[string]KASPublicKey)

	for _, assignment := range assignments {
		for kasURL, pubKey := range assignment.Keys {
			if pubKey != nil {
				allKeys[kasURL] = KASPublicKey{
					URL:       kasURL,
					KID:       pubKey.GetKid(),
					PEM:       pubKey.GetPem(),
					Algorithm: formatAlgorithm(pubKey.GetAlgorithm()),
				}
			}
		}
	}

	return allKeys
}
