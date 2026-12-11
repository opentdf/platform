package sdk

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/opentdf/platform/lib/ocrypto"
)

// AssertionPolicy selects a rule for each assertion, in manifest order. It is
// called even when the manifest has no assertions, so applications can reject
// missing required assertions or duplicate IDs. The supplied assertions are
// untrusted copies; changing them does not change the assertions being checked.
// Return exactly one rule per assertion, or an error to reject the TDF.
//
// Applications can resolve keys through a keyring or validate certificate chains
// and signer identities here. Embedded keys and certificates are not trust
// anchors. The SDK then verifies the signature, assertion contents hash, and
// binding to this TDF with the selected key before calling each rule's validator.
// No certificate discovery or identity verification is performed by the SDK.
//
// Policies run during Reader.Init (also invoked implicitly by reads), before
// plaintext or decrypted metadata is returned. A failed Init may be retried and
// invoke the policy again. Use Init with a context to bound external lookups.
type AssertionPolicy func(context.Context, []Assertion) ([]AssertionRule, error)

// AssertionVerificationMode selects how a single assertion is verified.
// The zero value is invalid: every rule must make an explicit choice.
type AssertionVerificationMode string

const (
	// AssertionSkipVerification leaves the signature and TDF binding unchecked.
	AssertionSkipVerification AssertionVerificationMode = "skip"
	// AssertionVerifyPayloadKey uses HS256 with the TDF payload key. This proves
	// possession of that shared key; it does not establish a signer's identity.
	AssertionVerifyPayloadKey AssertionVerificationMode = "payload-key"
	// AssertionVerifyTrustedKey uses the rule's Key with no payload-key fallback.
	// The application is responsible for establishing trust in that key.
	AssertionVerifyTrustedKey AssertionVerificationMode = "trusted-key"
)

// AssertionRule separates cryptographic verification from application checks
// of assertion contents. Validate runs after the selected verification succeeds
// (or is explicitly skipped). A validator error rejects the entire TDF.
type AssertionRule struct {
	Verification AssertionVerificationMode
	// Key is required only for AssertionVerifyTrustedKey; otherwise it must be empty.
	Key AssertionKey
	// Validate checks application semantics, such as schema, scope, or claims.
	// When verification is skipped, its input remains cryptographically untrusted.
	Validate func(context.Context, Assertion) error
}

type AssertionStatus string

const (
	AssertionPending   AssertionStatus = "pending"
	AssertionUnchecked AssertionStatus = "unchecked"
	AssertionVerified  AssertionStatus = "verified"
	AssertionRejected  AssertionStatus = "rejected"
)

// AssertionResult records checks during the most recent initialization attempt.
// Verified means the signature, contents hash, and TDF binding passed; it does
// not by itself establish signer identity. Validated means a supplied content
// validator returned nil. Rejected or pending results must not be trusted.
type AssertionResult struct {
	Index        int
	ID           string
	Verification AssertionVerificationMode
	Status       AssertionStatus
	Validated    bool
	Err          error
}

// AssertionResults returns a copy of the most recent assertion check results.
// Before checks begin it returns nil. Results are diagnostic: callers must also
// require successful Init before using assertions, metadata, or plaintext.
// Like Reader's other methods, this must not be called concurrently with reads.
func (r *Reader) AssertionResults() []AssertionResult {
	return slices.Clone(r.assertionResults)
}

// WithAssertionPolicy selects application rules for assertion verification and
// content validation. It cannot be combined with WithAssertionVerificationKeys
// or WithDisableAssertionVerification, including explicit false or empty keys.
// Without this option, existing SDK verification defaults remain unchanged.
func WithAssertionPolicy(policy AssertionPolicy) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		if policy == nil {
			return errors.New("assertion policy must not be nil")
		}
		c.assertionPolicy = policy
		return nil
	}
}

func (r *Reader) checkAssertions(ctx context.Context, aggregateHash, payloadKey []byte) error {
	assertions := slices.Clone(r.manifest.Assertions)
	r.assertionResults = make([]AssertionResult, len(assertions))
	for i, assertion := range assertions {
		r.assertionResults[i] = AssertionResult{Index: i, ID: assertion.ID, Status: AssertionPending}
	}
	var rules []AssertionRule
	if r.config.assertionPolicy != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		rules, err = r.config.assertionPolicy(ctx, slices.Clone(assertions))
		if err != nil {
			return fmt.Errorf("assertion policy: %w", err)
		}
		if len(rules) != len(assertions) {
			return errors.New("assertion policy must return one rule per assertion")
		}
	}
	for i, assertion := range assertions {
		rule, err := r.assertionRule(i, assertion.ID, rules)
		result := &r.assertionResults[i]
		result.Verification = rule.Verification
		if err == nil {
			err = checkAssertionRule(ctx, assertion, rule, aggregateHash, payloadKey, r.manifest.TDFVersion == "")
		}
		if err != nil {
			result.Status, result.Err = AssertionRejected, err
			return err
		}
		result.Status = AssertionVerified
		if rule.Verification == AssertionSkipVerification {
			result.Status = AssertionUnchecked
		}
		result.Validated = rule.Validate != nil
	}
	// Also reject cancellation after a policy on an empty assertion set.
	return ctx.Err()
}

func (r *Reader) assertionRule(index int, id string, rules []AssertionRule) (AssertionRule, error) {
	if r.config.assertionPolicy != nil {
		return rules[index], nil
	}
	if r.config.disableAssertionVerification {
		return AssertionRule{Verification: AssertionSkipVerification}, nil
	}
	if !r.config.verifiers.IsEmpty() {
		key, err := r.config.verifiers.Get(id)
		if err != nil {
			return AssertionRule{}, fmt.Errorf("%w: %w", ErrAssertionFailure{ID: id}, err)
		}
		if !key.IsEmpty() {
			return AssertionRule{Verification: AssertionVerifyTrustedKey, Key: key}, nil
		}
	}
	return AssertionRule{Verification: AssertionVerifyPayloadKey}, nil
}

func checkAssertionRule(ctx context.Context, assertion Assertion, rule AssertionRule, aggregateHash, payloadKey []byte, legacy bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := rule.Key
	switch rule.Verification {
	case AssertionSkipVerification, AssertionVerifyPayloadKey:
		if !key.IsEmpty() {
			return fmt.Errorf("%w: key is only allowed with trusted-key verification", ErrAssertionFailure{ID: assertion.ID})
		}
		key = AssertionKey{Alg: AssertionKeyAlgHS256, Key: payloadKey}
	case AssertionVerifyTrustedKey:
		if key.Key == nil || key.Alg == "" {
			return fmt.Errorf("%w: trusted-key verification requires a key and algorithm", ErrAssertionFailure{ID: assertion.ID})
		}
	default:
		return fmt.Errorf("%w: unknown assertion verification mode %q", ErrAssertionFailure{ID: assertion.ID}, rule.Verification)
	}
	if rule.Verification != AssertionSkipVerification {
		if err := verifyAssertionBinding(assertion, key, aggregateHash, legacy); err != nil {
			return err
		}
	}
	if rule.Validate != nil {
		if err := rule.Validate(ctx, assertion); err != nil {
			return fmt.Errorf("%w: assertion content validation: %w", ErrAssertionFailure{ID: assertion.ID}, err)
		}
	}
	return ctx.Err()
}

func verifyAssertionBinding(assertion Assertion, key AssertionKey, aggregateHash []byte, legacy bool) error {
	assertionHash, assertionSig, err := assertion.Verify(key)
	if err != nil {
		if errors.Is(err, errAssertionVerifyKeyFailure) {
			return fmt.Errorf("assertion verification failed: %w", err)
		}
		return fmt.Errorf("%w: assertion verification failed: %w", ErrAssertionFailure{ID: assertion.ID}, err)
	}
	hashAsHex, err := assertion.GetHash()
	if err != nil {
		return fmt.Errorf("%w: failed to get hash of assertion: %w", ErrAssertionFailure{ID: assertion.ID}, err)
	}
	hash := make([]byte, hex.DecodedLen(len(hashAsHex)))
	if _, err := hex.Decode(hash, hashAsHex); err != nil {
		return fmt.Errorf("error decoding hex string: %w", err)
	}
	if legacy {
		hash = hashAsHex
	}
	var completeHash bytes.Buffer
	completeHash.Write(aggregateHash)
	completeHash.Write(hash)
	if string(hashAsHex) != assertionHash {
		return fmt.Errorf("%w: assertion hash missmatch", ErrAssertionFailure{ID: assertion.ID})
	}
	if assertionSig != string(ocrypto.Base64Encode(completeHash.Bytes())) {
		return fmt.Errorf("%w: failed integrity check on assertion signature", ErrAssertionFailure{ID: assertion.ID})
	}
	return nil
}
