package sdk_test

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"

	"github.com/opentdf/platform/sdk"
)

func ExampleWithAssertionPolicy() {
	// Populate this keyring from trusted application configuration. The assertion
	// ID selects a key; it does not establish trust in a key carried by the TDF.
	trustedKeys := map[string]*rsa.PublicKey{}
	option := sdk.WithAssertionPolicy(func(_ context.Context, assertions []sdk.Assertion) ([]sdk.AssertionRule, error) {
		rules := make([]sdk.AssertionRule, len(assertions))
		seen := make(map[string]bool)
		for i, assertion := range assertions {
			if seen[assertion.ID] {
				return nil, errors.New("duplicate assertion ID")
			}
			seen[assertion.ID] = true
			if assertion.ID != "classification" {
				// This application does not use other assertions for decisions.
				rules[i] = sdk.AssertionRule{Verification: sdk.AssertionSkipVerification}
				continue
			}
			key := trustedKeys[assertion.ID]
			if key == nil {
				return nil, errors.New("no trusted classification signer")
			}
			rules[i] = sdk.AssertionRule{
				Verification: sdk.AssertionVerifyTrustedKey,
				Key:          sdk.AssertionKey{Alg: sdk.AssertionKeyAlgRS256, Key: key},
				Validate: func(_ context.Context, a sdk.Assertion) error {
					if a.Scope != sdk.PayloadScope || a.AppliesToState != sdk.Unencrypted || a.Statement.Schema != "urn:example:classification:v1" || a.Statement.Format != "json" {
						return errors.New("unexpected classification assertion semantics")
					}
					var claim struct {
						Classification string `json:"classification"`
					}
					if err := json.Unmarshal([]byte(a.Statement.Value), &claim); err != nil {
						return err
					}
					if claim.Classification != "public" {
						return errors.New("classification not permitted")
					}
					return nil
				},
			}
		}
		if !seen["classification"] {
			return nil, errors.New("required classification assertion missing")
		}
		return rules, nil
	})
	// Pass option to SDK.LoadTDF, then call reader.Init(ctx) before consuming
	// reader.Manifest().Assertions. An Init error rejects the entire TDF.
	_ = option
	// Output:
}
