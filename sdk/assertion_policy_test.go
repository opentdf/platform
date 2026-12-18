package sdk

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func policyAssertions(t *testing.T, legacy bool) ([]Assertion, []byte, []byte) {
	t.Helper()
	aggregate, key := []byte("segment hashes"), []byte("01234567890123456789012345678901")
	assertions, err := signAssertions(aggregate, []AssertionConfig{{ID: "required", Type: BaseAssertion, Scope: PayloadScope, Statement: Statement{Format: "json", Schema: "urn:test", Value: `{"allowed":true}`}}}, key, legacy)
	require.NoError(t, err)
	return assertions, aggregate, key
}

func TestAssertionPolicyChecks(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{true: "legacy", false: "modern"}[legacy], func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				edit    func(*Reader, *[]byte)
				mode    AssertionVerificationMode
				wantErr bool
			}{
				{name: "payload key", mode: AssertionVerifyPayloadKey},
				{name: "trusted key", mode: AssertionVerifyTrustedKey},
				{name: "explicit skip", mode: AssertionSkipVerification, edit: func(r *Reader, _ *[]byte) { r.manifest.Assertions[0].Binding.Signature = "invalid" }},
				{name: "invalid signature", mode: AssertionVerifyPayloadKey, edit: func(r *Reader, _ *[]byte) { r.manifest.Assertions[0].Binding.Signature = "invalid" }, wantErr: true},
				{name: "changed contents", mode: AssertionVerifyPayloadKey, edit: func(r *Reader, _ *[]byte) { r.manifest.Assertions[0].Statement.Value = "tampered" }, wantErr: true},
				{name: "transplanted assertion", mode: AssertionVerifyPayloadKey, edit: func(_ *Reader, aggregate *[]byte) { *aggregate = []byte("different payload") }, wantErr: true},
				{name: "implicit mode rejected", wantErr: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertions, aggregate, key := policyAssertions(t, legacy)
					r := &Reader{manifest: Manifest{Assertions: assertions}}
					if !legacy {
						r.manifest.TDFVersion = "4.3.0"
					}
					if tc.edit != nil {
						tc.edit(r, &aggregate)
					}
					validated := false
					r.config.assertionPolicy = func(_ context.Context, got []Assertion) ([]AssertionRule, error) {
						// Mutating policy input cannot replace the assertion under verification.
						got[0].Statement.Value = "policy mutation"
						rule := AssertionRule{Verification: tc.mode, Validate: func(_ context.Context, a Assertion) error {
							validated = true
							assert.NotEqual(t, "policy mutation", a.Statement.Value)
							return nil
						}}
						if tc.mode == AssertionVerifyTrustedKey {
							rule.Key = AssertionKey{Alg: AssertionKeyAlgHS256, Key: key}
						}
						return []AssertionRule{rule}, nil
					}
					err := r.checkAssertions(t.Context(), aggregate, key)
					result := r.AssertionResults()
					require.Len(t, result, 1)
					if tc.wantErr {
						require.Error(t, err)
						assert.False(t, validated)
						assert.Equal(t, AssertionRejected, result[0].Status)
						return
					}
					require.NoError(t, err)
					assert.True(t, validated)
					assert.True(t, result[0].Validated)
					expected := AssertionVerified
					if tc.mode == AssertionSkipVerification {
						expected = AssertionUnchecked
					}
					assert.Equal(t, expected, result[0].Status)
					result[0].Status = AssertionRejected
					assert.Equal(t, expected, r.AssertionResults()[0].Status)
				})
			}
		})
	}
}

func TestAssertionPolicyRejectsIncompleteRulesAndUntrustedKeys(t *testing.T) {
	assertions, aggregate, key := policyAssertions(t, false)
	for _, rule := range []AssertionRule{
		{Verification: AssertionVerifyTrustedKey},
		{Verification: AssertionVerifyTrustedKey, Key: AssertionKey{Alg: AssertionKeyAlgHS256}},
		{Verification: AssertionVerifyTrustedKey, Key: AssertionKey{Alg: AssertionKeyAlgHS256, Key: []byte("wrong key")}},
		{Verification: AssertionVerifyPayloadKey, Key: AssertionKey{Alg: AssertionKeyAlgHS256, Key: key}},
		{Verification: AssertionSkipVerification, Key: AssertionKey{Alg: AssertionKeyAlgHS256, Key: key}},
	} {
		r := &Reader{manifest: Manifest{Assertions: assertions, TDFVersion: "4.3.0"}}
		r.config.assertionPolicy = func(context.Context, []Assertion) ([]AssertionRule, error) { return []AssertionRule{rule}, nil }
		require.Error(t, r.checkAssertions(t.Context(), aggregate, key))
	}
	for _, count := range []int{0, 2} {
		r := &Reader{manifest: Manifest{Assertions: assertions}}
		r.config.assertionPolicy = func(context.Context, []Assertion) ([]AssertionRule, error) { return make([]AssertionRule, count), nil }
		require.ErrorContains(t, r.checkAssertions(t.Context(), aggregate, key), "one rule per assertion")
	}
}

func TestAssertionPolicyOptionConflicts(t *testing.T) {
	policy := WithAssertionPolicy(func(context.Context, []Assertion) ([]AssertionRule, error) { return nil, nil })
	for _, legacy := range []TDFReaderOption{WithDisableAssertionVerification(false), WithDisableAssertionVerification(true), WithAssertionVerificationKeys(AssertionVerificationKeys{})} {
		for _, opts := range [][]TDFReaderOption{{legacy, policy}, {policy, legacy}} {
			_, err := newTDFReaderConfig(opts...)
			require.ErrorContains(t, err, "cannot be combined")
		}
	}
	_, err := newTDFReaderConfig(WithAssertionPolicy(nil))
	require.ErrorContains(t, err, "must not be nil")
}

func TestAssertionPolicyRequiredSetAndCancellation(t *testing.T) {
	sentinel := errors.New("missing required assertion")
	r := &Reader{}
	called := false
	r.config.assertionPolicy = func(_ context.Context, a []Assertion) ([]AssertionRule, error) {
		called = true
		require.Empty(t, a)
		return nil, sentinel
	}
	require.ErrorIs(t, r.checkAssertions(t.Context(), nil, nil), sentinel)
	assert.True(t, called)
	ctx, cancel := context.WithCancel(t.Context())
	r.config.assertionPolicy = func(context.Context, []Assertion) ([]AssertionRule, error) { cancel(); return nil, nil }
	require.ErrorIs(t, r.checkAssertions(ctx, nil, nil), context.Canceled)
}

func TestAssertionPolicyMixedRules(t *testing.T) {
	assertions, aggregate, key := policyAssertions(t, false)
	r := &Reader{manifest: Manifest{Assertions: append(assertions, Assertion{ID: "optional"}), TDFVersion: "4.3.0"}}
	r.config.assertionPolicy = func(context.Context, []Assertion) ([]AssertionRule, error) {
		return []AssertionRule{{Verification: AssertionVerifyPayloadKey}, {Verification: AssertionSkipVerification}}, nil
	}
	require.NoError(t, r.checkAssertions(t.Context(), aggregate, key))
	require.Len(t, r.AssertionResults(), 2)
	assert.Equal(t, AssertionVerified, r.AssertionResults()[0].Status)
	assert.Equal(t, AssertionUnchecked, r.AssertionResults()[1].Status)
}

//nolint:contextcheck // Exercise the io.Reader interfaces, which initialize using a background context.
func TestAssertionPolicyBeforePlaintext(t *testing.T) {
	ctx := t.Context()
	sdk := newChunkedTestSDK(t)
	signingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	writer, kas := newChunkedWriterForTest(ctx, t)
	body := writeChunkedSegments(ctx, t, writer, [][]byte{[]byte("secret payload")})
	fin, err := writer.Finalize(ctx, WithChunkedAssertions([]AssertionConfig{{ID: "required", Type: BaseAssertion, Scope: PayloadScope, Statement: Statement{Format: "json", Schema: "urn:test", Value: `{"allowed":true}`}, SigningKey: AssertionKey{Alg: AssertionKeyAlgRS256, Key: signingKey}}}))
	require.NoError(t, err)
	archive := bytes.Join([][]byte{body, fin.Data}, nil)
	load := func(t *testing.T, opts ...TDFReaderOption) *Reader {
		t.Helper()
		r, err := sdk.LoadTDF(bytes.NewReader(archive), append([]TDFReaderOption{WithKasAllowlist([]string{kas.url})}, opts...)...)
		require.NoError(t, err)
		return r
	}
	rejection := errors.New("application rejected assertion contents")
	policy := func(reject bool) AssertionPolicy {
		return func(_ context.Context, assertions []Assertion) ([]AssertionRule, error) {
			require.Len(t, assertions, 1)
			return []AssertionRule{{Verification: AssertionVerifyTrustedKey, Key: AssertionKey{Alg: AssertionKeyAlgRS256, Key: &signingKey.PublicKey}, Validate: func(context.Context, Assertion) error {
				if reject {
					return rejection
				}
				return nil
			}}}, nil
		}
	}
	for _, method := range []string{"Init", "Read", "ReadAt", "WriteTo"} {
		t.Run(method, func(t *testing.T) {
			r := load(t, WithAssertionPolicy(policy(true)))
			assert.Nil(t, r.AssertionResults())
			var err error
			switch method {
			case "Init":
				err = r.Init(ctx)
			case "Read":
				buf := make([]byte, 100)
				var n int
				n, err = r.Read(buf)
				assert.Zero(t, n)
				assert.Equal(t, make([]byte, 100), buf)
			case "ReadAt":
				buf := make([]byte, 100)
				var n int
				n, err = r.ReadAt(buf, 0)
				assert.Zero(t, n)
				assert.Equal(t, make([]byte, 100), buf)
			case "WriteTo":
				var dest bytes.Buffer
				var n int64
				n, err = r.WriteTo(&dest)
				assert.Zero(t, n)
				assert.Empty(t, dest.Bytes())
			}
			require.ErrorIs(t, err, rejection)
			assert.Nil(t, r.payloadKey)
			assert.Empty(t, r.unencryptedMetadata)
			assert.Equal(t, AssertionRejected, r.AssertionResults()[0].Status)
		})
	}
	t.Run("trusted RSA key", func(t *testing.T) {
		r := load(t, WithAssertionPolicy(policy(false)))
		require.NoError(t, r.Init(ctx))
		plain, err := io.ReadAll(r)
		require.NoError(t, err)
		assert.Equal(t, "secret payload", string(plain))
		assert.Equal(t, AssertionVerified, r.AssertionResults()[0].Status)
		assert.True(t, r.AssertionResults()[0].Validated)
	})
	t.Run("default still verifies", func(t *testing.T) { r := load(t); require.Error(t, r.Init(ctx)); assert.Nil(t, r.payloadKey) })
	t.Run("explicit false still verifies", func(t *testing.T) {
		r := load(t, WithDisableAssertionVerification(false))
		require.Error(t, r.Init(ctx))
	})
	t.Run("explicit true skips", func(t *testing.T) {
		r := load(t, WithDisableAssertionVerification(true))
		require.NoError(t, r.Init(ctx))
		assert.Equal(t, AssertionUnchecked, r.AssertionResults()[0].Status)
	})
	t.Run("legacy trusted key", func(t *testing.T) {
		r := load(t, WithAssertionVerificationKeys(AssertionVerificationKeys{DefaultKey: AssertionKey{Alg: AssertionKeyAlgRS256, Key: &signingKey.PublicKey}}))
		require.NoError(t, r.Init(ctx))
	})
}
