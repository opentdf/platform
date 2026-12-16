// Experimental: This package is EXPERIMENTAL and may change or be removed at any time

package keysplit

import (
	"testing"

	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatAlgorithm(t *testing.T) {
	tests := []struct {
		name     string
		alg      policy.Algorithm
		expected string
	}{
		{
			name:     "unspecified algorithm",
			alg:      policy.Algorithm_ALGORITHM_UNSPECIFIED,
			expected: "unknown",
		},
		{
			name:     "EC P256",
			alg:      policy.Algorithm_ALGORITHM_EC_P256,
			expected: "ec:secp256r1",
		},
		{
			name:     "EC P384",
			alg:      policy.Algorithm_ALGORITHM_EC_P384,
			expected: "ec:secp384r1",
		},
		{
			name:     "EC P521",
			alg:      policy.Algorithm_ALGORITHM_EC_P521,
			expected: "ec:secp521r1",
		},
		{
			name:     "RSA 2048",
			alg:      policy.Algorithm_ALGORITHM_RSA_2048,
			expected: "rsa:2048",
		},
		{
			name:     "RSA 4096",
			alg:      policy.Algorithm_ALGORITHM_RSA_4096,
			expected: "rsa:4096",
		},
		{
			name:     "HPQT X-Wing",
			alg:      policy.Algorithm_ALGORITHM_HPQT_XWING,
			expected: "hpqt:xwing",
		},
		{
			name:     "HPQT P256+ML-KEM-768",
			alg:      policy.Algorithm_ALGORITHM_HPQT_SECP256R1_MLKEM768,
			expected: "hpqt:secp256r1-mlkem768",
		},
		{
			name:     "HPQT P384+ML-KEM-1024",
			alg:      policy.Algorithm_ALGORITHM_HPQT_SECP384R1_MLKEM1024,
			expected: "hpqt:secp384r1-mlkem1024",
		},
		{
			name:     "unknown algorithm value",
			alg:      policy.Algorithm(999),
			expected: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatAlgorithm(tt.alg)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestMappedKeyValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		keys    []*policy.SimpleKasKey
		wantErr bool
	}{
		{"valid", []*policy.SimpleKasKey{testMappedKey(kasUs, "r1")}, false},
		{"nil", []*policy.SimpleKasKey{nil}, true},
		{"missing public key", []*policy.SimpleKasKey{{KasUri: kasUs}}, true},
		{"mixed valid and invalid", []*policy.SimpleKasKey{testMappedKey(kasUs, "r1"), nil}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMappedKeys(tc.keys, "fqn")
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestResolveAttributeGrants_EdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		value   *policy.Value
		wantErr bool
		errMsg  string
	}{
		{
			name:    "nil value",
			value:   nil,
			wantErr: true,
			errMsg:  "value is nil",
		},
		{
			name: "value with nil attribute",
			value: &policy.Value{
				Id:        "test",
				Fqn:       "https://test.com/attr/test/value/test",
				Attribute: nil,
			},
			wantErr: true,
			errMsg:  "no mapped keys found",
		},
		{
			name: "attribute with nil namespace",
			value: &policy.Value{
				Id:  "test",
				Fqn: "https://test.com/attr/test/value/test",
				Attribute: &policy.Attribute{
					Id:        "test-attr",
					Name:      "test",
					Namespace: nil,
				},
			},
			wantErr: true,
			errMsg:  "no mapped keys found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := resolveAttributeGrants(tt.value)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestCollectAllPublicKeys(t *testing.T) {
	assignments := []SplitAssignment{
		{
			SplitID: "split1",
			KASURLs: []string{"https://kas1.com"},
			Keys: map[string]*policy.SimpleKasPublicKey{
				"https://kas1.com": {
					Kid:       "key1",
					Pem:       "-----BEGIN PUBLIC KEY-----\nKEY1\n-----END PUBLIC KEY-----",
					Algorithm: policy.Algorithm_ALGORITHM_RSA_2048,
				},
			},
		},
		{
			SplitID: "split2",
			KASURLs: []string{"https://kas2.com"},
			Keys: map[string]*policy.SimpleKasPublicKey{
				"https://kas2.com": {
					Kid:       "key2",
					Pem:       "-----BEGIN PUBLIC KEY-----\nKEY2\n-----END PUBLIC KEY-----",
					Algorithm: policy.Algorithm_ALGORITHM_EC_P256,
				},
			},
		},
		{
			SplitID: "split3",
			KASURLs: []string{"https://kas3.com"},
			Keys: map[string]*policy.SimpleKasPublicKey{
				"https://kas3.com": nil, // nil key should be skipped
			},
		},
	}

	result := collectAllPublicKeys(assignments)

	expected := map[string]KASPublicKey{
		"https://kas1.com": {
			URL:       "https://kas1.com",
			KID:       "key1",
			PEM:       "-----BEGIN PUBLIC KEY-----\nKEY1\n-----END PUBLIC KEY-----",
			Algorithm: "rsa:2048",
		},
		"https://kas2.com": {
			URL:       "https://kas2.com",
			KID:       "key2",
			PEM:       "-----BEGIN PUBLIC KEY-----\nKEY2\n-----END PUBLIC KEY-----",
			Algorithm: "ec:secp256r1",
		},
	}

	assert.Equal(t, expected, result)
}
