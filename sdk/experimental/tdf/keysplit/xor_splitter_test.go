// Experimental: This package is EXPERIMENTAL and may change or be removed at any time

package keysplit

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	kasAu               = "https://kas.au/"
	kasCa               = "https://kas.ca/"
	kasUk               = "https://kas.uk/"
	kasNz               = "https://kas.nz/"
	kasUs               = "https://kas.us/"
	kasUsHCS            = "https://hcs.kas.us/"
	kasUsSA             = "https://si.kas.us/"
	specifiedKas        = "https://attr.kas.com/"
	evenMoreSpecificKas = "https://value.kas.com/"
	lessSpecificKas     = "https://namespace.kas.com/"

	// Mock public keys for testing (real RSA-2048 keys)
	mockRSAPublicKey1 = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtQ2ZuyT/p32SFmWTj+wQ
huQwR4IJSzlJ7CqZ4fOXw90rA2joK27dIGiHrtkQHGhS4SK1mvkYyJaREoppMFRc
AyZWCgixbSdwYJS/KN0hjLIdhtkdBlZDaZN2ayTf2sZjWzOLL2cYzzVsAy9tGL8a
bMqf91DEHv+l58fPxmbJ/i6YFFQoOEsyWnPhXdiExe6poQDCHJFYYOp6iu5kOPWr
jKFj9eGXuFR/CJQ/uxTSM+8/7Ejmi8Oa52TQAUhMPH0U1CRFm/NuiFoFissa0jJC
J3k6syxvf45mPrbtlhcELskXrquDtJOpIMQmEwfuV4j8iLNwVlsR2tAbClJi6UOy
SQIDAQAB
-----END PUBLIC KEY-----`

	mockRSAPublicKey2 = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqTQAfdLrf+Kdd+Sk8dH0
mSk57jtkdJ8TNs2VOEs1UWXj8KBOyWckzfV/vXbKWH6NuKAQ2rMGaHB4lUpZ7G30
7IAvVbFn38zGhcpsGK2PiT/LE0QNU8+ZNWB1ai0YNE4My9FYr3Kz+ow+UqzMWl70
ijPXa5tNVb8AWWvXJfzMJczVIzUAu9lUu7ZYhe3ILI4gtc9dHKvrnA5nSBOkGmtL
AZNLLMd8SyacVMMHheZmcFwfPlMwxjE+5txpE2DAVdUbPhiDevXOojXWjTqCIctL
Pg+MdeACAlGz8h3E1TrlqCTqiGXR8vhN2AmybfYn0OMOEcsLlINsgxkzDhRYA1Dv
awIDAQAB
-----END PUBLIC KEY-----`
)

func testMappedKey(uri, kid string) *policy.SimpleKasKey {
	return &policy.SimpleKasKey{KasUri: uri, PublicKey: &policy.SimpleKasPublicKey{Algorithm: policy.Algorithm_ALGORITHM_RSA_2048, Kid: kid, Pem: mockRSAPublicKey1}}
}

func createMockValue(fqn, grantKas, kid string, rule policy.AttributeRuleTypeEnum) *policy.Value {
	// Extract attribute definition FQN from value FQN
	// https://example.com/attr/Region/value/Europe -> https://example.com/attr/Region
	parts := strings.Split(fqn, "/value/")
	if len(parts) != 2 {
		panic("Invalid FQN format: " + fqn)
	}
	attrFQN := parts[0]
	valuePart := parts[1]

	// Extract authority and attribute name
	attrParts := strings.Split(attrFQN, "/")
	if len(attrParts) < 5 {
		panic("Invalid attribute FQN format: " + attrFQN)
	}
	authority := strings.Join(attrParts[0:3], "/")
	attrName := attrParts[4]

	namespace := &policy.Namespace{
		Id:   "test",
		Name: "test.com",
		Fqn:  authority,
	}

	attribute := &policy.Attribute{
		Id:        "test-attr-" + attrName,
		Namespace: namespace,
		Name:      attrName,
		Rule:      rule,
		Fqn:       attrFQN, // This is the key - use attribute FQN, not value FQN
	}

	value := &policy.Value{
		Id:        "test-value-" + valuePart,
		Attribute: attribute,
		Value:     valuePart,
		Fqn:       fqn,
	}

	if grantKas != "" {
		value.KasKeys = []*policy.SimpleKasKey{testMappedKey(grantKas, kid)}
	}

	return value
}

func TestXORSplitter_GenerateSplits_BasicCases(t *testing.T) {
	tests := []struct {
		name     string
		attrs    []*policy.Value
		dek      []byte
		expected int // expected number of splits
		wantErr  bool
	}{
		{
			name:     "empty attributes with default KAS",
			attrs:    []*policy.Value{},
			dek:      make([]byte, 32),
			expected: 1, // default KAS
			wantErr:  false,
		},
		{
			name: "single attribute with grant",
			attrs: []*policy.Value{
				createMockValue("https://test.com/attr/test/value/test", kasUs, "r1", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF),
			},
			dek:      make([]byte, 32),
			expected: 1,
			wantErr:  false,
		},
		{
			name:    "invalid DEK length",
			attrs:   []*policy.Value{},
			dek:     make([]byte, 16), // wrong length
			wantErr: true,
		},
		{
			name:    "nil DEK",
			attrs:   []*policy.Value{},
			dek:     nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))

			result, err := splitter.GenerateSplits(t.Context(), tt.attrs, tt.dek)

			if tt.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Len(t, result.Splits, tt.expected)

			// Verify XOR reconstruction
			if len(result.Splits) > 1 {
				verifyXORReconstruction(t, tt.dek, result.Splits)
			}
		})
	}
}

func TestXORSplitter_AttributeHierarchy(t *testing.T) {
	tests := []struct {
		name           string
		createValue    func() *policy.Value
		defaultKAS     string
		expectedKAS    string
		expectedSplits int
	}{
		{
			name: "value-level grants take precedence",
			createValue: func() *policy.Value {
				v := createMockValue("https://test.com/attr/test/value/test", evenMoreSpecificKas, "r1", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
				// Add definition-level grants that should be overridden
				v.Attribute.KasKeys = []*policy.SimpleKasKey{testMappedKey(specifiedKas, "r1")}
				return v
			},
			defaultKAS:     kasUs,
			expectedKAS:    evenMoreSpecificKas,
			expectedSplits: 1,
		},
		{
			name: "definition-level grants when no value grants",
			createValue: func() *policy.Value {
				v := createMockValue("https://test.com/attr/test/value/test", "", "", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
				v.Attribute.KasKeys = []*policy.SimpleKasKey{testMappedKey(specifiedKas, "r1")}
				return v
			},
			defaultKAS:     kasUs,
			expectedKAS:    specifiedKas,
			expectedSplits: 1,
		},
		{
			name: "namespace-level grants when no definition or value grants",
			createValue: func() *policy.Value {
				v := createMockValue("https://test.com/attr/test/value/test", "", "", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
				v.Attribute.Namespace.KasKeys = []*policy.SimpleKasKey{testMappedKey(lessSpecificKas, "r1")}
				return v
			},
			defaultKAS:     kasUs,
			expectedKAS:    lessSpecificKas,
			expectedSplits: 1,
		},
		{
			name: "default KAS when no grants at any level",
			createValue: func() *policy.Value {
				return createMockValue("https://test.com/attr/test/value/test", "", "", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
			},
			defaultKAS:     kasUs,
			expectedKAS:    kasUs,
			expectedSplits: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: tt.defaultKAS}))
			dek := make([]byte, 32)
			_, err := rand.Read(dek)
			require.NoError(t, err)

			attrs := []*policy.Value{tt.createValue()}

			result, err := splitter.GenerateSplits(t.Context(), attrs, dek)
			require.NoError(t, err)
			require.NotNil(t, result)

			assert.Len(t, result.Splits, tt.expectedSplits)

			// Check that the expected KAS is used
			found := false
			for _, split := range result.Splits {
				for _, kasURL := range split.KASURLs {
					if kasURL == tt.expectedKAS {
						found = true
						break
					}
				}
			}
			assert.True(t, found, "Expected KAS %s not found in splits", tt.expectedKAS)
		})
	}
}

func TestXORSplitter_AttributeRules(t *testing.T) {
	tests := []struct {
		name           string
		rule           policy.AttributeRuleTypeEnum
		values         []string
		kasURLs        []string
		expectedSplits int
		description    string
	}{
		{
			name:           "anyOf rule - values share split",
			rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			values:         []string{"value1", "value2"},
			kasURLs:        []string{kasUs, kasCa},
			expectedSplits: 1, // anyOf means they share the same split
			description:    "anyOf: all values should share the same split",
		},
		{
			name:           "allOf rule - each value gets own split",
			rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
			values:         []string{"value1", "value2"},
			kasURLs:        []string{kasUs, kasCa},
			expectedSplits: 2, // allOf means each gets its own split
			description:    "allOf: each value should get its own split",
		},
		{
			name:           "hierarchy rule - ordered evaluation",
			rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			values:         []string{"value1", "value2"},
			kasURLs:        []string{kasUs, kasCa},
			expectedSplits: 1, // hierarchy typically results in single split based on precedence
			description:    "hierarchy: should result in precedence-based splitting",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))
			dek := make([]byte, 32)
			_, err := rand.Read(dek)
			require.NoError(t, err)

			// Create attributes with the specified rule
			var attrs []*policy.Value
			for i, value := range tt.values {
				kasURL := tt.kasURLs[i%len(tt.kasURLs)]
				fqn := "https://test.com/attr/test-attr/value/" + value
				attr := createMockValue(fqn, kasURL, "r1", tt.rule)
				attrs = append(attrs, attr)
			}

			result, err := splitter.GenerateSplits(t.Context(), attrs, dek)
			require.NoError(t, err)
			require.NotNil(t, result)

			assert.Len(t, result.Splits, tt.expectedSplits, tt.description)

			// Verify XOR reconstruction works
			if len(result.Splits) > 1 {
				verifyXORReconstruction(t, dek, result.Splits)
			}
		})
	}
}

func TestXORSplitter_SplitResultContent(t *testing.T) {
	splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	require.NoError(t, err)

	// Create a simple attribute with grant
	attr := createMockValue("https://test.com/attr/test/value/test", kasUs, "r1", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)

	// Generate splits
	result, err := splitter.GenerateSplits(t.Context(), []*policy.Value{attr}, dek)
	require.NoError(t, err)
	require.NotNil(t, result)

	// Verify split result structure
	assert.Len(t, result.Splits, 1, "Should have one split")
	split := result.Splits[0]
	assert.Equal(t, dek, split.Data, "Single split should contain original DEK")
	assert.Contains(t, split.KASURLs, kasUs, "Split should reference the KAS URL")

	// Verify public keys are collected
	assert.Contains(t, result.KASPublicKeys, kasUs, "Result should contain public key for KAS")
	pubKey := result.KASPublicKeys[kasUs]
	assert.Equal(t, kasUs, pubKey.URL)
	assert.Equal(t, "r1", pubKey.KID)
	assert.NotEmpty(t, pubKey.PEM)
}

func TestXORSplitter_ErrorHandling(t *testing.T) {
	tests := []struct {
		name    string
		setup   func() (*XORSplitter, []*policy.Value, []byte)
		wantErr string
	}{
		{
			name: "no default KAS configured",
			setup: func() (*XORSplitter, []*policy.Value, []byte) {
				splitter := NewXORSplitter() // no default KAS
				return splitter, []*policy.Value{}, make([]byte, 32)
			},
			wantErr: "no default KAS",
		},
		{
			name: "invalid DEK size",
			setup: func() (*XORSplitter, []*policy.Value, []byte) {
				splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))
				return splitter, []*policy.Value{}, make([]byte, 16) // wrong size
			},
			wantErr: "invalid DEK",
		},
		{
			name: "empty DEK",
			setup: func() (*XORSplitter, []*policy.Value, []byte) {
				splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))
				return splitter, []*policy.Value{}, []byte{}
			},
			wantErr: "DEK cannot be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			splitter, attrs, dek := tt.setup()

			_, err := splitter.GenerateSplits(t.Context(), attrs, dek)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// verifyXORReconstruction is a shared helper to verify XOR reconstruction works
func verifyXORReconstruction(t *testing.T, originalDEK []byte, splits []Split) {
	t.Helper()

	if len(splits) == 1 {
		assert.Equal(t, originalDEK, splits[0].Data, "Single split should contain original DEK")
		return
	}

	reconstructed := make([]byte, len(originalDEK))
	for _, split := range splits {
		for i, b := range split.Data {
			reconstructed[i] ^= b
		}
	}
	assert.Equal(t, originalDEK, reconstructed, "XOR reconstruction should match original DEK")
}

func TestXORSplitter_ConfigurationOptions(t *testing.T) {
	t.Run("WithDefaultKAS option", func(t *testing.T) {
		defaultKAS := &policy.SimpleKasKey{
			KasUri: kasUs,
			PublicKey: &policy.SimpleKasPublicKey{
				Kid:       "default-key",
				Pem:       mockRSAPublicKey1,
				Algorithm: policy.Algorithm_ALGORITHM_RSA_2048,
			},
		}

		splitter := NewXORSplitter(WithDefaultKAS(defaultKAS))

		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)

		// Test with empty attributes (should use default KAS)
		result, err := splitter.GenerateSplits(t.Context(), []*policy.Value{}, dek)
		require.NoError(t, err)
		require.NotNil(t, result)

		assert.Len(t, result.Splits, 1, "Empty attributes should use default KAS")
		assert.Contains(t, result.Splits[0].KASURLs, kasUs, "Should use configured default KAS")
		assert.Contains(t, result.KASPublicKeys, kasUs, "Should include default KAS public key")

		pubKey := result.KASPublicKeys[kasUs]
		assert.Equal(t, kasUs, pubKey.URL)
		assert.Equal(t, "default-key", pubKey.KID)
		assert.Equal(t, mockRSAPublicKey1, pubKey.PEM)
	})

	t.Run("split ID generation", func(t *testing.T) {
		splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))

		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)

		result, err := splitter.GenerateSplits(t.Context(), []*policy.Value{}, dek)
		require.NoError(t, err)
		require.NotNil(t, result)

		assert.Len(t, result.Splits, 1)
		assert.NotEmpty(t, result.Splits[0].ID, "Split should have a non-empty ID")
	})

	t.Run("no options - minimal configuration", func(t *testing.T) {
		splitter := NewXORSplitter()

		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)

		// Should error with empty attributes and no default KAS
		_, err = splitter.GenerateSplits(t.Context(), []*policy.Value{}, dek)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no default KAS")
	})
}

func TestXORSplitter_ComplexScenarios(t *testing.T) {
	t.Run("multiple attributes with different KAS", func(t *testing.T) {
		splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)

		attrs := []*policy.Value{
			createMockValue("https://test.com/attr/level/value/manager", kasUs, "r1", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF),
			createMockValue("https://test.com/attr/region/value/europe", kasUk, "r1", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF),
			createMockValue("https://test.com/attr/project/value/alpha", kasUsHCS, "r2", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF),
		}

		result, err := splitter.GenerateSplits(t.Context(), attrs, dek)
		require.NoError(t, err)
		require.NotNil(t, result)

		// Should have multiple splits due to different KAS requirements
		assert.Greater(t, len(result.Splits), 1, "Should have multiple splits for different KAS")

		// Verify XOR reconstruction
		verifyXORReconstruction(t, dek, result.Splits)
	})

	t.Run("attribute with multiple KAS in grants", func(t *testing.T) {
		splitter := NewXORSplitter(WithDefaultKAS(&policy.SimpleKasKey{KasUri: kasUs}))
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)

		// Create attribute with multiple KAS grants
		attr := createMockValue("https://test.com/attr/multi/value/test", "", "", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
		attr.KasKeys = []*policy.SimpleKasKey{testMappedKey(kasUs, "r1"), testMappedKey(kasUk, "r1"), testMappedKey(kasCa, "r1")}

		result, err := splitter.GenerateSplits(t.Context(), []*policy.Value{attr}, dek)
		require.NoError(t, err)
		require.NotNil(t, result)

		// Should create a split that includes all the KAS URLs
		found := false
		for _, split := range result.Splits {
			if len(split.KASURLs) > 1 {
				found = true
				assert.Contains(t, split.KASURLs, kasUs)
				assert.Contains(t, split.KASURLs, kasUk)
				assert.Contains(t, split.KASURLs, kasCa)
			}
		}
		assert.True(t, found, "Should find split with multiple KAS URLs")
	})
}

func TestXORSplitter_UnmappedAttributeUsesDefaultKey(t *testing.T) {
	base := testMappedKey(kasUs, "base")
	splitter := NewXORSplitter(WithDefaultKAS(base))
	value := createMockValue("https://test.com/attr/test/value/test", "", "", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF)
	result, err := splitter.GenerateSplits(t.Context(), []*policy.Value{value}, make([]byte, 32))
	require.NoError(t, err)
	require.Len(t, result.Splits, 1)
	require.Equal(t, []string{kasUs}, result.Splits[0].KASURLs)
	require.Equal(t, "base", result.KASPublicKeys[kasUs].KID)
	require.Equal(t, mockRSAPublicKey1, result.KASPublicKeys[kasUs].PEM)
}

func TestXORSplitter_RejectsHostlessMappedEndpoints(t *testing.T) {
	for _, endpoint := range []string{"https://", "http://", "https:///kas", "https://:443/kas", "ftp://kas.example.com", "https://bad host/"} {
		t.Run(endpoint, func(t *testing.T) {
			rule := policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF
			valid := createMockValue("https://test.com/attr/team/value/one", kasUs, "r1", rule)
			invalid := createMockValue("https://test.com/attr/team/value/two", endpoint, "r1", rule)
			splitter := NewXORSplitter(WithDefaultKAS(testMappedKey(kasCa, "base")))
			result, err := splitter.GenerateSplits(t.Context(), []*policy.Value{valid, invalid}, make([]byte, 32))
			require.ErrorContains(t, err, "invalid mapped key")
			require.Nil(t, result)
		})
	}
}

func TestXORSplitter_AcceptsValidMappedEndpoints(t *testing.T) {
	for _, endpoint := range []string{"https://kas.example.com:8443/kas", "http://127.0.0.1:8080/kas", "https://[::1]:443/kas"} {
		t.Run(endpoint, func(t *testing.T) {
			value := createMockValue("https://test.com/attr/team/value/one", endpoint, "r1", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF)
			result, err := NewXORSplitter().GenerateSplits(t.Context(), []*policy.Value{value}, make([]byte, 32))
			require.NoError(t, err)
			require.Len(t, result.Splits, 1)
			require.Equal(t, []string{endpoint}, result.Splits[0].KASURLs)
		})
	}
}

func TestXORSplitter_MissingDefaultExplainsOfflineFallback(t *testing.T) {
	value := createMockValue("https://test.com/attr/team/value/one", "", "", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF)
	for _, tc := range []struct {
		name   string
		values []*policy.Value
		want   error
	}{
		{"no attributes", nil, ErrNoDefaultKAS},
		{"unmapped attributes", []*policy.Value{value}, ErrNoSplitsGenerated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewXORSplitter().GenerateSplits(t.Context(), tc.values, make([]byte, 32))
			require.ErrorIs(t, err, tc.want)
			require.ErrorContains(t, err, "pass it using WithDefaultKAS")
		})
	}
}

func TestXORSplitter_RejectsMixedKeysOnOneValue(t *testing.T) {
	value := createMockValue("https://test.com/attr/team/value/one", kasUs, "r1", policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF)
	value.KasKeys = append(value.KasKeys, testMappedKey("https://", "r1"))
	splitter := NewXORSplitter(WithDefaultKAS(testMappedKey(kasCa, "base")))
	result, err := splitter.GenerateSplits(t.Context(), []*policy.Value{value}, make([]byte, 32))
	require.ErrorContains(t, err, "invalid mapped key")
	require.Nil(t, result)
}
