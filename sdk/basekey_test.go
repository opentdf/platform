package sdk

import (
	"context"
	"errors"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/protocol/go/policy"
	wellknownpb "github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	testPem    = "a-pem"
	testKasURI = "https://test-kas.example.com"
	testKid    = "test-key-id"
)

// Mock implementation of the WellKnownServiceClient for testing
type mockWellKnownService struct {
	configMap map[string]interface{}
	err       error
	called    bool
}

// Test suite for getBaseKey function
type BaseKeyTestSuite struct {
	suite.Suite
	sdk SDK
}

func newMockWellKnownService(configMap map[string]interface{}, err error) *mockWellKnownService {
	return &mockWellKnownService{
		configMap: configMap,
		err:       err,
		called:    false,
	}
}

func (m *mockWellKnownService) GetWellKnownConfiguration(
	_ context.Context,
	_ *wellknownpb.GetWellKnownConfigurationRequest,
) (*wellknownpb.GetWellKnownConfigurationResponse, error) {
	m.called = true

	if m.err != nil {
		return nil, m.err
	}

	// Convert map to structpb
	configStruct, err := structpb.NewStruct(m.configMap)
	if err != nil {
		return nil, err
	}

	return &wellknownpb.GetWellKnownConfigurationResponse{
		Configuration: configStruct,
	}, nil
}

func TestGetKasKeyAlg(t *testing.T) {
	for _, test := range []struct {
		name     string
		algStr   string
		expected policy.Algorithm
	}{
		{
			name:     "rsa 2048",
			algStr:   string(ocrypto.RSA2048Key),
			expected: policy.Algorithm_ALGORITHM_RSA_2048,
		},
		{
			name:     "rsa 4096",
			algStr:   "rsa:4096",
			expected: policy.Algorithm_ALGORITHM_RSA_4096,
		},
		{
			name:     "ec secp256r1",
			algStr:   string(ocrypto.EC256Key),
			expected: policy.Algorithm_ALGORITHM_EC_P256,
		},
		{
			name:     "ec secp384r1",
			algStr:   string(ocrypto.EC384Key),
			expected: policy.Algorithm_ALGORITHM_EC_P384,
		},
		{
			name:     "ec secp521r1",
			algStr:   string(ocrypto.EC521Key),
			expected: policy.Algorithm_ALGORITHM_EC_P521,
		},
		{
			name:     "hybrid xwing",
			algStr:   string(ocrypto.HybridXWingKey),
			expected: policy.Algorithm_ALGORITHM_HPQT_XWING,
		},
		{
			name:     "hybrid p256 mlkem768",
			algStr:   string(ocrypto.HybridSecp256r1MLKEM768Key),
			expected: policy.Algorithm_ALGORITHM_HPQT_SECP256R1_MLKEM768,
		},
		{
			name:     "hybrid p384 mlkem1024",
			algStr:   string(ocrypto.HybridSecp384r1MLKEM1024Key),
			expected: policy.Algorithm_ALGORITHM_HPQT_SECP384R1_MLKEM1024,
		},
		{
			name:     "rsa 3072",
			algStr:   string(ocrypto.RSA3072Key),
			expected: policy.Algorithm_ALGORITHM_RSA_3072,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := getKasKeyAlg(test.algStr)
			require.NoError(t, err)
			assert.Equal(t, test.expected, result, "Algorithm enum mismatch")
		})
	}

	for _, test := range []struct {
		name   string
		algStr string
	}{
		{
			name:   "unsupported algorithm",
			algStr: "unsupported",
		},
		{
			name:   "empty string",
			algStr: "",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := getKasKeyAlg(test.algStr)
			require.Error(t, err)
			assert.Equal(t, policy.Algorithm_ALGORITHM_UNSPECIFIED, result, "Algorithm enum mismatch")
		})
	}
}

func TestFormatAlg(t *testing.T) {
	tests := []struct {
		name        string
		alg         policy.Algorithm
		expected    string
		expectError bool
	}{
		{
			name:        "RSA 2048",
			alg:         policy.Algorithm_ALGORITHM_RSA_2048,
			expected:    string(ocrypto.RSA2048Key),
			expectError: false,
		},
		{
			name:        "RSA 4096",
			alg:         policy.Algorithm_ALGORITHM_RSA_4096,
			expected:    "rsa:4096",
			expectError: false,
		},
		{
			name:        "EC P256",
			alg:         policy.Algorithm_ALGORITHM_EC_P256,
			expected:    string(ocrypto.EC256Key),
			expectError: false,
		},
		{
			name:        "EC P384",
			alg:         policy.Algorithm_ALGORITHM_EC_P384,
			expected:    string(ocrypto.EC384Key),
			expectError: false,
		},
		{
			name:        "EC P521",
			alg:         policy.Algorithm_ALGORITHM_EC_P521,
			expected:    string(ocrypto.EC521Key), // Note: This matches the implementation
			expectError: false,
		},
		{
			name:        "Hybrid X-Wing",
			alg:         policy.Algorithm_ALGORITHM_HPQT_XWING,
			expected:    string(ocrypto.HybridXWingKey),
			expectError: false,
		},
		{
			name:        "Hybrid P256+ML-KEM-768",
			alg:         policy.Algorithm_ALGORITHM_HPQT_SECP256R1_MLKEM768,
			expected:    string(ocrypto.HybridSecp256r1MLKEM768Key),
			expectError: false,
		},
		{
			name:        "Hybrid P384+ML-KEM-1024",
			alg:         policy.Algorithm_ALGORITHM_HPQT_SECP384R1_MLKEM1024,
			expected:    string(ocrypto.HybridSecp384r1MLKEM1024Key),
			expectError: false,
		},
		{
			// RSA-3072 is supported for KAS keys.
			name:        "RSA 3072",
			alg:         policy.Algorithm_ALGORITHM_RSA_3072,
			expected:    string(ocrypto.RSA3072Key),
			expectError: false,
		},
		{
			name:        "Unspecified algorithm",
			alg:         policy.Algorithm_ALGORITHM_UNSPECIFIED,
			expected:    "",
			expectError: true,
		},
		{
			name:        "Invalid algorithm",
			alg:         policy.Algorithm(99),
			expected:    "",
			expectError: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := formatAlg(test.alg)
			if test.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, test.expected, result, "Algorithm string mismatch")
		})
	}
}

func (s *BaseKeyTestSuite) SetupTest() {
	s.sdk = SDK{}
}

func TestBaseKeySuite(t *testing.T) {
	suite.Run(t, new(BaseKeyTestSuite))
}

func (s *BaseKeyTestSuite) TestGetBaseKeySuccess() {
	// Create a valid base key configuration
	wellknownConfig := map[string]interface{}{
		baseKeyWellKnown: map[string]interface{}{
			"kas_uri": "https://test-kas.example.com",
			baseKeyPublicKey: map[string]interface{}{
				baseKeyAlg: "rsa:2048",
				"kid":      testKid,
				"pem":      testPem,
			},
		},
	}

	// Set up mock wellknown service
	mockService := newMockWellKnownService(wellknownConfig, nil)
	s.sdk.wellknownConfiguration = mockService

	// Call exported API
	baseKey, err := s.sdk.GetBaseKey(s.T().Context())

	// Validate result
	s.Require().NoError(err)
	s.Require().True(mockService.called)
	s.Require().NotNil(baseKey)
	s.Require().Equal(testKasURI, baseKey.GetKasUri())
	s.Require().NotNil(baseKey.GetPublicKey())
	s.Require().Equal(testKid, baseKey.GetPublicKey().GetKid())
	s.Require().Equal(policy.Algorithm_ALGORITHM_RSA_2048, baseKey.GetPublicKey().GetAlgorithm())
	s.Require().Equal(testPem, baseKey.GetPublicKey().GetPem())
}

func (s *BaseKeyTestSuite) TestGetBaseKeyServiceError() {
	// Setup mock service with error
	mockService := newMockWellKnownService(nil, errors.New("service unavailable"))
	s.sdk.wellknownConfiguration = mockService

	// Call exported API
	baseKey, err := s.sdk.GetBaseKey(s.T().Context())

	// Validate result
	s.Require().True(mockService.called)
	s.Require().Error(err)
	s.Require().Nil(baseKey)
	s.Require().Contains(err.Error(), "unable to retrieve config information")
	s.Require().Contains(err.Error(), "service unavailable")
}

func (s *BaseKeyTestSuite) TestGetBaseKeyMissingBaseKey() {
	// Create wellknown configuration without base key
	wellknownConfig := map[string]interface{}{
		"some_other_config": "value",
	}

	mockService := newMockWellKnownService(wellknownConfig, nil)
	s.sdk.wellknownConfiguration = mockService

	// Call exported API
	baseKey, err := s.sdk.GetBaseKey(s.T().Context())

	// Validate result
	s.Require().True(mockService.called)
	s.Require().Error(err)
	s.Require().Nil(baseKey)
	s.Require().ErrorIs(err, ErrBaseKeyNotFound)
}

func (s *BaseKeyTestSuite) TestGetBaseKeyInvalidBaseKeyFormat() {
	wellknownConfig := map[string]interface{}{
		baseKeyWellKnown: "invalid-base-key",
	}

	mockService := newMockWellKnownService(wellknownConfig, nil)
	s.sdk.wellknownConfiguration = mockService

	// Call exported API
	baseKey, err := s.sdk.GetBaseKey(s.T().Context())

	// Validate result
	s.Require().True(mockService.called)
	s.Require().Error(err)
	s.Require().Nil(baseKey)
	s.Require().ErrorIs(err, ErrBaseKeyInvalidFormat)
}

func (s *BaseKeyTestSuite) TestGetBaseKeyEmptyBaseKey() {
	// Create empty base key map
	wellknownConfig := map[string]interface{}{
		baseKeyWellKnown: map[string]interface{}{},
	}

	mockService := newMockWellKnownService(wellknownConfig, nil)
	s.sdk.wellknownConfiguration = mockService

	// Call exported API
	baseKey, err := s.sdk.GetBaseKey(s.T().Context())

	// Validate result
	s.Require().True(mockService.called)
	s.Require().Error(err)
	s.Require().Nil(baseKey)
	s.Require().ErrorIs(err, ErrBaseKeyEmpty)
}

func (s *BaseKeyTestSuite) TestGetBaseKeyMissingPublicKey() {
	// Create base key without public_key field
	wellknownConfig := map[string]interface{}{
		baseKeyWellKnown: map[string]interface{}{
			"kas_uri": "https://test-kas.example.com",
			// Missing public_key field
		},
	}

	mockService := newMockWellKnownService(wellknownConfig, nil)
	s.sdk.wellknownConfiguration = mockService

	// Call exported API
	baseKey, err := s.sdk.GetBaseKey(s.T().Context())

	// Validate result
	s.Require().True(mockService.called)
	s.Require().Error(err)
	s.Require().Nil(baseKey)
	s.Require().ErrorIs(err, ErrBaseKeyInvalidFormat)
}

// TestFormatAlg_GetKasKeyAlg_RoundTrip verifies that every supported algorithm
// survives a round-trip through the SDK's own formatAlg → getKasKeyAlg path.
// This locks in the SDK-side contract: formatAlg must produce strings that
// getKasKeyAlg maps back to the original enum.
func TestFormatAlg_GetKasKeyAlg_RoundTrip(t *testing.T) {
	supportedAlgs := []struct {
		name string
		alg  policy.Algorithm
	}{
		{"RSA-2048", policy.Algorithm_ALGORITHM_RSA_2048},
		{"RSA-4096", policy.Algorithm_ALGORITHM_RSA_4096},
		{"EC-P256", policy.Algorithm_ALGORITHM_EC_P256},
		{"EC-P384", policy.Algorithm_ALGORITHM_EC_P384},
		{"EC-P521", policy.Algorithm_ALGORITHM_EC_P521},
		{"HPQT-XWing", policy.Algorithm_ALGORITHM_HPQT_XWING},
		{"HPQT-P256-MLKEM768", policy.Algorithm_ALGORITHM_HPQT_SECP256R1_MLKEM768},
		{"HPQT-P384-MLKEM1024", policy.Algorithm_ALGORITHM_HPQT_SECP384R1_MLKEM1024},
	}

	for _, tc := range supportedAlgs {
		t.Run(tc.name, func(t *testing.T) {
			formatted, err := formatAlg(tc.alg)
			require.NoError(t, err, "formatAlg should not error for %s", tc.name)

			roundTripped, err := getKasKeyAlg(formatted)
			require.NoError(t, err)
			assert.Equal(t, tc.alg, roundTripped,
				"round-trip mismatch: formatAlg(%s) = %q → getKasKeyAlg returned %s, want %s",
				tc.name, formatted, roundTripped, tc.alg)
		})
	}
}

func (s *BaseKeyTestSuite) TestGetBaseKeyInvalidPublicKey() {
	// Create base key with invalid public_key (string instead of map)
	wellknownConfig := map[string]interface{}{
		baseKeyWellKnown: map[string]interface{}{
			"kas_uri":        "https://test-kas.example.com",
			baseKeyPublicKey: "invalid-public-key", // Should be a map
		},
	}

	mockService := newMockWellKnownService(wellknownConfig, nil)
	s.sdk.wellknownConfiguration = mockService

	// Call exported API
	baseKey, err := s.sdk.GetBaseKey(s.T().Context())

	// Validate result
	s.Require().True(mockService.called)
	s.Require().Error(err)
	s.Require().Nil(baseKey)
	s.Require().ErrorIs(err, ErrBaseKeyInvalidFormat)
}

// RSA-3072 converts in both directions without losing its size.
func TestPolicyAlgorithmToKeyType_RSA3072(t *testing.T) {
	kt, err := PolicyAlgorithmToKeyType(policy.Algorithm_ALGORITHM_RSA_3072)
	require.NoError(t, err)
	require.Equal(t, ocrypto.RSA3072Key, kt)
	alg, err := KeyTypeToPolicyAlgorithm(kt)
	require.NoError(t, err)
	require.Equal(t, policy.Algorithm_ALGORITHM_RSA_3072, alg)
}

func TestRSA3072LegacyGrant(t *testing.T) {
	alg := policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_RSA_3072
	require.Equal(t, policy.Algorithm_ALGORITHM_RSA_3072, convertAlgEnum2Simple(alg))
	require.Equal(t, "rsa:3072", algProto2String(alg))
	cfg := &TDFReaderConfig{}
	require.NoError(t, WithSessionKeyType(ocrypto.RSA3072Key)(cfg))
	require.Equal(t, ocrypto.RSA3072Key, cfg.kasSessionKey.GetKeyType())
}
