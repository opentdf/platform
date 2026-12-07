package sdk

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeConfig(t *testing.T, cfgFunc TDFOption) *TDFConfig {
	tdfConfig, err := newTDFConfig(cfgFunc)
	require.NoError(t, err)
	return tdfConfig
}

func TestWithDataAttributes(t *testing.T) {
	val1 := "https://example.com/attr/Classification/value/S"
	val2 := "https://example.com/attr/Classification/value/X"
	cfg := makeConfig(t, WithDataAttributes(val1, val2))

	require.Len(t, cfg.attributes, 2)
	assert.Equal(t, val1, cfg.attributes[0].url)
	assert.Equal(t, val2, cfg.attributes[1].url)
}

func TestWithKasInformation(t *testing.T) {
	val1 := "https://example.com/1"
	val2 := "https://example.com/2"
	cfg := makeConfig(t, WithKasInformation(KASInfo{URL: val1}, KASInfo{URL: val2}))

	require.Len(t, cfg.kasInfoList, 2)
	assert.Equal(t, val1, cfg.kasInfoList[0].URL)
	assert.Equal(t, val2, cfg.kasInfoList[1].URL)
}

func TestWithMetaData(t *testing.T) {
	md := "foo"
	cfg := makeConfig(t, WithMetaData(md))

	assert.Equal(t, md, cfg.metaData)
}

func TestWithMimeType(t *testing.T) {
	mt := "foo"
	cfg := makeConfig(t, WithMimeType(mt))

	assert.Equal(t, mt, cfg.mimeType)
}

func TestWithSegmentSize(t *testing.T) {
	tests := []struct {
		name         string
		optFunc      TDFOption
		expectedSize int64
	}{
		{
			name: "defaultSize",
			optFunc: func(_ *TDFConfig) error {
				return nil // no op
			},
			expectedSize: defaultSegmentSize,
		},
		{
			name:         "inRangeSize",
			optFunc:      WithSegmentSize(1024 * 1024),
			expectedSize: 1024 * 1024,
		},
		{
			name:         "tooSmallSize",
			optFunc:      WithSegmentSize(1),
			expectedSize: minSegmentSize,
		},
		{
			name:         "tooLargeSize",
			optFunc:      WithSegmentSize(maxSegmentSize + 1),
			expectedSize: maxSegmentSize,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := makeConfig(t, test.optFunc)

			assert.Equal(t, test.expectedSize, cfg.defaultSegmentSize)
		})
	}
}

func TestWithAssertions(t *testing.T) {
	id1 := "1"
	id2 := "2"
	cfg := makeConfig(t, WithAssertions(AssertionConfig{ID: id1}, AssertionConfig{ID: id2}))

	require.Len(t, cfg.assertions, 2)
	assert.Equal(t, id1, cfg.assertions[0].ID)
	assert.Equal(t, id2, cfg.assertions[1].ID)
}

func TestWithTargetMode(t *testing.T) {
	tests := []struct {
		name           string
		targetMode     string
		useHex         bool
		excludeVersion bool
		expectError    bool
	}{
		{
			name:           "mode 0.0.0",
			targetMode:     "0.0.0",
			useHex:         true,
			excludeVersion: true,
			expectError:    false,
		},
		{
			name:           "mode v0.0.0",
			targetMode:     "v0.0.0",
			useHex:         true,
			excludeVersion: true,
			expectError:    false,
		},
		{
			name:           "equal mode 4.3.0",
			targetMode:     "4.3.0",
			useHex:         false,
			excludeVersion: false,
			expectError:    false,
		},
		{
			name:           "greater mode 4.3.1",
			targetMode:     "4.3.1",
			useHex:         false,
			excludeVersion: false,
			expectError:    false,
		},
		{
			name:           "greater mode v4.3.1",
			targetMode:     "v4.3.1",
			useHex:         false,
			excludeVersion: false,
			expectError:    false,
		},
		{
			name:           "mode v2.3",
			targetMode:     "v2.3",
			useHex:         true,
			excludeVersion: true,
			expectError:    false,
		},
		{
			name:           "mode v4.3",
			targetMode:     "v4.3",
			useHex:         false,
			excludeVersion: false,
			expectError:    false,
		},
		{
			name:           "mode v2",
			targetMode:     "v2",
			useHex:         true,
			excludeVersion: true,
			expectError:    false,
		},
		{
			name:           "mode v5",
			targetMode:     "v5",
			useHex:         false,
			excludeVersion: false,
			expectError:    false,
		},
		{
			name:           "empty mode input",
			targetMode:     "",
			useHex:         false,
			excludeVersion: false,
			expectError:    false,
		},
		{
			name:           "invalid whitespace mode input",
			targetMode:     " ",
			useHex:         false,
			excludeVersion: false,
			expectError:    true,
		},
		{
			name:           "invalid mode input",
			targetMode:     "NotSemver",
			useHex:         false,
			excludeVersion: false,
			expectError:    true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var cfg *TDFConfig
			var err error

			cfg, err = newTDFConfig(WithTargetMode(test.targetMode))

			if test.expectError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, test.useHex, cfg.useHex)
			assert.Equal(t, test.excludeVersion, cfg.excludeVersionFromManifest)
		})
	}
}

func TestAllowList_Add(t *testing.T) {
	tests := []struct {
		name        string
		kasURL      string
		entry       string
		expectError bool
	}{
		{
			name:        "Valid URL with port",
			kasURL:      "https://example.com:443",
			entry:       "https://example.com:443",
			expectError: false,
		},
		{
			name:        "Valid URL without port",
			kasURL:      "https://example.com/something",
			entry:       "https://example.com:443",
			expectError: false,
		},
		{
			name:        "Valid http URL with port",
			kasURL:      "http://example.com:8080/hello",
			entry:       "http://example.com:8080",
			expectError: false,
		},
		{
			name:        "Valid http URL without port",
			kasURL:      "http://example.com",
			entry:       "http://example.com",
			expectError: false,
		},
		{
			name:        "Url without scheme",
			kasURL:      "example.com:8080",
			entry:       "https://example.com:8080",
			expectError: false,
		},
		{
			name:        "Url without scheme and port",
			kasURL:      "example.com",
			entry:       "https://example.com:443",
			expectError: false,
		},
		{
			name:        "Invalid URL",
			kasURL:      "http://:8080",
			expectError: true,
		},
		{
			name:        "Empty URL",
			kasURL:      "",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowList := make(AllowList)
			err := allowList.Add(tt.kasURL)
			if tt.expectError {
				require.Error(t, err, "Expected an error for test case: %s", tt.name)
			} else {
				require.NoError(t, err, "Did not expect an error for test case: %s", tt.name)
				assert.Contains(t, allowList, tt.entry, "Expected URL to be added to the allowlist")
			}
		})
	}
}

func TestAllowList_IsAllowed(t *testing.T) {
	allowList := make(AllowList)
	_ = allowList.Add("https://example.com:443")
	_ = allowList.Add("https://another.com")
	_ = allowList.Add("http://one-more.com")
	_ = allowList.Add("without-schema:8080")

	tests := []struct {
		name     string
		kasURL   string
		expected bool
	}{
		{
			name:     "Allowed URL with port",
			kasURL:   "https://example.com:443",
			expected: true,
		},
		{
			name:     "Allowed URL without port",
			kasURL:   "https://another.com",
			expected: true,
		},
		{
			name:     "Allowed URL without schema",
			kasURL:   "https://without-schema:8080",
			expected: true,
		},
		{
			name:     "Allowed URL with http",
			kasURL:   "http://one-more.com",
			expected: true,
		},
		{
			name:     "Not allowed url based on schema",
			kasURL:   "http://another.com",
			expected: false,
		},
		{
			name:     "Not allowed url based on port",
			kasURL:   "https://another.com:9090",
			expected: false,
		},
		{
			name:     "Not allowed URL",
			kasURL:   "https://notallowed.com",
			expected: false,
		},
		{
			name:     "Invalid URL",
			kasURL:   "invalid-url",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := allowList.IsAllowed(tt.kasURL)
			assert.Equal(t, tt.expected, result, "Unexpected result for test case: %s", tt.name)
		})
	}
}

func TestWithKasAllowlist(t *testing.T) {
	tests := []struct {
		name    string
		kasList []string
	}{
		{
			name:    "With KAS URLs",
			kasList: []string{"https://example.com:443", "https://another.com"},
		},
		{
			name:    "Empty KAS list",
			kasList: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &TDFReaderConfig{}
			err := WithKasAllowlist(tt.kasList)(config)
			require.NoError(t, err, "Did not expect an error for test case: %s", tt.name)
			for _, kasURL := range tt.kasList {
				assert.True(t, config.kasAllowlist.IsAllowed(kasURL), "Expected KAS URL to be allowed: %s", kasURL)
			}
		})
	}
}

func TestWithIgnoreAllowlist(t *testing.T) {
	tests := []struct {
		name          string
		ignore        bool
		expectedValue bool
	}{
		{
			name:          "Ignore allowlist set to true",
			ignore:        true,
			expectedValue: true,
		},
		{
			name:          "Ignore allowlist set to false",
			ignore:        false,
			expectedValue: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &TDFReaderConfig{}
			err := WithIgnoreAllowlist(tt.ignore)(config)
			require.NoError(t, err, "Did not expect an error for test case: %s", tt.name)
			assert.Equal(t, tt.expectedValue, config.ignoreAllowList, "Unexpected value for ignoreAllowList in test case: %s", tt.name)
		})
	}
}

func TestWithKasAllowlist_with(t *testing.T) {
	tests := []struct {
		name        string
		kasList     AllowList
		expectError bool
		expected    map[string]bool // Expected allowlist entries
	}{
		{
			name: "Valid AllowList",
			kasList: AllowList{
				"example.com:443": true,
				"another.com":     true,
			},
			expectError: false,
			expected: map[string]bool{
				"example.com:443": true,
				"another.com":     true,
			},
		},
		{
			name:        "Empty AllowList",
			kasList:     AllowList{},
			expectError: false,
			expected:    map[string]bool{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &TDFReaderConfig{}
			err := withKasAllowlist(tt.kasList)(config)

			if tt.expectError {
				require.Error(t, err, "Expected an error for test case: %s", tt.name)
			} else {
				require.NoError(t, err, "Did not expect an error for test case: %s", tt.name)
				for kasURL, allowed := range tt.expected {
					assert.Equal(t, allowed, config.kasAllowlist[kasURL], "Unexpected allowlist entry for: %s", kasURL)
				}
			}
		})
	}
}

func TestNewTDFReaderConfig_DefaultSessionEncryptionMechanism(t *testing.T) {
	cfg, err := newTDFReaderConfig()
	require.NoError(t, err)
	require.NotNil(t, cfg.kasSessionKey)
	assert.Equal(t, ocrypto.MLKEM1024Key, cfg.kasSessionKey.GetKeyType())
	assert.False(t, cfg.explicitSessionMechanism, "omitted mechanism must allow automatic rsa:4096 fallback")
}

func TestWithSessionEncryptionMechanism_Supported(t *testing.T) {
	supported := []ocrypto.KeyType{
		ocrypto.RSA2048Key,
		ocrypto.RSA3072Key,
		ocrypto.RSA4096Key,
		ocrypto.EC256Key,
		ocrypto.EC384Key,
		ocrypto.EC521Key,
		ocrypto.MLKEM768Key,
		ocrypto.MLKEM1024Key,
	}

	for _, kt := range supported {
		t.Run(string(kt), func(t *testing.T) {
			cfg, err := newTDFReaderConfig(WithSessionEncryptionMechanism(kt))
			require.NoError(t, err)
			require.NotNil(t, cfg.kasSessionKey)
			assert.Equal(t, kt, cfg.kasSessionKey.GetKeyType())
			assert.True(t, cfg.explicitSessionMechanism)
		})
	}
}

func TestWithSessionEncryptionMechanism_Unsupported(t *testing.T) {
	unsupported := []ocrypto.KeyType{
		"",
		"unknown",
		"rsa:1024",
		ocrypto.HybridXWingKey,
		ocrypto.HybridSecp256r1MLKEM768Key,
		ocrypto.HybridSecp384r1MLKEM1024Key,
	}

	for _, kt := range unsupported {
		t.Run(string(kt), func(t *testing.T) {
			cfg, err := newTDFReaderConfig(WithSessionEncryptionMechanism(kt))
			require.Error(t, err)
			assert.Nil(t, cfg)
			assert.ErrorContains(t, err, "session encryption mechanism")
		})
	}
}

func TestWithSessionKeyType_DeprecatedAlias(t *testing.T) {
	cfg, err := newTDFReaderConfig(WithSessionKeyType(ocrypto.EC256Key))
	require.NoError(t, err)
	require.NotNil(t, cfg.kasSessionKey)
	assert.Equal(t, ocrypto.EC256Key, cfg.kasSessionKey.GetKeyType())
	assert.True(t, cfg.explicitSessionMechanism)

	_, err = newTDFReaderConfig(WithSessionKeyType(ocrypto.HybridXWingKey))
	require.Error(t, err)
	assert.ErrorContains(t, err, "session encryption mechanism")
}

func TestWithSessionEncryptionRSA_DecoupledFromSDKNew(t *testing.T) {
	platformCfg := PlatformConfiguration{
		"idp": map[string]any{
			"issuer":                 "https://example.org",
			"authorization_endpoint": "https://example.org/auth",
			"token_endpoint":         "https://example.org/token",
		},
	}

	sDefault, err := New("http://localhost:8080", WithPlatformConfiguration(platformCfg))
	require.NoError(t, err)
	assert.Nil(t, sDefault.kasSessionKey, "sdk.New must not eagerly generate an RSA-2048 session key")
	assert.NotNil(t, sDefault.fallbackSessionKeys)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sExplicit, err := New("http://localhost:8080", WithPlatformConfiguration(platformCfg), WithSessionEncryptionRSA(rsaKey))
	require.NoError(t, err)
	require.NotNil(t, sExplicit.kasSessionKey)
	assert.Equal(t, ocrypto.RSA2048Key, sExplicit.kasSessionKey.GetKeyType())

	// Reader-level WithSessionEncryptionMechanism overrides SDK-level withSessionKey
	cfg, err := newTDFReaderConfig(withSessionKey(sExplicit.kasSessionKey), WithSessionEncryptionMechanism(ocrypto.EC256Key))
	require.NoError(t, err)
	assert.Equal(t, ocrypto.EC256Key, cfg.kasSessionKey.GetKeyType())
	assert.True(t, cfg.explicitSessionMechanism)
}

func TestSupportedFeatures_SessionEncryptionTokens(t *testing.T) {
	features := SupportedFeatures()
	assert.Contains(t, features, "session-key-mlkem")
	assert.Contains(t, features, "session-encryption-mechanism-default-mlkem")
	assert.Contains(t, features, "session-key-rsa4096")
}
