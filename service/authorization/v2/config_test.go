package authorization

import (
	"testing"

	"github.com/creasty/defaults"
	"github.com/opentdf/platform/service/internal/subjectmappingbuiltin"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_ValidateConfig_ValidConfig(t *testing.T) {
	config := newConfigWithDefaults(t)
	config.Cache.Enabled = true

	err := config.Validate()
	assert.NoError(t, err)
}

func Test_ValidateConfig_InvalidRefreshInterval(t *testing.T) {
	config := newConfigWithDefaults(t)
	config.Cache.Enabled = true
	config.Cache.RefreshInterval = "5ms" // Too short

	err := config.Validate()
	require.Error(t, err)

	config = newConfigWithDefaults(t)
	config.Cache.Enabled = true
	config.Cache.RefreshInterval = "2h" // Too long

	err = config.Validate()
	require.Error(t, err)
}

func Test_ValidateConfig_DisabledCache(t *testing.T) {
	config := newConfigWithDefaults(t)
	config.Cache.Enabled = false

	err := config.Validate()
	assert.NoError(t, err)
}

func Test_ValidateConfig_DefaultRequestLimits(t *testing.T) {
	config := newConfigWithDefaults(t)

	assert.Equal(t, 20, config.RequestLimits.ResourceAttributeValuesFqnsMax)
	assert.Equal(t, 10, config.RequestLimits.EntityIdentifierEntityChainEntitiesMax)
	assert.Equal(t, 50, config.RequestLimits.DecisionRequestFulfillableObligationFqnsMax)
	assert.Equal(t, 1000, config.RequestLimits.GetDecisionMultiResourceResourcesMax)
	assert.Equal(t, 200, config.RequestLimits.GetDecisionBulkDecisionRequestsMax)
}

func Test_ValidateConfig_InvalidRequestLimits(t *testing.T) {
	cases := []struct {
		name        string
		mutate      func(*Config)
		expectedErr string
	}{
		{
			name: "resource attribute values max must be positive",
			mutate: func(config *Config) {
				config.RequestLimits.ResourceAttributeValuesFqnsMax = 0
			},
			expectedErr: "resource_attribute_values_fqns_max [0] must be greater than 0",
		},
		{
			name: "entity chain entities max must be positive",
			mutate: func(config *Config) {
				config.RequestLimits.EntityIdentifierEntityChainEntitiesMax = 0
			},
			expectedErr: "entity_identifier_entity_chain_entities_max [0] must be greater than 0",
		},
		{
			name: "fulfillable obligation fqns max must be positive",
			mutate: func(config *Config) {
				config.RequestLimits.DecisionRequestFulfillableObligationFqnsMax = 0
			},
			expectedErr: "decision_request_fulfillable_obligation_fqns_max [0] must be greater than 0",
		},
		{
			name: "multi resource request max must be positive",
			mutate: func(config *Config) {
				config.RequestLimits.GetDecisionMultiResourceResourcesMax = 0
			},
			expectedErr: "get_decision_multi_resource_resources_max [0] must be greater than 0",
		},
		{
			name: "bulk decision request max must be positive",
			mutate: func(config *Config) {
				config.RequestLimits.GetDecisionBulkDecisionRequestsMax = 0
			},
			expectedErr: "get_decision_bulk_decision_requests_max [0] must be greater than 0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := newConfigWithDefaults(t)
			tc.mutate(config)

			err := config.Validate()
			require.ErrorIs(t, err, ErrInvalidRequestLimitConfig)
			assert.Contains(t, err.Error(), tc.expectedErr)
		})
	}
}

func Test_ValidateConfig_SubjectConditionCase(t *testing.T) {
	t.Run("default is exact", func(t *testing.T) {
		cfg := newConfigWithDefaults(t)
		assert.Equal(t, SubjectConditionCaseExact, cfg.SubjectConditionCase)
		assert.Equal(t, subjectmappingbuiltin.CaseExact, cfg.SubjectConditionCaseMode())
		require.NoError(t, cfg.Validate())
	})

	for _, tc := range []struct {
		name     string
		value    string
		wantMode subjectmappingbuiltin.CaseMode
	}{
		{name: "empty defaults to exact", value: "", wantMode: subjectmappingbuiltin.CaseExact},
		{name: "explicit exact", value: "exact", wantMode: subjectmappingbuiltin.CaseExact},
		{name: "fold is ASCII-only", value: "fold", wantMode: subjectmappingbuiltin.CaseFoldASCII},
		{name: "unicode_fold", value: "unicode_fold", wantMode: subjectmappingbuiltin.CaseFoldUnicode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newConfigWithDefaults(t)
			cfg.SubjectConditionCase = tc.value
			require.NoError(t, cfg.Validate())
			assert.Equal(t, tc.wantMode, cfg.SubjectConditionCaseMode())
		})
	}

	for _, bad := range []string{"FOLD", "Exact", "insensitive", "fold ", " exact", "true", "Unicode_Fold", "ascii_fold"} {
		t.Run("reject invalid value "+bad, func(t *testing.T) {
			cfg := newConfigWithDefaults(t)
			cfg.SubjectConditionCase = bad
			err := cfg.Validate()
			require.ErrorIs(t, err, ErrInvalidSubjectConditionCaseConfig)
		})
	}
}

func Test_RegisterAuthorizationService_InvalidSubjectConditionCasePanicsFailClosed(t *testing.T) {
	reg := NewRegistration()
	require.Panics(t, func() {
		reg.RegisterFunc(serviceregistry.RegistrationParams{
			Logger: logger.CreateTestLogger(),
			Config: map[string]any{
				"subject_condition_case": "unknown_mode",
			},
		})
	})
}

func newConfigWithDefaults(t *testing.T) *Config {
	t.Helper()

	config := &Config{}
	require.NoError(t, defaults.Set(config))
	return config
}
