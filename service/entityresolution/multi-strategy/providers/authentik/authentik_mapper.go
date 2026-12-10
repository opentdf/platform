package authentik

import (
	"errors"
	"fmt"
	"strings"

	"github.com/opentdf/platform/service/entityresolution/multi-strategy/transformation"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/types"
)

// Mapper handles input parameter extraction and output claim mapping for authentik providers.
type Mapper struct {
	providerType string
}

var _ types.Mapper = (*Mapper)(nil)

// NewMapper creates a new authentik mapper.
func NewMapper() *Mapper {
	return &Mapper{
		providerType: providerTypeAuthentik,
	}
}

// ExtractParameters extracts lookup parameters from JWT claims using the strategy's input mapping.
func (m *Mapper) ExtractParameters(jwtClaims types.JWTClaims, inputMapping []types.InputMapping) (map[string]interface{}, error) {
	params := make(map[string]interface{})

	for _, mapping := range inputMapping {
		val, exists := jwtClaims[mapping.JWTClaim]
		if !exists {
			if mapping.Required {
				return nil, fmt.Errorf("required JWT claim '%s' not found", mapping.JWTClaim)
			}
			continue
		}
		params[mapping.Parameter] = val
	}

	return params, nil
}

// TransformResults maps raw authentik user fields (supporting dot-notation such as
// "attributes.department") into standardized OpenTDF claims.
func (m *Mapper) TransformResults(rawData map[string]interface{}, outputMapping []types.OutputMapping) (map[string]interface{}, error) {
	claims := make(map[string]interface{})

	for _, mapping := range outputMapping {
		sourceKey := mapping.SourceClaim
		if sourceKey == "" {
			sourceKey = mapping.SourceAttribute
		}
		if sourceKey == "" {
			sourceKey = mapping.SourceColumn
		}

		val, exists := lookupDotPath(rawData, sourceKey)
		if !exists {
			continue
		}

		transformed, err := m.applyTransformation(val, mapping.Transformation)
		if err != nil {
			return nil, fmt.Errorf("transformation failed for field %s: %w", sourceKey, err)
		}

		claims[mapping.ClaimName] = transformed
	}

	return claims, nil
}

// ValidateInputMapping validates authentik-specific input mapping entries.
func (m *Mapper) ValidateInputMapping(inputMapping []types.InputMapping) error {
	for _, mapping := range inputMapping {
		if mapping.JWTClaim == "" {
			return errors.New("jwt_claim cannot be empty")
		}
		if mapping.Parameter == "" {
			return errors.New("parameter cannot be empty")
		}
	}
	return nil
}

// ValidateOutputMapping validates authentik-specific output mapping entries.
func (m *Mapper) ValidateOutputMapping(outputMapping []types.OutputMapping) error {
	for _, mapping := range outputMapping {
		if mapping.ClaimName == "" {
			return errors.New("claim_name cannot be empty")
		}
		if mapping.SourceClaim == "" && mapping.SourceAttribute == "" && mapping.SourceColumn == "" {
			return errors.New("one of source_claim, source_attribute, or source_column is required")
		}
	}
	return nil
}

// GetSupportedTransformations returns the transformation names supported by this mapper.
func (m *Mapper) GetSupportedTransformations() []string {
	return transformation.GetAllClaimsTransformations()
}

func (m *Mapper) applyTransformation(value interface{}, transformName string) (interface{}, error) {
	if transformName == "" {
		return value, nil
	}
	return transformation.DefaultRegistry.ApplyTransformation(value, transformName, "claims")
}

func lookupDotPath(data map[string]interface{}, path string) (interface{}, bool) {
	if path == "" || data == nil {
		return nil, false
	}
	if val, ok := data[path]; ok {
		return val, true
	}

	parts := strings.Split(path, ".")
	var current interface{} = data
	for _, part := range parts {
		m, ok := current.(map[string]interface{})
		if !ok {
			return nil, false
		}
		next, exists := m[part]
		if !exists {
			return nil, false
		}
		current = next
	}
	return current, true
}
