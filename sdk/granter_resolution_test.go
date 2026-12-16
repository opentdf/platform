package sdk

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/sdk/sdkconnect"
	"github.com/stretchr/testify/require"
)

type resolutionClient struct {
	sdkconnect.AttributesServiceClient
	response     *attributes.GetKeyMappingsByFqnsResponse
	err          error
	mappingCalls int
	valueCalls   int
}

func (c *resolutionClient) GetKeyMappingsByFqns(_ context.Context, _ *attributes.GetKeyMappingsByFqnsRequest) (*attributes.GetKeyMappingsByFqnsResponse, error) {
	c.mappingCalls++
	return c.response, c.err
}

func (c *resolutionClient) GetAttributeValuesByFqns(_ context.Context, _ *attributes.GetAttributeValuesByFqnsRequest) (*attributes.GetAttributeValuesByFqnsResponse, error) {
	c.valueCalls++
	return nil, errors.New("unexpected attribute lookup")
}

func TestAutomaticKeyResolution(t *testing.T) {
	baseConfig := map[string]interface{}{baseKeyWellKnown: map[string]interface{}{
		"kas_uri": kasUs, baseKeyPublicKey: map[string]interface{}{baseKeyAlg: "rsa:2048", "kid": "base", "pem": mockRSAPublicKey1},
	}}
	mapping := &attributes.GetKeyMappingsByFqnsResponse{FqnKeyMappings: map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{
		mpa.key: {Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, Keys: []*policy.SimpleKasKey{mockSimpleKasKey(kasUk, "r1")}},
	}}
	unimplemented := connect.NewError(connect.CodeUnimplemented, errors.New("not implemented"))
	unavailable := errors.New("mapping service unavailable")
	for _, tc := range []struct {
		name       string
		response   *attributes.GetKeyMappingsByFqnsResponse
		mappingErr error
		base       map[string]interface{}
		baseErr    error
		wantURL    string
		wantErr    error
		errText    string
		baseCalled bool
	}{
		{name: "mapped key wins over base", response: mapping, base: baseConfig, wantURL: kasUk},
		{name: "empty mapping uses base", response: &attributes.GetKeyMappingsByFqnsResponse{FqnKeyMappings: map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{mpa.key: {}}}, base: baseConfig, wantURL: kasUs, baseCalled: true},
		{name: "omitted mapping uses base", response: &attributes.GetKeyMappingsByFqnsResponse{}, base: baseConfig, wantURL: kasUs, baseCalled: true},
		{name: "missing base is actionable", response: &attributes.GetKeyMappingsByFqnsResponse{}, base: map[string]interface{}{"issuer": "test"}, wantErr: ErrBaseKeyNotFound, errText: "configure a key mapping or Base Key", baseCalled: true},
		{name: "invalid base key fails", response: &attributes.GetKeyMappingsByFqnsResponse{}, base: map[string]interface{}{baseKeyWellKnown: map[string]interface{}{"kas_uri": kasUs, baseKeyPublicKey: map[string]interface{}{baseKeyAlg: "rsa:2048", "kid": "", "pem": mockRSAPublicKey1}}}, errText: "invalid Base Key", baseCalled: true},
		{name: "base service failure propagated", response: &attributes.GetKeyMappingsByFqnsResponse{}, baseErr: unavailable, wantErr: unavailable, errText: "Base Key unavailable", baseCalled: true},
		{name: "unimplemented mapping is an error", mappingErr: unimplemented, base: baseConfig, wantErr: unimplemented, errText: "failed to resolve attribute key mappings"},
		{name: "mapping failure is an error", mappingErr: unavailable, base: baseConfig, wantErr: unavailable, errText: "failed to resolve attribute key mappings"},
		{name: "invalid mapped key is an error", response: &attributes.GetKeyMappingsByFqnsResponse{FqnKeyMappings: map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{mpa.key: {Keys: []*policy.SimpleKasKey{{KasUri: kasUk}}}}}, base: baseConfig, errText: "invalid cached key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &resolutionClient{response: tc.response, err: tc.mappingErr}
			wellknown := newMockWellKnownService(tc.base, tc.baseErr)
			s := SDK{Attributes: client, wellknownConfiguration: wellknown, kasKeyCache: newKasKeyCache()}
			s.logger = slog.Default()
			cfg := &TDFConfig{autoconfigure: true, attributes: []AttributeValueFQN{mpa}}
			err := cfg.initKAOTemplate(t.Context(), s)
			if tc.errText != "" {
				require.ErrorContains(t, err, tc.errText)
				if tc.wantErr != nil {
					require.ErrorIs(t, err, tc.wantErr)
				}
			} else {
				require.NoError(t, err)
				require.Len(t, cfg.kaoTemplate, 1)
				require.Equal(t, tc.wantURL, cfg.kaoTemplate[0].KAS)
			}
			require.Equal(t, 1, client.mappingCalls)
			require.Zero(t, client.valueCalls)
			require.Equal(t, tc.baseCalled, wellknown.called)
		})
	}
}

func TestExplicitPlanBypassesAutomaticResolution(t *testing.T) {
	client := &resolutionClient{}
	wellknown := newMockWellKnownService(nil, errors.New("unexpected base key lookup"))
	s := SDK{Attributes: client, wellknownConfiguration: wellknown, kasKeyCache: newKasKeyCache()}
	cfg := &TDFConfig{splitPlan: []keySplitStep{{KAS: kasUs}}, kasInfoList: []KASInfo{{URL: kasUs, KID: "r1", PublicKey: mockRSAPublicKey1, Algorithm: "rsa:2048"}}}
	require.NoError(t, cfg.initKAOTemplate(t.Context(), s))
	require.Len(t, cfg.kaoTemplate, 1)
	require.Equal(t, kasUs, cfg.kaoTemplate[0].KAS)
	require.Zero(t, client.mappingCalls)
	require.False(t, wellknown.called)
}

func TestMappedResolutionOrderWhenEarlierValueOmitted(t *testing.T) {
	response := &attributes.GetKeyMappingsByFqnsResponse{FqnKeyMappings: map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{
		mpb.key: {Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, Keys: []*policy.SimpleKasKey{mockSimpleKasKey(kasUk, "r1"), mockSimpleKasKey(kasUs, "r1")}},
	}}
	client := &resolutionClient{response: response}
	g, err := newGranterFromService(t.Context(), slog.Default(), newKasKeyCache(), client, mpa, mpb)
	require.NoError(t, err)
	tpl, err := g.resolveTemplate(t.Context(), "", func() string { return "split" })
	require.NoError(t, err)
	require.Len(t, tpl, 2)
	require.Equal(t, "split", tpl[0].SplitID)
	require.Equal(t, tpl[0].SplitID, tpl[1].SplitID)
	require.Equal(t, []string{kasUk, kasUs}, []string{tpl[0].KAS, tpl[1].KAS})
}

func TestAutomaticResolutionWithoutAttributesUsesBaseKey(t *testing.T) {
	wellknown := newMockWellKnownService(map[string]interface{}{baseKeyWellKnown: map[string]interface{}{
		"kas_uri": kasUs, baseKeyPublicKey: map[string]interface{}{baseKeyAlg: "rsa:2048", "kid": "base", "pem": mockRSAPublicKey1},
	}}, nil)
	client := &resolutionClient{}
	s := SDK{Attributes: client, wellknownConfiguration: wellknown, kasKeyCache: newKasKeyCache()}
	cfg := &TDFConfig{autoconfigure: true}
	require.NoError(t, cfg.initKAOTemplate(t.Context(), s))
	require.Len(t, cfg.kaoTemplate, 1)
	require.Equal(t, kasUs, cfg.kaoTemplate[0].KAS)
	require.Zero(t, client.mappingCalls)
	require.True(t, wellknown.called)
}

// An invalid ALL_OF mapping must fail, not disappear from the resulting split plan.
func TestAutomaticResolutionRejectsHostlessEndpoints(t *testing.T) {
	for _, endpoint := range []string{"https://", "http://", "https:///kas", "https://:443/kas", "ftp://kas.example.com", "https://bad host/"} {
		t.Run(endpoint, func(t *testing.T) {
			badKey := mockSimpleKasKey(endpoint, "r1")
			goodKey := mockSimpleKasKey(kasUk, "r1")
			mapping := func(key *policy.SimpleKasKey) *attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping {
				return &attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF, Keys: []*policy.SimpleKasKey{key}}
			}
			client := &resolutionClient{response: &attributes.GetKeyMappingsByFqnsResponse{FqnKeyMappings: map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{
				n2kHCS.key: mapping(goodKey), n2kSI.key: mapping(badKey),
			}}}
			wellknown := newMockWellKnownService(nil, errors.New("unexpected Base Key lookup"))
			s := SDK{Attributes: client, wellknownConfiguration: wellknown, kasKeyCache: newKasKeyCache()}
			s.logger = slog.Default()
			cfg := &TDFConfig{autoconfigure: true, attributes: []AttributeValueFQN{n2kHCS, n2kSI}}
			err := cfg.initKAOTemplate(t.Context(), s)
			require.ErrorContains(t, err, "invalid KAS URL")
			require.Empty(t, cfg.kaoTemplate)
			require.False(t, wellknown.called)

			// Offline attribute values use the same validation at the same boundary.
			first, second := mockValueFor(n2kHCS), mockValueFor(n2kSI)
			first.KasKeys, second.KasKeys = []*policy.SimpleKasKey{goodKey}, []*policy.SimpleKasKey{badKey}
			offline := &TDFConfig{autoconfigure: true, attributeValues: []*policy.Value{first, second}}
			err = offline.initKAOTemplate(t.Context(), s)
			require.ErrorContains(t, err, "invalid KAS URL")
			require.Empty(t, offline.kaoTemplate)
		})
	}
}

func TestAutomaticResolutionRejectsMixedKeysOnOneValue(t *testing.T) {
	client := &resolutionClient{response: &attributes.GetKeyMappingsByFqnsResponse{FqnKeyMappings: map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{
		mpa.key: {Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF, Keys: []*policy.SimpleKasKey{mockSimpleKasKey(kasUs, "r1"), mockSimpleKasKey("https://", "r1")}},
	}}}
	wellknown := newMockWellKnownService(nil, errors.New("unexpected Base Key lookup"))
	s := SDK{Attributes: client, wellknownConfiguration: wellknown, kasKeyCache: newKasKeyCache()}
	s.logger = slog.Default()
	cfg := &TDFConfig{autoconfigure: true, attributes: []AttributeValueFQN{mpa}}
	require.ErrorContains(t, cfg.initKAOTemplate(t.Context(), s), "invalid KAS URL")
	require.Empty(t, cfg.kaoTemplate)
	require.False(t, wellknown.called)
}

func TestAutomaticResolutionRejectsHostlessBaseKey(t *testing.T) {
	for _, endpoint := range []string{"https://", "http://", "https:///kas", "https://:443/kas", "ftp://kas.example.com", "https://bad host/"} {
		t.Run(endpoint, func(t *testing.T) {
			wellknown := newMockWellKnownService(map[string]interface{}{baseKeyWellKnown: map[string]interface{}{
				"kas_uri": endpoint, baseKeyPublicKey: map[string]interface{}{baseKeyAlg: "rsa:2048", "kid": "base", "pem": mockRSAPublicKey1},
			}}, nil)
			s := SDK{wellknownConfiguration: wellknown, kasKeyCache: newKasKeyCache()}
			cfg := &TDFConfig{autoconfigure: true}
			err := cfg.initKAOTemplate(t.Context(), s)
			require.ErrorContains(t, err, "invalid Base Key KAS URI")
			require.Empty(t, cfg.kaoTemplate)
		})
	}
}

func TestAutomaticResolutionAcceptsValidEndpoints(t *testing.T) {
	for _, endpoint := range []string{"https://kas.example.com:8443/kas", "http://127.0.0.1:8080/kas", "https://[::1]:443/kas"} {
		t.Run(endpoint, func(t *testing.T) {
			key := mockSimpleKasKey(endpoint, "r1")
			client := &resolutionClient{response: &attributes.GetKeyMappingsByFqnsResponse{FqnKeyMappings: map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping{
				mpa.key: {Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, Keys: []*policy.SimpleKasKey{key}},
			}}}
			s := SDK{Attributes: client, kasKeyCache: newKasKeyCache()}
			s.logger = slog.Default()
			cfg := &TDFConfig{autoconfigure: true, attributes: []AttributeValueFQN{mpa}}
			require.NoError(t, cfg.initKAOTemplate(t.Context(), s))
			require.Len(t, cfg.kaoTemplate, 1)
			require.Equal(t, endpoint, cfg.kaoTemplate[0].KAS)

			base := &TDFConfig{}
			require.NoError(t, populateKasInfoFromBaseKey(key, base))
			require.Len(t, base.kasInfoList, 1)
			require.Equal(t, endpoint, base.kasInfoList[0].URL)
		})
	}
}
