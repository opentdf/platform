package data

import (
	"context"
	"testing"

	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/actions"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/dynamicvaluemapping"
	"github.com/opentdf/platform/protocol/go/policy/kasregistry"
	"github.com/opentdf/platform/protocol/go/policy/keymanagement"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/sdkconnect"
	"github.com/stretchr/testify/require"
)

type requestCapture struct {
	t       *testing.T
	offsets map[string][]int32
}

func (c *requestCapture) page(kind string, p *policy.PageRequest) {
	c.t.Helper()
	require.NotNil(c.t, p)
	require.Zero(c.t, p.GetLimit(), kind)
	c.offsets[kind] = append(c.offsets[kind], p.GetOffset())
}

type captureNamespaces struct {
	sdkconnect.NamespaceServiceClient
	c *requestCapture
}

func (x captureNamespaces) ListNamespaces(_ context.Context, r *namespaces.ListNamespacesRequest) (*namespaces.ListNamespacesResponse, error) {
	x.c.page("namespaces", r.GetPagination())
	require.Equal(x.c.t, common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY, r.GetState())
	return &namespaces.ListNamespacesResponse{Pagination: &policy.PageResponse{}}, nil
}

type captureAttributes struct {
	sdkconnect.AttributesServiceClient
	c *requestCapture
}

func (x captureAttributes) ListAttributes(_ context.Context, r *attributes.ListAttributesRequest) (*attributes.ListAttributesResponse, error) {
	x.c.page("attributes", r.GetPagination())
	require.Empty(x.c.t, r.GetNamespace())
	require.Equal(x.c.t, common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY, r.GetState())
	return &attributes.ListAttributesResponse{Pagination: &policy.PageResponse{}}, nil
}

type captureSubjects struct {
	sdkconnect.SubjectMappingServiceClient
	c *requestCapture
}

func (x captureSubjects) ListSubjectMappings(_ context.Context, r *subjectmapping.ListSubjectMappingsRequest) (*subjectmapping.ListSubjectMappingsResponse, error) {
	x.c.page("mappings", r.GetPagination())
	require.Empty(x.c.t, r.GetNamespaceId())
	require.Empty(x.c.t, r.GetNamespaceFqn())
	return &subjectmapping.ListSubjectMappingsResponse{Pagination: &policy.PageResponse{}}, nil
}
func (x captureSubjects) ListSubjectConditionSets(_ context.Context, r *subjectmapping.ListSubjectConditionSetsRequest) (*subjectmapping.ListSubjectConditionSetsResponse, error) {
	x.c.page("conditions", r.GetPagination())
	require.Empty(x.c.t, r.GetNamespaceId())
	require.Empty(x.c.t, r.GetNamespaceFqn())
	return &subjectmapping.ListSubjectConditionSetsResponse{Pagination: &policy.PageResponse{}}, nil
}

type captureDynamicMappings struct {
	sdkconnect.DynamicValueMappingServiceClient
	c *requestCapture
}

func (x captureDynamicMappings) ListDynamicValueMappings(_ context.Context, r *dynamicvaluemapping.ListDynamicValueMappingsRequest) (*dynamicvaluemapping.ListDynamicValueMappingsResponse, error) {
	x.c.page("dynamic value mappings", r.GetPagination())
	require.Empty(x.c.t, r.GetNamespaceId())
	require.Empty(x.c.t, r.GetNamespaceFqn())
	require.Empty(x.c.t, r.GetAttributeDefinitionId())
	return &dynamicvaluemapping.ListDynamicValueMappingsResponse{Pagination: &policy.PageResponse{}}, nil
}

const (
	readActionID  = "408af0e6-c327-45de-a371-7522d8d8dbf1"
	writeActionID = "16d6e489-d1ec-4277-be90-bb11dd81b319"
)

type captureActions struct {
	sdkconnect.ActionServiceClient
	c *requestCapture
}

func (x captureActions) ListActions(_ context.Context, r *actions.ListActionsRequest) (*actions.ListActionsResponse, error) {
	x.c.page("actions", r.GetPagination())
	require.Empty(x.c.t, r.GetNamespaceId())
	require.Empty(x.c.t, r.GetNamespaceFqn())
	if r.GetPagination().GetOffset() == 0 {
		return &actions.ListActionsResponse{ActionsStandard: []*policy.Action{{Id: readActionID, Name: "read"}}, Pagination: &policy.PageResponse{NextOffset: 1, Total: 2}}, nil
	}
	return &actions.ListActionsResponse{ActionsCustom: []*policy.Action{{Id: writeActionID, Name: "write"}}, Pagination: &policy.PageResponse{CurrentOffset: 1, Total: 2}}, nil
}

type captureKAS struct {
	sdkconnect.KeyAccessServerRegistryServiceClient
	c *requestCapture
}

func (x captureKAS) ListKeyAccessServers(_ context.Context, r *kasregistry.ListKeyAccessServersRequest) (*kasregistry.ListKeyAccessServersResponse, error) {
	x.c.page("kas", r.GetPagination())
	return &kasregistry.ListKeyAccessServersResponse{Pagination: &policy.PageResponse{}}, nil
}
func (x captureKAS) ListKeys(_ context.Context, r *kasregistry.ListKeysRequest) (*kasregistry.ListKeysResponse, error) {
	x.c.page("keys", r.GetPagination())
	require.Nil(x.c.t, r.GetKasFilter())
	require.Equal(x.c.t, policy.Algorithm_ALGORITHM_UNSPECIFIED, r.GetKeyAlgorithm())
	require.Nil(x.c.t, r.Legacy)
	return &kasregistry.ListKeysResponse{Pagination: &policy.PageResponse{}}, nil
}
func (x captureKAS) ListKeyMappings(_ context.Context, r *kasregistry.ListKeyMappingsRequest) (*kasregistry.ListKeyMappingsResponse, error) {
	x.c.page("key mappings", r.GetPagination())
	require.Nil(x.c.t, r.GetIdentifier())
	return &kasregistry.ListKeyMappingsResponse{Pagination: &policy.PageResponse{}}, nil
}
func (x captureKAS) GetBaseKey(context.Context, *kasregistry.GetBaseKeyRequest) (*kasregistry.GetBaseKeyResponse, error) {
	return &kasregistry.GetBaseKeyResponse{}, nil
}

type captureProviders struct {
	sdkconnect.KeyManagementServiceClient
	c *requestCapture
}

func (x captureProviders) ListProviderConfigs(_ context.Context, r *keymanagement.ListProviderConfigsRequest) (*keymanagement.ListProviderConfigsResponse, error) {
	x.c.page("providers", r.GetPagination())
	return &keymanagement.ListProviderConfigsResponse{Pagination: &policy.PageResponse{}}, nil
}

// Exercise Load through the real handler so its namespace conversion and
// pagination requests, rather than only our inventory fake, are observed.
func TestLoadUsesUnfilteredHandlerRequestsAndDefaultLimit(t *testing.T) {
	c := &requestCapture{t: t, offsets: map[string][]int32{}}
	client := &sdk.SDK{
		Namespaces:              captureNamespaces{c: c},
		Attributes:              captureAttributes{c: c},
		SubjectMapping:          captureSubjects{c: c},
		DynamicValueMapping:     captureDynamicMappings{c: c},
		Actions:                 captureActions{c: c},
		KeyAccessServerRegistry: captureKAS{c: c},
		KeyManagement:           captureProviders{c: c},
	}
	profile, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, &profiles.ProfileConfig{Name: "test", Endpoint: "https://example.invalid"}, true)
	require.NoError(t, err)
	require.NoError(t, profile.SetAuthCredentials(profiles.AuthCredentials{AuthType: profiles.AuthTypeClientCredentials, ClientID: "test", ClientSecret: "test"}))
	h, err := handlers.New(handlers.WithProfile(profile), handlers.WithSDKFactory(func(string, ...sdk.Option) (*sdk.SDK, error) { return client, nil }))
	require.NoError(t, err)
	s, err := Load(context.Background(), &h)
	require.NoError(t, err)
	require.Empty(t, s.Warnings)
	require.Equal(t, []int32{0, 1}, c.offsets["actions"])
	for _, kind := range []string{"namespaces", "attributes", "mappings", "conditions", "dynamic value mappings", "actions", "kas", "keys", "key mappings", "providers"} {
		require.NotEmpty(t, c.offsets[kind], kind)
	}
	require.ElementsMatch(t, []string{"action:" + readActionID, "action:" + writeActionID}, s.Roots["action"])
}
