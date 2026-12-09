package authorization

import (
	"context"
	"errors"
	"fmt"
	"strings"

	entityresolution "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	attr "github.com/opentdf/platform/protocol/go/policy/attributes"
	sm "github.com/opentdf/platform/protocol/go/policy/subjectmapping"
)

func entitleableResponseFromLegacy(response *attr.GetAttributeValuesByFqnsResponse) *attr.GetEntitleableAttributesByFqnsResponse {
	entitleable := &attr.GetEntitleableAttributesByFqnsResponse{
		Definitions:              make(map[string]*attr.GetEntitleableAttributesByFqnsResponse_EntitleableDefinition),
		FqnEntitleableAttributes: make(map[string]*attr.GetEntitleableAttributesByFqnsResponse_EntitleableAttribute),
	}
	for fqn, attributeAndValue := range response.GetFqnAttributeValues() {
		definitionFQN := attributeAndValue.GetAttribute().GetFqn()
		if definitionFQN == "" {
			if valueIndex := strings.LastIndex(fqn, "/value/"); valueIndex >= 0 {
				definitionFQN = fqn[:valueIndex]
			}
		}

		definition := &attr.GetEntitleableAttributesByFqnsResponse_EntitleableDefinition{
			Rule:      attributeAndValue.GetAttribute().GetRule(),
			Namespace: attributeAndValue.GetAttribute().GetNamespace(),
		}
		if definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
			for _, value := range attributeAndValue.GetAttribute().GetValues() {
				valueFQN := value.GetFqn()
				if valueFQN == "" && definitionFQN != "" && value.GetValue() != "" {
					valueFQN = definitionFQN + "/value/" + value.GetValue()
				}
				valueID := value.GetId()
				if valueID == "" && value != nil {
					valueID = valueFQN
				}
				definition.Values = append(definition.Values, &attr.GetEntitleableAttributesByFqnsResponse_EntitleableValue{
					Fqn:             valueFQN,
					ValueId:         valueID,
					SubjectMappings: value.GetSubjectMappings(),
				})
			}
		}
		entitleable.Definitions[definitionFQN] = definition

		value := attributeAndValue.GetValue()
		valueFQN := value.GetFqn()
		if valueFQN == "" {
			valueFQN = fqn
		}
		valueID := value.GetId()
		if valueID == "" && value != nil {
			valueID = valueFQN
		}
		entitleable.FqnEntitleableAttributes[strings.ToLower(fqn)] = &attr.GetEntitleableAttributesByFqnsResponse_EntitleableAttribute{
			DefinitionFqn: definitionFQN,
			Value: &attr.GetEntitleableAttributesByFqnsResponse_EntitleableValue{
				Fqn:             valueFQN,
				ValueId:         valueID,
				SubjectMappings: value.GetSubjectMappings(),
			},
		}
	}
	return entitleable
}

func matchedSubjectMappingsFromLegacy(response *attr.GetAttributeValuesByFqnsResponse) *sm.MatchSubjectMappingsResponse {
	matched := &sm.MatchSubjectMappingsResponse{}
	for fqn := range response.GetFqnAttributeValues() {
		matched.SubjectMappings = append(matched.SubjectMappings, &policy.SubjectMapping{
			AttributeValue: &policy.Value{Fqn: fqn},
		})
	}
	return matched
}

var (
	getAttributesByValueFqnsResponse attr.GetAttributeValuesByFqnsResponse
	getEntitleableAttributesResponse *attr.GetEntitleableAttributesByFqnsResponse
	errGetAttributesByValueFqns      error
	errMatchSubjectMappings          error
	getEntitleableAttributesRequests []*attr.GetEntitleableAttributesByFqnsRequest
	matchSubjectMappingsRequests     []*sm.MatchSubjectMappingsRequest
	listAttributesCallCount          int
	listSubjectMappingsCallCount     int
	getAttributeValuesCallCount      int
	listAttributeResp                attr.ListAttributesResponse
	errListAttributes                error
	listSubjectMappings              sm.ListSubjectMappingsResponse
	createEntityChainResp            entityresolution.CreateEntityChainsFromTokensResponse
	resolveEntitiesResp              entityresolution.ResolveEntitiesResponse
	mockNamespace                    = "www.example.org"
	mockAttrName                     = "foo"
	mockAttrValue1                   = "value1"
	mockAttrValue2                   = "value2"
	mockAttrValue3                   = "value3"
	mockFqn1                         = fmt.Sprintf("https://%s/attr/%s/value/%s", mockNamespace, mockAttrName, mockAttrValue1)
	mockFqn2                         = fmt.Sprintf("https://%s/attr/%s/value/%s", mockNamespace, mockAttrName, mockAttrValue2)
	mockFqn3                         = fmt.Sprintf("https://%s/attr/%s/value/%s", mockNamespace, mockAttrName, mockAttrValue3)
)

// //// Mock attributes client for testing /////
type myAttributesClient struct{}

func (*myAttributesClient) ListAttributes(_ context.Context, _ *attr.ListAttributesRequest) (*attr.ListAttributesResponse, error) {
	listAttributesCallCount++
	return &listAttributeResp, errListAttributes
}

func (*myAttributesClient) GetAttributeValuesByFqns(_ context.Context, _ *attr.GetAttributeValuesByFqnsRequest) (*attr.GetAttributeValuesByFqnsResponse, error) {
	getAttributeValuesCallCount++
	return nil, errors.New("deprecated GetAttributeValuesByFqns called")
}

func (*myAttributesClient) GetKeyMappingsByFqns(_ context.Context, _ *attr.GetKeyMappingsByFqnsRequest) (*attr.GetKeyMappingsByFqnsResponse, error) {
	return &attr.GetKeyMappingsByFqnsResponse{}, nil
}

func (*myAttributesClient) GetEntitleableAttributesByFqns(_ context.Context, req *attr.GetEntitleableAttributesByFqnsRequest) (*attr.GetEntitleableAttributesByFqnsResponse, error) {
	getEntitleableAttributesRequests = append(getEntitleableAttributesRequests, req)
	if getEntitleableAttributesResponse != nil {
		return getEntitleableAttributesResponse, errGetAttributesByValueFqns
	}
	return entitleableResponseFromLegacy(&getAttributesByValueFqnsResponse), errGetAttributesByValueFqns
}

func (*myAttributesClient) ListAttributeValues(_ context.Context, _ *attr.ListAttributeValuesRequest) (*attr.ListAttributeValuesResponse, error) {
	return &attr.ListAttributeValuesResponse{}, nil
}

func (*myAttributesClient) GetAttribute(_ context.Context, _ *attr.GetAttributeRequest) (*attr.GetAttributeResponse, error) {
	return &attr.GetAttributeResponse{}, nil
}

func (*myAttributesClient) GetAttributeValue(_ context.Context, _ *attr.GetAttributeValueRequest) (*attr.GetAttributeValueResponse, error) {
	return &attr.GetAttributeValueResponse{}, nil
}

func (*myAttributesClient) CreateAttribute(_ context.Context, _ *attr.CreateAttributeRequest) (*attr.CreateAttributeResponse, error) {
	return &attr.CreateAttributeResponse{}, nil
}

func (*myAttributesClient) UpdateAttribute(_ context.Context, _ *attr.UpdateAttributeRequest) (*attr.UpdateAttributeResponse, error) {
	return &attr.UpdateAttributeResponse{}, nil
}

func (*myAttributesClient) DeactivateAttribute(_ context.Context, _ *attr.DeactivateAttributeRequest) (*attr.DeactivateAttributeResponse, error) {
	return &attr.DeactivateAttributeResponse{}, nil
}

func (*myAttributesClient) CreateAttributeValue(_ context.Context, _ *attr.CreateAttributeValueRequest) (*attr.CreateAttributeValueResponse, error) {
	return &attr.CreateAttributeValueResponse{}, nil
}

func (*myAttributesClient) UpdateAttributeValue(_ context.Context, _ *attr.UpdateAttributeValueRequest) (*attr.UpdateAttributeValueResponse, error) {
	return &attr.UpdateAttributeValueResponse{}, nil
}

func (*myAttributesClient) DeactivateAttributeValue(_ context.Context, _ *attr.DeactivateAttributeValueRequest) (*attr.DeactivateAttributeValueResponse, error) {
	return &attr.DeactivateAttributeValueResponse{}, nil
}

func (*myAttributesClient) AssignKeyAccessServerToAttribute(_ context.Context, _ *attr.AssignKeyAccessServerToAttributeRequest) (*attr.AssignKeyAccessServerToAttributeResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.AssignKeyAccessServerToAttributeResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*myAttributesClient) RemoveKeyAccessServerFromAttribute(_ context.Context, _ *attr.RemoveKeyAccessServerFromAttributeRequest) (*attr.RemoveKeyAccessServerFromAttributeResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.RemoveKeyAccessServerFromAttributeResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*myAttributesClient) AssignKeyAccessServerToValue(_ context.Context, _ *attr.AssignKeyAccessServerToValueRequest) (*attr.AssignKeyAccessServerToValueResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.AssignKeyAccessServerToValueResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*myAttributesClient) RemoveKeyAccessServerFromValue(_ context.Context, _ *attr.RemoveKeyAccessServerFromValueRequest) (*attr.RemoveKeyAccessServerFromValueResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.RemoveKeyAccessServerFromValueResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*myAttributesClient) AssignPublicKeyToAttribute(_ context.Context, _ *attr.AssignPublicKeyToAttributeRequest) (*attr.AssignPublicKeyToAttributeResponse, error) {
	return &attr.AssignPublicKeyToAttributeResponse{}, nil
}

func (*myAttributesClient) RemovePublicKeyFromAttribute(_ context.Context, _ *attr.RemovePublicKeyFromAttributeRequest) (*attr.RemovePublicKeyFromAttributeResponse, error) {
	return &attr.RemovePublicKeyFromAttributeResponse{}, nil
}

func (*myAttributesClient) AssignPublicKeyToValue(_ context.Context, _ *attr.AssignPublicKeyToValueRequest) (*attr.AssignPublicKeyToValueResponse, error) {
	return &attr.AssignPublicKeyToValueResponse{}, nil
}

func (*myAttributesClient) RemovePublicKeyFromValue(_ context.Context, _ *attr.RemovePublicKeyFromValueRequest) (*attr.RemovePublicKeyFromValueResponse, error) {
	return &attr.RemovePublicKeyFromValueResponse{}, nil
}

// // Mock ERS Client for testing /////
type myERSClient struct{}

func (*myERSClient) CreateEntityChainsFromTokens(_ context.Context, _ *entityresolution.CreateEntityChainsFromTokensRequest) (*entityresolution.CreateEntityChainsFromTokensResponse, error) {
	return &createEntityChainResp, nil
}

func (*myERSClient) ResolveEntities(_ context.Context, _ *entityresolution.ResolveEntitiesRequest) (*entityresolution.ResolveEntitiesResponse, error) {
	return &resolveEntitiesResp, nil
}

// // Mock Subject Mapping Client for testing /////
type mySubjectMappingClient struct{}

func (*mySubjectMappingClient) ListSubjectMappings(_ context.Context, _ *sm.ListSubjectMappingsRequest) (*sm.ListSubjectMappingsResponse, error) {
	listSubjectMappingsCallCount++
	return &listSubjectMappings, nil
}

func (*mySubjectMappingClient) MatchSubjectMappings(_ context.Context, req *sm.MatchSubjectMappingsRequest) (*sm.MatchSubjectMappingsResponse, error) {
	matchSubjectMappingsRequests = append(matchSubjectMappingsRequests, req)
	return matchedSubjectMappingsFromLegacy(&getAttributesByValueFqnsResponse), errMatchSubjectMappings
}

func (*mySubjectMappingClient) GetSubjectMapping(_ context.Context, _ *sm.GetSubjectMappingRequest) (*sm.GetSubjectMappingResponse, error) {
	return &sm.GetSubjectMappingResponse{}, nil
}

func (*mySubjectMappingClient) CreateSubjectMapping(_ context.Context, _ *sm.CreateSubjectMappingRequest) (*sm.CreateSubjectMappingResponse, error) {
	return &sm.CreateSubjectMappingResponse{}, nil
}

func (*mySubjectMappingClient) UpdateSubjectMapping(_ context.Context, _ *sm.UpdateSubjectMappingRequest) (*sm.UpdateSubjectMappingResponse, error) {
	return &sm.UpdateSubjectMappingResponse{}, nil
}

func (*mySubjectMappingClient) DeleteSubjectMapping(_ context.Context, _ *sm.DeleteSubjectMappingRequest) (*sm.DeleteSubjectMappingResponse, error) {
	return &sm.DeleteSubjectMappingResponse{}, nil
}

func (*mySubjectMappingClient) ListSubjectConditionSets(_ context.Context, _ *sm.ListSubjectConditionSetsRequest) (*sm.ListSubjectConditionSetsResponse, error) {
	return &sm.ListSubjectConditionSetsResponse{}, nil
}

func (*mySubjectMappingClient) GetSubjectConditionSet(_ context.Context, _ *sm.GetSubjectConditionSetRequest) (*sm.GetSubjectConditionSetResponse, error) {
	return &sm.GetSubjectConditionSetResponse{}, nil
}

func (*mySubjectMappingClient) CreateSubjectConditionSet(_ context.Context, _ *sm.CreateSubjectConditionSetRequest) (*sm.CreateSubjectConditionSetResponse, error) {
	return &sm.CreateSubjectConditionSetResponse{}, nil
}

func (*mySubjectMappingClient) UpdateSubjectConditionSet(_ context.Context, _ *sm.UpdateSubjectConditionSetRequest) (*sm.UpdateSubjectConditionSetResponse, error) {
	return &sm.UpdateSubjectConditionSetResponse{}, nil
}

func (*mySubjectMappingClient) DeleteSubjectConditionSet(_ context.Context, _ *sm.DeleteSubjectConditionSetRequest) (*sm.DeleteSubjectConditionSetResponse, error) {
	return &sm.DeleteSubjectConditionSetResponse{}, nil
}

func (*mySubjectMappingClient) DeleteAllUnmappedSubjectConditionSets(_ context.Context, _ *sm.DeleteAllUnmappedSubjectConditionSetsRequest) (*sm.DeleteAllUnmappedSubjectConditionSetsResponse, error) {
	return &sm.DeleteAllUnmappedSubjectConditionSetsResponse{}, nil
}

// // Mock paginated Subject Mapping Client for testing /////
type paginatedMockSubjectMappingClient struct{}

var (
	smPaginationOffset = 3
	smListCallCount    = 0
)

func (*paginatedMockSubjectMappingClient) ListSubjectMappings(_ context.Context, _ *sm.ListSubjectMappingsRequest) (*sm.ListSubjectMappingsResponse, error) {
	smListCallCount++
	// simulate paginated list and policy LIST behavior
	if smPaginationOffset > 0 {
		rsp := &sm.ListSubjectMappingsResponse{
			SubjectMappings: nil,
			Pagination: &policy.PageResponse{
				NextOffset: int32(smPaginationOffset),
			},
		}
		smPaginationOffset = 0
		return rsp, nil
	}
	return &listSubjectMappings, nil
}

func (*paginatedMockSubjectMappingClient) MatchSubjectMappings(_ context.Context, _ *sm.MatchSubjectMappingsRequest) (*sm.MatchSubjectMappingsResponse, error) {
	return matchedSubjectMappingsFromLegacy(&getAttributesByValueFqnsResponse), nil
}

func (*paginatedMockSubjectMappingClient) GetSubjectMapping(_ context.Context, _ *sm.GetSubjectMappingRequest) (*sm.GetSubjectMappingResponse, error) {
	return &sm.GetSubjectMappingResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) CreateSubjectMapping(_ context.Context, _ *sm.CreateSubjectMappingRequest) (*sm.CreateSubjectMappingResponse, error) {
	return &sm.CreateSubjectMappingResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) UpdateSubjectMapping(_ context.Context, _ *sm.UpdateSubjectMappingRequest) (*sm.UpdateSubjectMappingResponse, error) {
	return &sm.UpdateSubjectMappingResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) DeleteSubjectMapping(_ context.Context, _ *sm.DeleteSubjectMappingRequest) (*sm.DeleteSubjectMappingResponse, error) {
	return &sm.DeleteSubjectMappingResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) ListSubjectConditionSets(_ context.Context, _ *sm.ListSubjectConditionSetsRequest) (*sm.ListSubjectConditionSetsResponse, error) {
	return &sm.ListSubjectConditionSetsResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) GetSubjectConditionSet(_ context.Context, _ *sm.GetSubjectConditionSetRequest) (*sm.GetSubjectConditionSetResponse, error) {
	return &sm.GetSubjectConditionSetResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) CreateSubjectConditionSet(_ context.Context, _ *sm.CreateSubjectConditionSetRequest) (*sm.CreateSubjectConditionSetResponse, error) {
	return &sm.CreateSubjectConditionSetResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) UpdateSubjectConditionSet(_ context.Context, _ *sm.UpdateSubjectConditionSetRequest) (*sm.UpdateSubjectConditionSetResponse, error) {
	return &sm.UpdateSubjectConditionSetResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) DeleteSubjectConditionSet(_ context.Context, _ *sm.DeleteSubjectConditionSetRequest) (*sm.DeleteSubjectConditionSetResponse, error) {
	return &sm.DeleteSubjectConditionSetResponse{}, nil
}

func (*paginatedMockSubjectMappingClient) DeleteAllUnmappedSubjectConditionSets(_ context.Context, _ *sm.DeleteAllUnmappedSubjectConditionSetsRequest) (*sm.DeleteAllUnmappedSubjectConditionSetsResponse, error) {
	return &sm.DeleteAllUnmappedSubjectConditionSetsResponse{}, nil
}

// // Mock paginated attributs client for testing ////
type paginatedMockAttributesClient struct{}

var (
	attrPaginationOffset = 3
	attrListCallCount    = 0
)

func (*paginatedMockAttributesClient) ListAttributes(_ context.Context, _ *attr.ListAttributesRequest) (*attr.ListAttributesResponse, error) {
	attrListCallCount++
	// simulate paginated list and policy LIST behavior
	if attrPaginationOffset > 0 {
		rsp := &attr.ListAttributesResponse{
			Attributes: nil,
			Pagination: &policy.PageResponse{
				NextOffset: int32(attrPaginationOffset),
			},
		}
		attrPaginationOffset = 0
		return rsp, nil
	}
	return &listAttributeResp, nil
}

func (*paginatedMockAttributesClient) GetAttributeValuesByFqns(_ context.Context, _ *attr.GetAttributeValuesByFqnsRequest) (*attr.GetAttributeValuesByFqnsResponse, error) {
	return &attr.GetAttributeValuesByFqnsResponse{}, nil
}

func (*paginatedMockAttributesClient) GetKeyMappingsByFqns(_ context.Context, _ *attr.GetKeyMappingsByFqnsRequest) (*attr.GetKeyMappingsByFqnsResponse, error) {
	return &attr.GetKeyMappingsByFqnsResponse{}, nil
}

func (*paginatedMockAttributesClient) GetEntitleableAttributesByFqns(_ context.Context, _ *attr.GetEntitleableAttributesByFqnsRequest) (*attr.GetEntitleableAttributesByFqnsResponse, error) {
	return entitleableResponseFromLegacy(&getAttributesByValueFqnsResponse), errGetAttributesByValueFqns
}

func (*paginatedMockAttributesClient) ListAttributeValues(_ context.Context, _ *attr.ListAttributeValuesRequest) (*attr.ListAttributeValuesResponse, error) {
	return &attr.ListAttributeValuesResponse{}, nil
}

func (*paginatedMockAttributesClient) GetAttribute(_ context.Context, _ *attr.GetAttributeRequest) (*attr.GetAttributeResponse, error) {
	return &attr.GetAttributeResponse{}, nil
}

func (*paginatedMockAttributesClient) GetAttributeValue(_ context.Context, _ *attr.GetAttributeValueRequest) (*attr.GetAttributeValueResponse, error) {
	return &attr.GetAttributeValueResponse{}, nil
}

func (*paginatedMockAttributesClient) CreateAttribute(_ context.Context, _ *attr.CreateAttributeRequest) (*attr.CreateAttributeResponse, error) {
	return &attr.CreateAttributeResponse{}, nil
}

func (*paginatedMockAttributesClient) UpdateAttribute(_ context.Context, _ *attr.UpdateAttributeRequest) (*attr.UpdateAttributeResponse, error) {
	return &attr.UpdateAttributeResponse{}, nil
}

func (*paginatedMockAttributesClient) DeactivateAttribute(_ context.Context, _ *attr.DeactivateAttributeRequest) (*attr.DeactivateAttributeResponse, error) {
	return &attr.DeactivateAttributeResponse{}, nil
}

func (*paginatedMockAttributesClient) CreateAttributeValue(_ context.Context, _ *attr.CreateAttributeValueRequest) (*attr.CreateAttributeValueResponse, error) {
	return &attr.CreateAttributeValueResponse{}, nil
}

func (*paginatedMockAttributesClient) UpdateAttributeValue(_ context.Context, _ *attr.UpdateAttributeValueRequest) (*attr.UpdateAttributeValueResponse, error) {
	return &attr.UpdateAttributeValueResponse{}, nil
}

func (*paginatedMockAttributesClient) DeactivateAttributeValue(_ context.Context, _ *attr.DeactivateAttributeValueRequest) (*attr.DeactivateAttributeValueResponse, error) {
	return &attr.DeactivateAttributeValueResponse{}, nil
}

func (*paginatedMockAttributesClient) AssignKeyAccessServerToAttribute(_ context.Context, _ *attr.AssignKeyAccessServerToAttributeRequest) (*attr.AssignKeyAccessServerToAttributeResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.AssignKeyAccessServerToAttributeResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*paginatedMockAttributesClient) RemoveKeyAccessServerFromAttribute(_ context.Context, _ *attr.RemoveKeyAccessServerFromAttributeRequest) (*attr.RemoveKeyAccessServerFromAttributeResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.RemoveKeyAccessServerFromAttributeResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*paginatedMockAttributesClient) AssignKeyAccessServerToValue(_ context.Context, _ *attr.AssignKeyAccessServerToValueRequest) (*attr.AssignKeyAccessServerToValueResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.AssignKeyAccessServerToValueResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*paginatedMockAttributesClient) RemoveKeyAccessServerFromValue(_ context.Context, _ *attr.RemoveKeyAccessServerFromValueRequest) (*attr.RemoveKeyAccessServerFromValueResponse, error) { //nolint:staticcheck // Compatibility stub for deprecated RPC.
	return &attr.RemoveKeyAccessServerFromValueResponse{}, nil //nolint:staticcheck // Deprecated response kept for compatibility tests.
}

func (*paginatedMockAttributesClient) AssignPublicKeyToAttribute(_ context.Context, _ *attr.AssignPublicKeyToAttributeRequest) (*attr.AssignPublicKeyToAttributeResponse, error) {
	return &attr.AssignPublicKeyToAttributeResponse{}, nil
}

func (*paginatedMockAttributesClient) RemovePublicKeyFromAttribute(_ context.Context, _ *attr.RemovePublicKeyFromAttributeRequest) (*attr.RemovePublicKeyFromAttributeResponse, error) {
	return &attr.RemovePublicKeyFromAttributeResponse{}, nil
}

func (*paginatedMockAttributesClient) AssignPublicKeyToValue(_ context.Context, _ *attr.AssignPublicKeyToValueRequest) (*attr.AssignPublicKeyToValueResponse, error) {
	return &attr.AssignPublicKeyToValueResponse{}, nil
}

func (*paginatedMockAttributesClient) RemovePublicKeyFromValue(_ context.Context, _ *attr.RemovePublicKeyFromValueRequest) (*attr.RemovePublicKeyFromValueResponse, error) {
	return &attr.RemovePublicKeyFromValueResponse{}, nil
}
