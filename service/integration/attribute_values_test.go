package integration

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/actions"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/kasregistry"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/obligations"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/opentdf/platform/protocol/go/policy/unsafe"
	"github.com/opentdf/platform/service/internal/fixtures"
	"github.com/opentdf/platform/service/pkg/db"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/proto"
)

var absentAttributeValueUUID = "78909865-8888-9999-9999-000000000000"

type AttributeValuesSuite struct {
	suite.Suite
	f           fixtures.Fixtures
	db          fixtures.DBInterface
	ctx         context.Context //nolint:containedctx // context is used in the test suite
	namespaces  []*policy.Namespace
	obligations []*policy.Obligation
}

func (s *AttributeValuesSuite) SetupSuite() {
	slog.Info("setting up db.AttributeValues test suite")
	s.ctx = s.T().Context()
	fixtureNamespaceID = s.f.GetNamespaceKey("example.com").ID
	fixtureKeyAccessServerID = s.f.GetKasRegistryKey("key_access_server_1").ID
	c := *Config
	c.DB.Schema = "test_opentdf_attribute_values"
	s.db = fixtures.NewDBInterface(s.ctx, c)
	s.f = fixtures.NewFixture(s.db)
	s.f.Provision(s.ctx)
	stillActiveNsID, stillActiveAttributeID, deactivatedAttrValueID = setupDeactivateAttributeValue(s)
}

func (s *AttributeValuesSuite) SetupTest() {
	s.namespaces = make([]*policy.Namespace, 0)
	s.obligations = make([]*policy.Obligation, 0)
}

func (s *AttributeValuesSuite) TearDownTest() {
	for _, obl := range s.obligations {
		_, err := s.db.PolicyClient.DeleteObligation(s.ctx, &obligations.DeleteObligationRequest{
			Id:  obl.GetId(),
			Fqn: obl.GetFqn(),
		})
		s.Require().NoError(err)
	}
	for _, namespace := range s.namespaces {
		_, err := s.db.PolicyClient.UnsafeDeleteNamespace(s.ctx, namespace, namespace.GetFqn())
		s.Require().NoError(err)
	}
}

func (s *AttributeValuesSuite) TearDownSuite() {
	slog.Info("tearing down db.AttributeValues test suite")
	s.f.TearDown(s.ctx)
}

func (s *AttributeValuesSuite) Test_GetAttributeValue() {
	f := s.f.GetAttributeValueKey("example.com/attr/attr1/value/value1")

	testCases := []struct {
		name           string
		input          interface{}
		identifierType string
	}{
		{
			name:           "Deprecated ID",
			input:          f.ID,
			identifierType: "Deprecated ID",
		},
		{
			name:           "New Identifier - ID",
			input:          &attributes.GetAttributeValueRequest_ValueId{ValueId: f.ID},
			identifierType: "New ID",
		},
		{
			name:           "New Identifier - FQN",
			input:          &attributes.GetAttributeValueRequest_Fqn{Fqn: "https://example.com/attr/attr1/value/value1"},
			identifierType: "FQN",
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			v, err := s.db.PolicyClient.GetAttributeValue(s.ctx, tc.input)
			s.Require().NoError(err, "Failed to get AttributeValue by %s: %v", tc.identifierType, tc.input)
			s.Require().NotNil(v, "Expected non-nil AttributeValue for %s: %v", tc.identifierType, tc.input)

			s.Equal(f.ID, v.GetId(), "ID mismatch for %s: %v", tc.identifierType, tc.input)
			s.Equal(f.Value, v.GetValue(), "Value mismatch for %s: %v", tc.identifierType, tc.input)
			s.Equal(f.AttributeDefinitionID, v.GetAttribute().GetId(), "AttributeDefinitionID mismatch for %s: %v", tc.identifierType, tc.input)
			s.Equal("https://example.com/attr/attr1/value/value1", v.GetFqn(), "FQN mismatch for %s: %v", tc.identifierType, tc.input)

			metadata := v.GetMetadata()
			s.Require().NotNil(metadata, "Metadata should not be nil for %s: %v", tc.identifierType, tc.input)
			createdAt := metadata.GetCreatedAt()
			updatedAt := metadata.GetUpdatedAt()
			s.Require().NotNil(createdAt, "CreatedAt should not be nil for %s: %v", tc.identifierType, tc.input)
			s.Require().NotNil(updatedAt, "UpdatedAt should not be nil for %s: %v", tc.identifierType, tc.input)

			s.True(createdAt.IsValid() && createdAt.AsTime().Unix() > 0, "CreatedAt is invalid for %s: %v", tc.identifierType, tc.input)
			s.True(updatedAt.IsValid() && updatedAt.AsTime().Unix() > 0, "UpdatedAt is invalid for %s: %v", tc.identifierType, tc.input)
		})
	}
}

func (s *AttributeValuesSuite) Test_GetAttributeValue_WithoutObligationTriggers() {
	namespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-attribute-value-without-obligation-triggers.com",
	})
	s.Require().NoError(err)
	s.namespaces = append(s.namespaces, namespace)

	attribute, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "without-obligation-triggers",
		NamespaceId: namespace.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"value"},
	})
	s.Require().NoError(err)
	s.Require().Len(attribute.GetValues(), 1)

	value, err := s.db.PolicyClient.GetAttributeValue(s.ctx, attribute.GetValues()[0].GetId())
	s.Require().NoError(err)
	s.Empty(value.GetObligations())
}

func (s *AttributeValuesSuite) Test_GetAttributeValue_NotFound() {
	testCases := []struct {
		name           string
		input          interface{} // Could be string ID or identifier struct if you want to test different not-found scenarios later
		identifierType string      // For clarity in case you expand test cases
	}{
		{
			name:           "Not Found - Deprecated ID", // Or just "Not Found" if only one case
			input:          absentAttributeValueUUID,
			identifierType: "Deprecated ID", // Or "UUID" or "ID"
		},
		{
			name:           "Not Found - New Identifier - ID",
			input:          &attributes.GetAttributeValueRequest_ValueId{ValueId: absentAttributeValueUUID},
			identifierType: "New ID",
		},
		{
			name:           "Not Found - New Identifier - FQN",
			input:          &attributes.GetAttributeValueRequest_Fqn{Fqn: "https://example.com/attr/attr1/value/absent_value"},
			identifierType: "FQN",
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			attr, err := s.db.PolicyClient.GetAttributeValue(s.ctx, tc.input)
			s.Require().Error(err, "Expected an error when AttributeValue is not found by %s: %v", tc.identifierType, tc.input)
			s.Nil(attr, "Expected nil AttributeValue when not found by %s: %v", tc.identifierType, tc.input)
			s.Require().ErrorIs(err, db.ErrNotFound, "Expected ErrNotFound when AttributeValue is not found by %s: %v", tc.identifierType, tc.input)
		})
	}
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_SetsActiveStateTrueByDefault() {
	attrDef := s.f.GetAttributeKey("example.net/attr/attr1")

	req := &attributes.CreateAttributeValueRequest{
		Value: "testing-create-gives-active-true-by-default",
	}
	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.ID, req)
	s.Require().NoError(err)
	s.NotNil(createdValue)
	s.True(createdValue.GetActive().GetValue())
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_NormalizesValueToLowerCase() {
	attrDef := s.f.GetAttributeKey("example.net/attr/attr1")
	v := "VaLuE_12_ShOuLdBe-NoRmAlIzEd"

	req := &attributes.CreateAttributeValueRequest{
		Value: v,
	}
	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.ID, req)
	s.Require().NoError(err)
	s.NotNil(createdValue)
	s.Equal(strings.ToLower(v), createdValue.GetValue())

	got, err := s.db.PolicyClient.GetAttributeValue(s.ctx, createdValue.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(strings.ToLower(v), createdValue.GetValue(), got.GetValue())
}

func (s *AttributeValuesSuite) Test_GetAttributeValue_Deactivated_Succeeds() {
	inactive := s.f.GetAttributeValueKey("deactivated.io/attr/deactivated_attr/value/deactivated_value")

	got, err := s.db.PolicyClient.GetAttributeValue(s.ctx, inactive.ID)
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(inactive.ID, got.GetId())
	s.Equal(inactive.Value, got.GetValue())
	s.False(got.GetActive().GetValue())
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_Succeeds() {
	attrDef := s.f.GetAttributeKey("example.net/attr/attr1")
	metadata := &common.MetadataMutable{
		Labels: map[string]string{
			"name": "this is the test name of my attribute value",
		},
	}

	value := &attributes.CreateAttributeValueRequest{
		Value:    "value_create_success",
		Metadata: metadata,
	}
	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.ID, value)
	s.Require().NoError(err)
	s.NotNil(createdValue)

	got, err := s.db.PolicyClient.GetAttributeValue(s.ctx, createdValue.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(createdValue.GetId(), got.GetId())
	s.Equal(createdValue.GetValue(), got.GetValue())
	s.Equal(createdValue.GetMetadata().GetLabels(), got.GetMetadata().GetLabels())
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_WithInvalidAttributeId_Fails() {
	value := &attributes.CreateAttributeValueRequest{
		Value: "some value",
	}
	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, nonExistentAttrID, value)
	s.Require().Error(err)
	s.Nil(createdValue)
	s.Require().ErrorIs(err, db.ErrForeignKeyViolation)
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_HierarchyPosition() {
	attrID, initial := s.createHierarchyAttribute("hierarchy-position.com", "top", "mid", "low")

	head, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, &attributes.CreateAttributeValueRequest{
		Value:    "above-top",
		Position: proto.Int32(0),
	})
	s.Require().NoError(err)

	middle, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, &attributes.CreateAttributeValueRequest{
		Value:    "between-top-and-mid",
		Position: proto.Int32(2),
	})
	s.Require().NoError(err)

	tail, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, &attributes.CreateAttributeValueRequest{
		Value:    "below-low",
		Position: proto.Int32(5),
	})
	s.Require().NoError(err)

	appended, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, &attributes.CreateAttributeValueRequest{
		Value: "appended",
	})
	s.Require().NoError(err)

	want := []string{head.GetId(), initial[0], middle.GetId(), initial[1], initial[2], tail.GetId(), appended.GetId()}
	s.Equal(want, s.rawValuesOrder(attrID))

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, attrID)
	s.Require().NoError(err)
	gotIDs := make([]string, 0, len(got.GetValues()))
	for _, v := range got.GetValues() {
		gotIDs = append(gotIDs, v.GetId())
	}
	s.Equal(want, gotIDs)
	s.Equal("https://hierarchy-position.com/attr/clearance/value/above-top", got.GetValues()[0].GetFqn())
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_HierarchyPosition_CountsDeactivatedValues() {
	attrID, initial := s.createHierarchyAttribute("hierarchy-position-deactivated.com", "top", "mid", "low")
	_, err := s.db.PolicyClient.DeactivateAttributeValue(s.ctx, initial[1])
	s.Require().NoError(err)

	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, &attributes.CreateAttributeValueRequest{
		Value:    "new",
		Position: proto.Int32(2),
	})
	s.Require().NoError(err)
	s.Equal([]string{initial[0], initial[1], created.GetId(), initial[2]}, s.rawValuesOrder(attrID))
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_HierarchyPosition_Rejected() {
	attrID, initial := s.createHierarchyAttribute("hierarchy-position-rejected.com", "top", "low")

	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, &attributes.CreateAttributeValueRequest{
		Value:    "out-of-range",
		Position: proto.Int32(3),
	})
	s.Require().ErrorIs(err, db.ErrHierarchyPositionOutOfRange)
	s.Nil(created)
	s.Equal(initial, s.rawValuesOrder(attrID), "rejected create must not change values_order")
	_, err = s.db.PolicyClient.GetAttributeValue(s.ctx, &attributes.GetAttributeValueRequest_Fqn{
		Fqn: "https://hierarchy-position-rejected.com/attr/clearance/value/out-of-range",
	})
	s.Require().ErrorIs(err, db.ErrNotFound, "rejected create must not insert a value")

	anyOf := s.f.GetAttributeKey("example.net/attr/attr1")
	created, err = s.db.PolicyClient.CreateAttributeValue(s.ctx, anyOf.ID, &attributes.CreateAttributeValueRequest{
		Value:    "not-hierarchy",
		Position: proto.Int32(0),
	})
	s.Require().ErrorIs(err, db.ErrHierarchyPositionNonHierarchy)
	s.Nil(created)

	created, err = s.db.PolicyClient.CreateAttributeValue(s.ctx, nonExistentAttrID, &attributes.CreateAttributeValueRequest{
		Value:    "missing-definition",
		Position: proto.Int32(0),
	})
	s.Require().ErrorIs(err, db.ErrNotFound)
	s.Nil(created)
}

// Concurrent positioned and plain creates on one definition must not drop any value from
// values_order. Without the definition row lock, a positioned create rewrote values_order
// from a stale read and silently removed values created at the same time.
func (s *AttributeValuesSuite) Test_CreateAttributeValue_HierarchyPosition_Concurrent() {
	attrID, initial := s.createHierarchyAttribute("hierarchy-position-concurrent.com", "top", "low")

	const perKind = 6
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		start      = make(chan struct{})
		headIDs    []string
		appendIDs  []string
		createErrs []error
	)
	create := func(value string, position *int32, ids *[]string) {
		defer wg.Done()
		<-start
		v, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, &attributes.CreateAttributeValueRequest{
			Value:    value,
			Position: position,
		})
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			createErrs = append(createErrs, err)
			return
		}
		*ids = append(*ids, v.GetId())
	}
	for i := range perKind {
		wg.Add(2)
		go create(fmt.Sprintf("head-%d", i), proto.Int32(0), &headIDs)
		go create(fmt.Sprintf("append-%d", i), nil, &appendIDs)
	}
	close(start)
	wg.Wait()
	s.Require().Empty(createErrs)

	order := s.rawValuesOrder(attrID)
	s.Require().Len(order, len(initial)+2*perKind, "no value may be dropped from values_order")
	for _, id := range slices.Concat(initial, headIDs, appendIDs) {
		s.Contains(order, id)
	}

	topIdx := slices.Index(order, initial[0])
	lowIdx := slices.Index(order, initial[1])
	s.Less(topIdx, lowIdx)
	for _, id := range headIDs {
		s.Less(slices.Index(order, id), topIdx, "position 0 values rank above the original top value")
	}
	for _, id := range appendIDs {
		s.Greater(slices.Index(order, id), lowIdx, "appended values rank below the original values")
	}
}

func (s *AttributeValuesSuite) Test_UpdateAttributeValue() {
	fixedLabel := "fixed label"
	updateLabel := "update label"
	updatedLabel := "true"
	newLabel := "new label"

	labels := map[string]string{
		"fixed":  fixedLabel,
		"update": updateLabel,
	}
	updateLabels := map[string]string{
		"update": updatedLabel,
		"new":    newLabel,
	}
	expectedLabels := map[string]string{
		"fixed":  fixedLabel,
		"update": updatedLabel,
		"new":    newLabel,
	}

	// create a value
	attrDef := s.f.GetAttributeKey("example.net/attr/attr1")
	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.ID, &attributes.CreateAttributeValueRequest{
		Value: "created value testing update",
		Metadata: &common.MetadataMutable{
			Labels: labels,
		},
	})
	s.Require().NoError(err)
	s.NotNil(created)

	// update with no changes
	updatedWithoutChange, err := s.db.PolicyClient.UpdateAttributeValue(s.ctx, &attributes.UpdateAttributeValueRequest{
		Id: created.GetId(),
	})
	s.Require().NoError(err)
	s.NotNil(updatedWithoutChange)
	s.Equal(created.GetId(), updatedWithoutChange.GetId())

	// update with changes
	updatedWithChange, err := s.db.PolicyClient.UpdateAttributeValue(s.ctx, &attributes.UpdateAttributeValueRequest{
		Metadata: &common.MetadataMutable{
			Labels: updateLabels,
		},
		MetadataUpdateBehavior: common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_EXTEND,
		Id:                     created.GetId(),
	})
	s.Require().NoError(err)
	s.NotNil(updatedWithChange)
	s.Equal(created.GetId(), updatedWithChange.GetId())

	// get it again to verify it was updated
	got, err := s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(created.GetId(), got.GetId())
	s.Equal(expectedLabels, got.GetMetadata().GetLabels())
	metadata := got.GetMetadata()
	createdAt := metadata.GetCreatedAt()
	updatedAt := metadata.GetUpdatedAt()
	s.False(createdAt.AsTime().IsZero())
	s.False(updatedAt.AsTime().IsZero())
	s.True(updatedAt.AsTime().After(createdAt.AsTime()))
}

func (s *AttributeValuesSuite) Test_UpdateAttributeValue_WithInvalidId_Fails() {
	updated, err := s.db.PolicyClient.UpdateAttributeValue(s.ctx, &attributes.UpdateAttributeValueRequest{
		// some data is required to ensure the request reaches the db
		Metadata: &common.MetadataMutable{
			Labels: map[string]string{
				"update": "true",
			},
		},
		MetadataUpdateBehavior: common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_EXTEND,
		Id:                     absentAttributeValueUUID,
	})
	s.Require().Error(err)
	s.Nil(updated)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributeValuesSuite) Test_UnsafeUpdateAttributeValue() {
	// create a value
	attrDef := s.f.GetAttributeKey("example.net/attr/attr1")
	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.ID, &attributes.CreateAttributeValueRequest{
		Value: "created_value",
	})
	s.Require().NoError(err)
	s.NotNil(created)

	// update with changes
	updatedWithChange, err := s.db.PolicyClient.UnsafeUpdateAttributeValue(s.ctx, &unsafe.UnsafeUpdateAttributeValueRequest{
		Id:    created.GetId(),
		Value: "new_value",
	})
	s.Require().NoError(err)
	s.NotNil(updatedWithChange)
	s.Equal(created.GetId(), updatedWithChange.GetId())

	// get it again to verify it was updated
	got, err := s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(created.GetId(), got.GetId())
	s.Equal("new_value", got.GetValue())

	// verify can get the new by fqn but not the original
	original := "https://example.net/attr/attr1/value/created_value"
	retrieved, err := s.db.PolicyClient.GetAttributesByValueFqns(s.ctx, &attributes.GetAttributeValuesByFqnsRequest{
		Fqns: []string{original},
	})
	s.Require().Error(err)
	s.Require().ErrorIs(err, db.ErrNotFound)
	s.Nil(retrieved)

	updated := "https://example.net/attr/attr1/value/new_value"
	retrieved, err = s.db.PolicyClient.GetAttributesByValueFqns(s.ctx, &attributes.GetAttributeValuesByFqnsRequest{
		Fqns: []string{updated},
	})
	s.Require().NoError(err)
	s.NotNil(retrieved)
	s.Len(retrieved, 1)
	s.Equal(updated, retrieved[updated].GetValue().GetFqn())

	// get its parent attribute to verify the value was updated
	attribute, err := s.db.PolicyClient.GetAttribute(s.ctx, attrDef.ID)
	s.Require().NoError(err)
	s.NotNil(attribute)
	for _, v := range attribute.GetValues() {
		if v.GetId() == got.GetId() {
			s.Equal("new_value", v.GetValue())
		}
		s.NotEqual("created_value", v.GetValue())
	}
}

func (s *AttributeValuesSuite) Test_UnsafeUpdateAttributeValue_WithInvalidId_Fails() {
	updated, err := s.db.PolicyClient.UnsafeUpdateAttributeValue(s.ctx, &unsafe.UnsafeUpdateAttributeValueRequest{
		Id:    absentAttributeValueUUID,
		Value: "new_value",
	})
	s.Require().Error(err)
	s.Nil(updated)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributeValuesSuite) Test_UnsafeUpdateAttributeValue_CasingNormalized() {
	// create a value
	attrDef := s.f.GetAttributeKey("example.net/attr/attr1")
	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.ID, &attributes.CreateAttributeValueRequest{
		Value: "CREATED",
	})
	s.Require().NoError(err)
	s.NotNil(created)
	got, _ := s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.NotNil(got)
	s.Equal("created", got.GetValue())

	// update with changes
	updatedWithChange, err := s.db.PolicyClient.UnsafeUpdateAttributeValue(s.ctx, &unsafe.UnsafeUpdateAttributeValueRequest{
		Id:    created.GetId(),
		Value: "NEW_VALUE_UPPER_CASE",
	})
	s.Require().NoError(err)
	s.NotNil(updatedWithChange)
	s.Equal(created.GetId(), updatedWithChange.GetId())

	// get it again to verify it was updated
	got, err = s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(created.GetId(), got.GetId())
	s.Equal("new_value_upper_case", got.GetValue())
}

func (s *AttributeValuesSuite) Test_UnsafeDeleteAttributeValue() {
	attrID := s.f.GetAttributeKey("example.net/attr/attr1").ID
	// create a value
	value := &attributes.CreateAttributeValueRequest{
		Value: "created_delete",
	}
	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, value)
	s.Require().NoError(err)
	s.NotNil(created)
	got, _ := s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.NotNil(got)

	// delete it
	req := &unsafe.UnsafeDeleteAttributeValueRequest{
		Id:  created.GetId(),
		Fqn: got.GetFqn(),
	}
	resp, err := s.db.PolicyClient.UnsafeDeleteAttributeValue(s.ctx, got, req)
	s.Require().NoError(err)
	s.NotNil(resp)

	// get it again to verify it no longer exists
	got, err = s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.Require().Error(err)
	s.Nil(got)

	// verify it's not in the list of parent attribute's values
	attribute, err := s.db.PolicyClient.GetAttribute(s.ctx, attrID)
	s.Require().NoError(err)
	s.NotNil(attribute)
	for _, v := range attribute.GetValues() {
		s.NotEqual(created.GetId(), v.GetId())
	}

	// verify it can be recreated without conflict
	newlyCreated, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrID, value)
	s.Require().NoError(err)
	s.NotNil(newlyCreated)
	s.NotEqual(newlyCreated.GetId(), created.GetId())
}

// The FQN confirmation names the same value in any casing; a different FQN is
// still rejected (Test_UnsafeDeleteAttribute_WrongFqn_Fails).
func (s *AttributeValuesSuite) Test_UnsafeDeleteAttributeValue_UpperCaseFqn_Succeeds() {
	fixtureAttrID := s.f.GetAttributeKey("example.net/attr/attr1").ID
	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, fixtureAttrID, &attributes.CreateAttributeValueRequest{
		Value: "unsafe_delete_case",
	})
	s.Require().NoError(err)
	got, err := s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.Require().NoError(err)

	resp, err := s.db.PolicyClient.UnsafeDeleteAttributeValue(s.ctx, got, &unsafe.UnsafeDeleteAttributeValueRequest{
		Id:  created.GetId(),
		Fqn: strings.ToUpper(got.GetFqn()),
	})
	s.Require().NoError(err)
	s.Equal(created.GetId(), resp.GetId())
}

func (s *AttributeValuesSuite) Test_UnsafeDeleteAttribute_WrongFqn_Fails() {
	fixtureAttrID := s.f.GetAttributeKey("example.net/attr/attr1").ID

	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, fixtureAttrID, &attributes.CreateAttributeValueRequest{
		Value: "delete_test",
	})
	s.Require().NoError(err)
	s.NotNil(created)

	got, _ := s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.NotNil(got)

	req := &unsafe.UnsafeDeleteAttributeValueRequest{
		Id: created.GetId(),
		// wrong namespace
		Fqn: "https://example.com/attr/attr1/value/delete_test",
	}
	resp, err := s.db.PolicyClient.UnsafeDeleteAttributeValue(s.ctx, got, req)
	s.Require().Error(err)
	s.Nil(resp)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributeValuesSuite) Test_DeactivateAttributeValue_WithInvalidIdFails() {
	deactivated, err := s.db.PolicyClient.DeactivateAttributeValue(s.ctx, absentAttributeValueUUID)
	s.Require().Error(err)
	s.Nil(deactivated)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

// reusable setup for creating a namespace -> attr -> value and then deactivating the attribute (cascades to value)
func setupDeactivateAttributeValue(s *AttributeValuesSuite) (string, string, string) {
	// create a namespace
	n, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "cascading-deactivate-attribute-value.com",
	})
	s.Require().NoError(err)
	s.NotEmpty(n.GetId())

	// add an attribute under that namespaces
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__cascading-deactivate-attr-value",
		NamespaceId: n.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	// add a value under that attribute
	val := &attributes.CreateAttributeValueRequest{
		Value: "test__cascading-deactivate-attr-value-value",
	}
	createdVal, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, createdAttr.GetId(), val)
	s.Require().NoError(err)
	s.NotNil(createdVal)

	// deactivate the attribute value
	deactivatedAttr, err := s.db.PolicyClient.DeactivateAttributeValue(s.ctx, createdVal.GetId())
	s.Require().NoError(err)
	s.NotNil(deactivatedAttr)

	return n.GetId(), createdAttr.GetId(), createdVal.GetId()
}

// Verify behavior that DB does not bubble up deactivation of value to attributes and namespaces
func (s *AttributeValuesSuite) Test_DeactivateAttribute_Cascades_List() {
	type test struct {
		name     string
		testFunc func(state common.ActiveStateEnum) bool
		state    common.ActiveStateEnum
		isFound  bool
	}

	listNamespaces := func(state common.ActiveStateEnum) bool {
		listedNamespacesRsp, err := s.db.PolicyClient.ListNamespaces(s.ctx, &namespaces.ListNamespacesRequest{
			State: state,
		})
		s.Require().NoError(err)
		s.NotNil(listedNamespacesRsp)
		listedNamespaces := listedNamespacesRsp.GetNamespaces()
		for _, ns := range listedNamespaces {
			if stillActiveNsID == ns.GetId() {
				return true
			}
		}
		return false
	}

	listAttributes := func(state common.ActiveStateEnum) bool {
		listedAttrsRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
			State: state,
		})
		s.Require().NoError(err)
		s.NotNil(listedAttrsRsp)
		listedAttrs := listedAttrsRsp.GetAttributes()
		for _, a := range listedAttrs {
			if stillActiveAttributeID == a.GetId() {
				return true
			}
		}
		return false
	}

	listValues := func(state common.ActiveStateEnum) bool {
		gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, stillActiveAttributeID)
		s.Require().NoError(err)
		s.NotNil(gotAttr)
		for _, v := range gotAttr.GetValues() {
			if deactivatedAttrValueID != v.GetId() {
				continue
			}
			switch state {
			case common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE:
				return v.GetActive().GetValue()
			case common.ActiveStateEnum_ACTIVE_STATE_ENUM_INACTIVE:
				return !v.GetActive().GetValue()
			case common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY:
				return true
			case common.ActiveStateEnum_ACTIVE_STATE_ENUM_UNSPECIFIED:
				return v.GetActive().GetValue()
			}
		}
		return false
	}

	tests := []test{
		{
			name:     "namespace is NOT found in LIST of INACTIVE",
			testFunc: listNamespaces,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_INACTIVE,
			isFound:  false,
		},
		{
			name:     "namespace is found when filtering for ACTIVE state",
			testFunc: listNamespaces,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
			isFound:  true,
		},
		{
			name:     "namespace is found when filtering for ANY state",
			testFunc: listNamespaces,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
			isFound:  true,
		},
		{
			name:     "attribute is NOT found when filtering for INACTIVE state",
			testFunc: listAttributes,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_INACTIVE,
			isFound:  false,
		},
		{
			name:     "attribute is found when filtering for ANY state",
			testFunc: listAttributes,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
			isFound:  true,
		},
		{
			name:     "attribute is found when filtering for ACTIVE state",
			testFunc: listAttributes,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
			isFound:  true,
		},
		{
			name:     "value is NOT found in LIST of ACTIVE",
			testFunc: listValues,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
			isFound:  false,
		},
		{
			name:     "value is found when filtering for INACTIVE state",
			testFunc: listValues,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_INACTIVE,
			isFound:  true,
		},
		{
			name:     "value is found when filtering for ANY state",
			testFunc: listValues,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
			isFound:  true,
		},
	}

	for _, tableTest := range tests {
		s.Run(tableTest.name, func() {
			found := tableTest.testFunc(tableTest.state)
			s.Equal(tableTest.isFound, found)
		})
	}
}

func (s *AttributeValuesSuite) Test_DeactivateAttributeValue_Get() {
	// namespace is still active (not bubbled up)
	gotNs, err := s.db.PolicyClient.GetNamespace(s.ctx, stillActiveNsID)
	s.Require().NoError(err)
	s.NotNil(gotNs)
	s.True(gotNs.GetActive().GetValue())

	// attribute is still active (not bubbled up)
	gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, stillActiveAttributeID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.True(gotAttr.GetActive().GetValue())

	// value was deactivated
	gotVal, err := s.db.PolicyClient.GetAttributeValue(s.ctx, deactivatedAttrValueID)
	s.Require().NoError(err)
	s.NotNil(gotVal)
	s.False(gotVal.GetActive().GetValue())
}

func (s *AttributeValuesSuite) Test_UnsafeReactivateAttributeValue() {
	// create a value
	attrDef := s.f.GetAttributeKey("example.com/attr/attr1")
	created, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.ID, &attributes.CreateAttributeValueRequest{
		Value: "testing_reactivation",
	})
	s.Require().NoError(err)
	s.NotNil(created)

	// deactivate the value
	deactivated, err := s.db.PolicyClient.DeactivateAttributeValue(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(deactivated)

	got, _ := s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.NotNil(got)
	s.False(got.GetActive().GetValue())

	// reactivate the value
	reactivated, err := s.db.PolicyClient.UnsafeReactivateAttributeValue(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(reactivated)

	// get it again to verify it was reactivated
	got, err = s.db.PolicyClient.GetAttributeValue(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.True(got.GetActive().GetValue())
}

func (s *AttributeValuesSuite) Test_UnsafeReactivateAttributeValue_WithInvalidIdFails() {
	reactivated, err := s.db.PolicyClient.UnsafeReactivateAttributeValue(s.ctx, absentAttributeValueUUID)
	s.Require().Error(err)
	s.Nil(reactivated)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributeValuesSuite) Test_UnsafeReactivateAttributeValue_DoesNotReactivateParentsOrSiblings() {
	// create an attribute
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_to_deactivate",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"example_value_1", "example_value_2"},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	got, _ := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.NotNil(got)
	s.True(got.GetActive().GetValue())
	values := got.GetValues()

	// deactivate the attribute
	deactivated, err := s.db.PolicyClient.DeactivateAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(deactivated)

	// ensure values are deactivated
	for _, v := range values {
		gotVal, _ := s.db.PolicyClient.GetAttributeValue(s.ctx, v.GetId())
		s.NotNil(gotVal)
		s.False(gotVal.GetActive().GetValue())
	}

	// reactivate the first value
	reactivated, err := s.db.PolicyClient.UnsafeReactivateAttributeValue(s.ctx, values[0].GetId())
	s.Require().NoError(err)
	s.NotNil(reactivated)

	// ensure the value is now active
	gotVal, _ := s.db.PolicyClient.GetAttributeValue(s.ctx, values[0].GetId())
	s.NotNil(gotVal)
	s.True(gotVal.GetActive().GetValue())

	// ensure the attribute is still deactivated
	gotAttr, _ := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.NotNil(gotAttr)
	s.False(gotAttr.GetActive().GetValue())

	// ensure the second value is still deactivated
	gotVal, _ = s.db.PolicyClient.GetAttributeValue(s.ctx, values[1].GetId())
	s.NotNil(gotVal)
	s.False(gotVal.GetActive().GetValue())
}

// Add tests for assinging key to value / removing key from value

func (s *AttributeValuesSuite) Test_AssignPublicKeyToAttributeValue_Returns_Error_When_Attribute_Not_Found() {
	kasKeys := s.f.GetKasRegistryServerKeys("kas_key_1")
	resp, err := s.db.PolicyClient.AssignPublicKeyToValue(s.ctx, &attributes.ValueKey{
		ValueId: nonExistentAttrID,
		KeyId:   kasKeys.ID,
	})

	s.Require().Error(err)
	s.Nil(resp)
	s.Require().ErrorIs(err, db.ErrForeignKeyViolation)
}

func (s *AttributeValuesSuite) Test_AssignPublicKeyToAttributeValue_NotActiveKey_Fail() {
	var kasID string
	keys := make([]*policy.KasKey, 0)
	defer func() {
		for _, key := range keys {
			r := &unsafe.UnsafeDeleteKasKeyRequest{
				Id:     key.GetKey().GetId(),
				Kid:    key.GetKey().GetKeyId(),
				KasUri: key.GetKasUri(),
			}
			_, err := s.db.PolicyClient.UnsafeDeleteKey(s.ctx, key, r)
			s.Require().NoError(err)
		}

		if kasID != "" {
			// delete the kas
			_, err := s.db.PolicyClient.DeleteKeyAccessServer(s.ctx, kasID)
			s.Require().NoError(err)
		}
	}()

	// create a KAS
	kas := &kasregistry.CreateKeyAccessServerRequest{
		Uri: "https://example.com/kas-av-not-active",
		PublicKey: &policy.PublicKey{
			PublicKey: &policy.PublicKey_Remote{
				Remote: "https://example.com/kas-av-not-active/key/1",
			},
		},
		Name: "def_kas_name_av_not_active",
	}
	createdKAS, err := s.db.PolicyClient.CreateKeyAccessServer(s.ctx, kas)
	s.Require().NoError(err)
	s.NotNil(createdKAS)
	kasID = createdKAS.GetId()

	// create a key
	kasKey := &kasregistry.CreateKeyRequest{
		KasId:        kasID,
		KeyId:        "kas_key_1_av_not_active",
		KeyAlgorithm: policy.Algorithm_ALGORITHM_EC_P256,
		KeyMode:      policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
		PublicKeyCtx: &policy.PublicKeyCtx{
			Pem: keyCtx, // Assuming keyCtx is defined in the test suite or fixtures
		},
	}
	toBeRotatedKey, err := s.db.PolicyClient.CreateKey(s.ctx, kasKey)
	s.Require().NoError(err)
	s.NotNil(toBeRotatedKey)
	keys = append(keys, toBeRotatedKey.GetKasKey())

	// rotate the key
	newKey := &kasregistry.RotateKeyRequest_NewKey{
		KeyId:     "kas_key_1_av_not_active_rotated",
		Algorithm: policy.Algorithm_ALGORITHM_EC_P256,
		KeyMode:   policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
		PublicKeyCtx: &policy.PublicKeyCtx{
			Pem: keyCtx, // Assuming keyCtx is defined
		},
	}
	rotatedInKey, err := s.db.PolicyClient.RotateKey(s.ctx, toBeRotatedKey.GetKasKey(), newKey)
	s.Require().NoError(err)
	s.NotNil(rotatedInKey)
	keys = append(keys, rotatedInKey.GetKasKey())

	// Get an attribute value
	attrValue := s.f.GetAttributeValueKey("example.com/attr/attr1/value/value1")

	// Attempt to assign the original (now inactive) key to the attribute value
	resp, err := s.db.PolicyClient.AssignPublicKeyToValue(s.ctx, &attributes.ValueKey{
		ValueId: attrValue.ID,
		KeyId:   toBeRotatedKey.GetKasKey().GetKey().GetId(),
	})
	s.Require().Error(err)
	s.Nil(resp)
	s.Require().Contains(err.Error(), fmt.Sprintf("key with id %s is not active", toBeRotatedKey.GetKasKey().GetKey().GetId()))
}

func (s *AttributeValuesSuite) Test_AssignPublicKeyToAttributeValue_Returns_Error_When_Key_Not_Found() {
	f := s.f.GetAttributeValueKey("example.com/attr/attr1/value/value1")
	resp, err := s.db.PolicyClient.AssignPublicKeyToValue(s.ctx, &attributes.ValueKey{
		ValueId: f.ID,
		KeyId:   nonExistentAttrID,
	})

	s.Require().Error(err)
	s.Nil(resp)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributeValuesSuite) Test_AssignPublicKeyToAttributeValue_Succeeds() {
	f := s.f.GetAttributeValueKey("example.com/attr/attr1/value/value1")
	gotAttrValue, err := s.db.PolicyClient.GetAttributeValue(s.ctx, &attributes.GetAttributeValueRequest_ValueId{
		ValueId: f.ID,
	})
	s.Require().NoError(err)
	s.NotNil(gotAttrValue)
	s.Empty(gotAttrValue.GetKasKeys())

	kasKeyFixture := s.f.GetKasRegistryServerKeys("kas_key_1")
	kasKey, err := s.db.PolicyClient.GetKey(s.ctx, &kasregistry.GetKeyRequest_Id{Id: kasKeyFixture.ID})
	s.Require().NoError(err)
	resp, err := s.db.PolicyClient.AssignPublicKeyToValue(s.ctx, &attributes.ValueKey{
		ValueId: gotAttrValue.GetId(),
		KeyId:   kasKey.GetKey().GetId(),
	})
	s.Require().NoError(err)
	s.NotNil(resp)

	gotAttrValue, err = s.db.PolicyClient.GetAttributeValue(s.ctx, &attributes.GetAttributeValueRequest_ValueId{
		ValueId: f.ID,
	})
	s.Require().NoError(err)
	s.NotNil(gotAttrValue)
	s.Len(gotAttrValue.GetKasKeys(), 1)
	validateSimpleKasKey(&s.Suite, kasKey, gotAttrValue.GetKasKeys()[0])

	resp, err = s.db.PolicyClient.RemovePublicKeyFromValue(s.ctx, &attributes.ValueKey{
		ValueId: gotAttrValue.GetId(),
		KeyId:   kasKey.GetKey().GetId(),
	})
	s.Require().NoError(err)
	s.NotNil(resp)

	gotAttrValue, err = s.db.PolicyClient.GetAttributeValue(s.ctx, &attributes.GetAttributeValueRequest_ValueId{
		ValueId: f.ID,
	})
	s.Require().NoError(err)
	s.NotNil(gotAttrValue)
	s.Empty(gotAttrValue.GetKasKeys())
}

func (s *AttributeValuesSuite) Test_RemovePublicKeyFromAttributeValue_Not_Found_Fails() {
	f := s.f.GetAttributeValueKey("example.com/attr/attr1/value/value1")
	gotAttr, err := s.db.PolicyClient.GetAttributeValue(s.ctx, f.ID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.Empty(gotAttr.GetKasKeys())

	kasKey := s.f.GetKasRegistryServerKeys("kas_key_1")
	resp, err := s.db.PolicyClient.AssignPublicKeyToValue(s.ctx, &attributes.ValueKey{
		ValueId: f.ID,
		KeyId:   kasKey.ID,
	})
	s.Require().NoError(err)
	s.NotNil(resp)

	invalidResp, err := s.db.PolicyClient.RemovePublicKeyFromValue(s.ctx, &attributes.ValueKey{
		ValueId: "009735f1-0fcf-4deb-a47b-760d0ae65fef", // uuid
		KeyId:   resp.GetKeyId(),
	})
	s.Require().Error(err)
	s.Nil(invalidResp)
	s.Require().ErrorIs(err, db.ErrNotFound)

	invalidResp, err = s.db.PolicyClient.RemovePublicKeyFromValue(s.ctx, &attributes.ValueKey{
		ValueId: resp.GetValueId(),
		KeyId:   nonExistentKeyID,
	})
	s.Require().Error(err)
	s.Nil(invalidResp)
	s.Require().ErrorIs(err, db.ErrNotFound)

	resp, err = s.db.PolicyClient.RemovePublicKeyFromValue(s.ctx, &attributes.ValueKey{
		ValueId: resp.GetValueId(),
		KeyId:   resp.GetKeyId(),
	})
	s.Require().NoError(err)
	s.NotNil(resp)
}

func (s *AttributeValuesSuite) Test_GetAttributeValue_ScopesObligationsToRequestedAttributeValue() {
	attributeNamespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-scoped-attribute-values.com",
	})
	s.Require().NoError(err)
	s.namespaces = append(s.namespaces, attributeNamespace)

	attribute, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test-scoped-obligations",
		NamespaceId: attributeNamespace.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"first", "second"},
	})
	s.Require().NoError(err)
	s.Require().Len(attribute.GetValues(), 2)
	firstAttrValue, secondAttrValue := attribute.GetValues()[0], attribute.GetValues()[1]

	obligationNamespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-scoped-obligations.com",
	})
	s.Require().NoError(err)
	s.namespaces = append(s.namespaces, obligationNamespace)

	firstObligation, err := s.db.PolicyClient.CreateObligation(s.ctx, &obligations.CreateObligationRequest{
		NamespaceId: obligationNamespace.GetId(),
		Name:        "first_scoped_obligation",
	})
	s.Require().NoError(err)
	s.obligations = append(s.obligations, firstObligation)

	secondObligation, err := s.db.PolicyClient.CreateObligation(s.ctx, &obligations.CreateObligationRequest{
		NamespaceId: obligationNamespace.GetId(),
		Name:        "second_scoped_obligation",
	})
	s.Require().NoError(err)
	s.obligations = append(s.obligations, secondObligation)

	readAction := s.getActionByNameInNamespace("read", attributeNamespace.GetId())
	updateAction := s.getActionByNameInNamespace("update", attributeNamespace.GetId())
	createObligationValue := func(obligation *policy.Obligation, value string, attributeValues ...*policy.Value) *policy.ObligationValue {
		triggers := make([]*obligations.ValueTriggerRequest, 0, len(attributeValues))
		for _, attributeValue := range attributeValues {
			triggers = append(triggers, &obligations.ValueTriggerRequest{
				Action:         &common.IdNameIdentifier{Id: readAction.GetId()},
				AttributeValue: &common.IdFqnIdentifier{Id: attributeValue.GetId()},
			})
		}
		created, err := s.db.PolicyClient.CreateObligationValue(s.ctx, &obligations.CreateObligationValueRequest{
			ObligationId: obligation.GetId(),
			Value:        value,
			Triggers:     triggers,
		})
		s.Require().NoError(err)
		return created
	}

	firstObligationFirstValue := createObligationValue(firstObligation, "first", firstAttrValue)
	firstObligationSecondValue := createObligationValue(firstObligation, "second", secondAttrValue)
	secondObligationSharedValue, err := s.db.PolicyClient.CreateObligationValue(s.ctx, &obligations.CreateObligationValueRequest{
		ObligationId: secondObligation.GetId(),
		Value:        "shared",
		Triggers: []*obligations.ValueTriggerRequest{
			{
				Action:         &common.IdNameIdentifier{Id: readAction.GetId()},
				AttributeValue: &common.IdFqnIdentifier{Id: firstAttrValue.GetId()},
			},
			{
				Action:         &common.IdNameIdentifier{Id: updateAction.GetId()},
				AttributeValue: &common.IdFqnIdentifier{Id: firstAttrValue.GetId()},
			},
			{
				Action:         &common.IdNameIdentifier{Id: readAction.GetId()},
				AttributeValue: &common.IdFqnIdentifier{Id: secondAttrValue.GetId()},
			},
		},
	})
	s.Require().NoError(err)
	createObligationValue(secondObligation, "untriggered")

	triggerForAttributeValueAndAction := func(attributeValue *policy.Value, action *policy.Action) *policy.ObligationTrigger {
		for _, trigger := range secondObligationSharedValue.GetTriggers() {
			if trigger.GetAttributeValue().GetId() == attributeValue.GetId() && trigger.GetAction().GetId() == action.GetId() {
				return trigger
			}
		}
		s.FailNow("shared obligation value is missing an expected trigger")
		return nil
	}
	firstSharedReadTrigger := triggerForAttributeValueAndAction(firstAttrValue, readAction)
	firstSharedUpdateTrigger := triggerForAttributeValueAndAction(firstAttrValue, updateAction)
	secondSharedTrigger := triggerForAttributeValueAndAction(secondAttrValue, readAction)

	assertScopedObligations := func(attributeValue *policy.Value, firstExpected, secondExpected *policy.ObligationValue) {
		obligationOne := proto.CloneOf(firstObligation)
		obligationTwo := proto.CloneOf(secondObligation)
		obligationOne.Values = []*policy.ObligationValue{firstExpected}
		obligationTwo.Values = []*policy.ObligationValue{secondExpected}
		s.assertObligations(
			[]*policy.Obligation{obligationOne, obligationTwo},
			attributeValue.GetObligations(),
		)
	}
	assertAttributeValue := func(expected, actual *policy.Value) {
		s.Require().NotNil(actual)
		s.Equal(expected.GetId(), actual.GetId())
		s.Equal(expected.GetValue(), actual.GetValue())
		s.Equal(expected.GetFqn(), actual.GetFqn())
		s.Equal(attribute.GetId(), actual.GetAttribute().GetId())
		s.Require().NotNil(actual.GetMetadata())
	}

	retrievedFirstValue, err := s.db.PolicyClient.GetAttributeValue(s.ctx, &attributes.GetAttributeValueRequest_Fqn{
		Fqn: firstAttrValue.GetFqn(),
	})
	s.Require().NoError(err)
	assertAttributeValue(firstAttrValue, retrievedFirstValue)
	secondObligationSharedValue.Triggers = []*policy.ObligationTrigger{firstSharedReadTrigger, firstSharedUpdateTrigger}
	assertScopedObligations(retrievedFirstValue, firstObligationFirstValue, secondObligationSharedValue)

	retrievedSecondValue, err := s.db.PolicyClient.GetAttributeValue(s.ctx, secondAttrValue.GetId())
	s.Require().NoError(err)
	assertAttributeValue(secondAttrValue, retrievedSecondValue)
	secondObligationSharedValue.Triggers = []*policy.ObligationTrigger{secondSharedTrigger}
	assertScopedObligations(retrievedSecondValue, firstObligationSecondValue, secondObligationSharedValue)
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_WithObligationTriggers_Succeeds() {
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-inline-obligation-triggers.com",
	})
	s.Require().NoError(err)
	s.NotNil(ns)
	s.namespaces = append(s.namespaces, ns)

	attrDef, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test-inline-obligation-triggers-attr",
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	s.NotNil(attrDef)

	obl1, err := s.db.PolicyClient.CreateObligation(s.ctx, &obligations.CreateObligationRequest{
		NamespaceId: ns.GetId(),
		Name:        "test_inline_obligation_1",
	})
	s.Require().NoError(err)
	s.obligations = append(s.obligations, obl1)

	obl2, err := s.db.PolicyClient.CreateObligation(s.ctx, &obligations.CreateObligationRequest{
		NamespaceId: ns.GetId(),
		Name:        "test_inline_obligation_2",
	})
	s.Require().NoError(err)
	s.obligations = append(s.obligations, obl2)

	obl1Val1, err := s.db.PolicyClient.CreateObligationValue(s.ctx, &obligations.CreateObligationValueRequest{
		ObligationId: obl1.GetId(),
		Value:        "inline_obligation_value_1",
	})
	s.Require().NoError(err)

	obl1Val2, err := s.db.PolicyClient.CreateObligationValue(s.ctx, &obligations.CreateObligationValueRequest{
		ObligationId: obl1.GetId(),
		Value:        "inline_obligation_value_2",
	})
	s.Require().NoError(err)

	obl2Val1, err := s.db.PolicyClient.CreateObligationValue(s.ctx, &obligations.CreateObligationValueRequest{
		ObligationId: obl2.GetId(),
		Value:        "inline_obligation_value_3",
	})
	s.Require().NoError(err)

	readAction := s.getActionByNameInNamespace("read", ns.GetId())
	updateAction := s.getActionByNameInNamespace("update", ns.GetId())

	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.GetId(), &attributes.CreateAttributeValueRequest{
		Value: "test_value_with_inline_triggers",
		ObligationTriggers: []*attributes.AttributeValueObligationTriggerRequest{
			{
				ObligationValue: &common.IdFqnIdentifier{Id: obl1Val1.GetId()},
				Action:          &common.IdNameIdentifier{Id: readAction.GetId()},
				Metadata: &common.MetadataMutable{
					Labels: map[string]string{"source": "inline-trigger-1"},
				},
				Context: &policy.RequestContext{
					Pep: &policy.PolicyEnforcementPoint{
						ClientId: "test-client-1",
					},
				},
			},
			{
				ObligationValue: &common.IdFqnIdentifier{Fqn: obl1Val2.GetFqn()},
				Action:          &common.IdNameIdentifier{Name: updateAction.GetName()},
				Context: &policy.RequestContext{
					Pep: &policy.PolicyEnforcementPoint{
						ClientId: "test-client-2",
					},
				},
			},
			{
				ObligationValue: &common.IdFqnIdentifier{Id: obl2Val1.GetId()},
				Action:          &common.IdNameIdentifier{Name: readAction.GetName()},
			},
		},
	})
	s.Require().NoError(err)
	s.NotNil(createdValue)
	s.Require().Len(createdValue.GetObligations(), 2)

	retrievedValue, err := s.db.PolicyClient.GetAttributeValue(s.ctx, createdValue.GetId())
	s.Require().NoError(err)
	s.NotNil(retrievedValue)
	s.Require().Len(retrievedValue.GetObligations(), 2)

	obligationsByID := make(map[string]*policy.Obligation)
	for _, obligation := range retrievedValue.GetObligations() {
		obligationsByID[obligation.GetId()] = obligation
	}

	retrievedObl1, found := obligationsByID[obl1.GetId()]
	s.Require().True(found)
	s.Require().Len(retrievedObl1.GetValues(), 2)

	retrievedObl1Values := make(map[string]*policy.ObligationValue)
	for _, value := range retrievedObl1.GetValues() {
		retrievedObl1Values[value.GetId()] = value
	}

	s.assertObligationValueHasSingleTrigger(retrievedObl1Values[obl1Val1.GetId()], obl1Val1, readAction, createdValue, "test-client-1")
	s.assertObligationValueHasSingleTrigger(retrievedObl1Values[obl1Val2.GetId()], obl1Val2, updateAction, createdValue, "test-client-2")

	triggerWithMetadata, err := s.db.PolicyClient.GetObligationTrigger(s.ctx, &obligations.GetObligationTriggerRequest{
		Id: retrievedObl1Values[obl1Val1.GetId()].GetTriggers()[0].GetId(),
	})
	s.Require().NoError(err)
	s.Require().NotNil(triggerWithMetadata.GetMetadata())
	s.Equal("inline-trigger-1", triggerWithMetadata.GetMetadata().GetLabels()["source"])

	retrievedObl2, found := obligationsByID[obl2.GetId()]
	s.Require().True(found)
	s.Require().Len(retrievedObl2.GetValues(), 1)
	s.assertObligationValueHasSingleTrigger(retrievedObl2.GetValues()[0], obl2Val1, readAction, createdValue, "")
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_WithObligationTriggers_CrossNamespaceObligationValue_Succeeds() {
	sourceNamespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-inline-cross-namespace-trigger-source.com",
	})
	s.Require().NoError(err)
	s.NotNil(sourceNamespace)
	s.namespaces = append(s.namespaces, sourceNamespace)

	attrDef, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test-inline-cross-namespace-trigger-attr",
		NamespaceId: sourceNamespace.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	s.NotNil(attrDef)

	targetNamespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-inline-cross-namespace-trigger-target.com",
	})
	s.Require().NoError(err)
	s.NotNil(targetNamespace)
	s.namespaces = append(s.namespaces, targetNamespace)

	targetObligation, err := s.db.PolicyClient.CreateObligation(s.ctx, &obligations.CreateObligationRequest{
		NamespaceId: targetNamespace.GetId(),
		Name:        "test_inline_cross_namespace_obligation",
	})
	s.Require().NoError(err)
	s.obligations = append(s.obligations, targetObligation)

	targetObligationValue, err := s.db.PolicyClient.CreateObligationValue(s.ctx, &obligations.CreateObligationValueRequest{
		ObligationId: targetObligation.GetId(),
		Value:        "inline_cross_namespace_obligation_value",
	})
	s.Require().NoError(err)

	customAction, err := s.db.PolicyClient.CreateAction(s.ctx, &actions.CreateActionRequest{
		Name:        "inline-cross-namespace-trigger-action",
		NamespaceId: sourceNamespace.GetId(),
	})
	s.Require().NoError(err)

	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.GetId(), &attributes.CreateAttributeValueRequest{
		Value: "test_value_with_cross_namespace_inline_trigger",
		ObligationTriggers: []*attributes.AttributeValueObligationTriggerRequest{
			{
				ObligationValue: &common.IdFqnIdentifier{Fqn: targetObligationValue.GetFqn()},
				Action:          &common.IdNameIdentifier{Name: customAction.GetName()},
				Context: &policy.RequestContext{
					Pep: &policy.PolicyEnforcementPoint{
						ClientId: "cross-namespace-inline-client",
					},
				},
			},
		},
	})
	s.Require().NoError(err)
	s.NotNil(createdValue)
	s.Require().Len(createdValue.GetObligations(), 1)

	retrievedValue, err := s.db.PolicyClient.GetAttributeValue(s.ctx, createdValue.GetId())
	s.Require().NoError(err)
	s.NotNil(retrievedValue)
	s.Require().Len(retrievedValue.GetObligations(), 1)

	retrievedObligation := retrievedValue.GetObligations()[0]
	s.Equal(targetObligation.GetId(), retrievedObligation.GetId())
	s.Equal(targetObligation.GetName(), retrievedObligation.GetName())
	s.Require().NotNil(retrievedObligation.GetNamespace())
	s.Equal(targetNamespace.GetFqn(), retrievedObligation.GetNamespace().GetFqn())
	s.Require().Len(retrievedObligation.GetValues(), 1)

	s.assertObligationValueHasSingleTrigger(
		retrievedObligation.GetValues()[0],
		targetObligationValue,
		customAction,
		createdValue,
		"cross-namespace-inline-client",
	)
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_WithObligationTriggers_ObligationValueFQNNotFound_Fails() {
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-inline-obligation-trigger-missing-obligation-fqn.com",
	})
	s.Require().NoError(err)
	s.NotNil(ns)
	s.namespaces = append(s.namespaces, ns)

	attrDef, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test-inline-obligation-trigger-missing-obligation-fqn-attr",
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	s.NotNil(attrDef)

	obl, err := s.db.PolicyClient.CreateObligation(s.ctx, &obligations.CreateObligationRequest{
		NamespaceId: ns.GetId(),
		Name:        "test_inline_missing_obligation_fqn",
	})
	s.Require().NoError(err)
	s.obligations = append(s.obligations, obl)

	_, err = s.db.PolicyClient.CreateObligationValue(s.ctx, &obligations.CreateObligationValueRequest{
		ObligationId: obl.GetId(),
		Value:        "test_inline_missing_obligation_fqn_value",
	})
	s.Require().NoError(err)

	readAction := s.getActionByNameInNamespace("read", ns.GetId())

	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.GetId(), &attributes.CreateAttributeValueRequest{
		Value: "test_value_missing_obligation_fqn",
		ObligationTriggers: []*attributes.AttributeValueObligationTriggerRequest{
			{
				ObligationValue: &common.IdFqnIdentifier{
					Fqn: ns.GetFqn() + "/obl/" + obl.GetName() + "/value/missing_obligation_value",
				},
				Action: &common.IdNameIdentifier{Id: readAction.GetId()},
			},
		},
	})
	s.Require().Error(err)
	s.Nil(createdValue)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_WithSubjectMappings_Succeeds() {
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-inline-subject-mappings.com",
	})
	s.Require().NoError(err)
	s.NotNil(ns)
	s.namespaces = append(s.namespaces, ns)

	attrDef, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test-inline-subject-mappings-attr",
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	s.NotNil(attrDef)

	readAction := s.getActionByNameInNamespace("read", ns.GetId())

	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.GetId(), &attributes.CreateAttributeValueRequest{
		Value: "test_value_with_inline_subject_mapping",
		SubjectMappings: []*attributes.AttributeValueSubjectMappingRequest{
			{
				Actions: []*policy.Action{{Name: readAction.GetName()}},
				NewSubjectConditionSet: &subjectmapping.SubjectConditionSetCreate{
					SubjectSets: []*policy.SubjectSet{
						{
							ConditionGroups: []*policy.ConditionGroup{
								{
									BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
									Conditions: []*policy.Condition{
										{
											SubjectExternalSelectorValue: ".email",
											Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
											SubjectExternalValues:        []string{"inline-subject-mapping@example.com"},
										},
									},
								},
							},
						},
					},
				},
				Metadata: &common.MetadataMutable{
					Labels: map[string]string{"source": "inline-subject-mapping"},
				},
			},
		},
	})
	s.Require().NoError(err)
	s.NotNil(createdValue)

	// The create response includes the inline subject mapping without mapping/SCS metadata.
	s.Require().Len(createdValue.GetSubjectMappings(), 1)
	createdMapping := createdValue.GetSubjectMappings()[0]
	s.NotEmpty(createdMapping.GetId())
	s.Equal(createdValue.GetId(), createdMapping.GetAttributeValue().GetId())
	s.Equal(createdValue.GetFqn(), createdMapping.GetAttributeValue().GetFqn())
	s.Equal(ns.GetId(), createdMapping.GetNamespace().GetId())
	s.Equal(ns.GetFqn(), createdMapping.GetNamespace().GetFqn())
	s.Empty(createdMapping.GetMetadata().GetLabels())
	s.Require().Len(createdMapping.GetActions(), 1)
	s.Equal(readAction.GetId(), createdMapping.GetActions()[0].GetId())
	s.Equal(readAction.GetName(), createdMapping.GetActions()[0].GetName())
	s.Equal(ns.GetId(), createdMapping.GetActions()[0].GetNamespace().GetId())
	s.Equal(ns.GetId(), createdMapping.GetSubjectConditionSet().GetNamespace().GetId())
	s.Require().Len(createdMapping.GetSubjectConditionSet().GetSubjectSets(), 1)
	s.Require().Len(createdMapping.GetSubjectConditionSet().GetSubjectSets()[0].GetConditionGroups(), 1)
	s.Require().Len(createdMapping.GetSubjectConditionSet().GetSubjectSets()[0].GetConditionGroups()[0].GetConditions(), 1)
	s.Equal("inline-subject-mapping@example.com", createdMapping.GetSubjectConditionSet().GetSubjectSets()[0].GetConditionGroups()[0].GetConditions()[0].GetSubjectExternalValues()[0])

	// GetAttributeValue by ID hydrates the same inline subject mapping shape.
	retrievedByID, err := s.db.PolicyClient.GetAttributeValue(s.ctx, createdValue.GetId())
	s.Require().NoError(err)
	s.Require().Len(retrievedByID.GetSubjectMappings(), 1)
	s.Equal(createdMapping.GetId(), retrievedByID.GetSubjectMappings()[0].GetId())
	s.Equal(createdMapping.GetAttributeValue().GetId(), retrievedByID.GetSubjectMappings()[0].GetAttributeValue().GetId())
	s.Equal(createdMapping.GetActions()[0].GetId(), retrievedByID.GetSubjectMappings()[0].GetActions()[0].GetId())
	s.Empty(retrievedByID.GetSubjectMappings()[0].GetMetadata().GetLabels())
	s.Empty(retrievedByID.GetSubjectMappings()[0].GetSubjectConditionSet().GetMetadata().GetLabels())

	// GetAttributeValue by FQN hydrates the same inline subject mapping shape.
	retrievedByFQN, err := s.db.PolicyClient.GetAttributeValue(s.ctx, &attributes.GetAttributeValueRequest_Fqn{
		Fqn: createdValue.GetFqn(),
	})
	s.Require().NoError(err)
	s.Require().Len(retrievedByFQN.GetSubjectMappings(), 1)
	s.Equal(createdMapping.GetId(), retrievedByFQN.GetSubjectMappings()[0].GetId())
	s.Equal(createdMapping.GetAttributeValue().GetFqn(), retrievedByFQN.GetSubjectMappings()[0].GetAttributeValue().GetFqn())
	s.Equal(createdMapping.GetSubjectConditionSet().GetId(), retrievedByFQN.GetSubjectMappings()[0].GetSubjectConditionSet().GetId())
	s.Empty(retrievedByFQN.GetSubjectMappings()[0].GetSubjectConditionSet().GetMetadata().GetLabels())
}

func (s *AttributeValuesSuite) Test_CreateAttributeValue_WithSubjectMappings_ExplicitNamespaceMismatch_Fails() {
	attrNamespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-inline-subject-mapping-attr-ns.com",
	})
	s.Require().NoError(err)
	s.namespaces = append(s.namespaces, attrNamespace)

	mappingNamespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-inline-subject-mapping-sm-ns.com",
	})
	s.Require().NoError(err)
	s.namespaces = append(s.namespaces, mappingNamespace)

	attrDef, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test-inline-subject-mapping-mismatch-attr",
		NamespaceId: attrNamespace.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)

	createdValue, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, attrDef.GetId(), &attributes.CreateAttributeValueRequest{
		Value: "test_value_with_inline_subject_mapping_mismatch",
		SubjectMappings: []*attributes.AttributeValueSubjectMappingRequest{
			{
				Actions:     []*policy.Action{{Name: "read"}},
				NamespaceId: mappingNamespace.GetId(),
				NewSubjectConditionSet: &subjectmapping.SubjectConditionSetCreate{
					SubjectSets: []*policy.SubjectSet{
						{
							ConditionGroups: []*policy.ConditionGroup{
								{
									BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
									Conditions: []*policy.Condition{
										{
											SubjectExternalSelectorValue: ".email",
											Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
											SubjectExternalValues:        []string{"inline-subject-mapping-mismatch@example.com"},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	})

	s.Require().Error(err)
	s.Nil(createdValue)
	s.Require().ErrorIs(err, db.ErrNamespaceMismatch)
}

func TestAttributeValuesSuite(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping attribute values integration tests")
	}
	suite.Run(t, new(AttributeValuesSuite))
}

// createHierarchyAttribute creates a HIERARCHY attribute in a fresh namespace and returns its
// definition ID and initial value IDs in rank order.
func (s *AttributeValuesSuite) createHierarchyAttribute(nsName string, values ...string) (string, []string) {
	namespace, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: nsName})
	s.Require().NoError(err)
	s.namespaces = append(s.namespaces, namespace)

	attr, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "clearance",
		NamespaceId: namespace.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Values:      values,
	})
	s.Require().NoError(err)
	ids := make([]string, 0, len(attr.GetValues()))
	for _, v := range attr.GetValues() {
		ids = append(ids, v.GetId())
	}
	return attr.GetId(), ids
}

// rawValuesOrder reads values_order straight from the table, so values missing from it are
// not hidden by the ARRAY_POSITION sort in the read queries.
func (s *AttributeValuesSuite) rawValuesOrder(attrID string) []string {
	var order []string
	err := s.db.Client.Pgx.QueryRow(s.ctx,
		"SELECT values_order FROM "+s.db.TableName("attribute_definitions")+" WHERE id = $1", attrID,
	).Scan(&order)
	s.Require().NoError(err)
	return order
}

func (s *AttributeValuesSuite) getActionByNameInNamespace(name string, namespaceID string) *policy.Action {
	action, err := s.db.PolicyClient.GetAction(s.ctx, &actions.GetActionRequest{
		Identifier:  &actions.GetActionRequest_Name{Name: name},
		NamespaceId: namespaceID,
	})
	s.Require().NoError(err)
	return action
}

func (s *AttributeValuesSuite) assertObligationValueHasSingleTrigger(
	actualObligationValue *policy.ObligationValue,
	expectedObligationValue *policy.ObligationValue,
	expectedAction *policy.Action,
	expectedAttributeValue *policy.Value,
	expectedClientID string,
) {
	s.Require().NotNil(actualObligationValue)
	s.Equal(expectedObligationValue.GetId(), actualObligationValue.GetId())
	s.Equal(expectedObligationValue.GetValue(), actualObligationValue.GetValue())
	s.Equal(expectedObligationValue.GetFqn(), actualObligationValue.GetFqn())
	s.Require().Len(actualObligationValue.GetTriggers(), 1)

	trigger := actualObligationValue.GetTriggers()[0]
	s.Require().NotEmpty(trigger.GetId())

	if trigger.GetObligationValue() != nil {
		s.Equal(expectedObligationValue.GetId(), trigger.GetObligationValue().GetId())
		s.Equal(expectedObligationValue.GetValue(), trigger.GetObligationValue().GetValue())
		s.Equal(expectedObligationValue.GetFqn(), trigger.GetObligationValue().GetFqn())
		s.Require().NotNil(trigger.GetObligationValue().GetObligation())
		s.Equal(expectedObligationValue.GetObligation().GetId(), trigger.GetObligationValue().GetObligation().GetId())
		s.Equal(expectedObligationValue.GetObligation().GetName(), trigger.GetObligationValue().GetObligation().GetName())
		s.Equal(expectedObligationValue.GetObligation().GetNamespace().GetFqn(), trigger.GetObligationValue().GetObligation().GetNamespace().GetFqn())
	}

	s.Require().NotNil(trigger.GetAction())
	s.Equal(expectedAction.GetId(), trigger.GetAction().GetId())
	s.Equal(expectedAction.GetName(), trigger.GetAction().GetName())
	s.Require().NotNil(trigger.GetNamespace())
	s.NotEmpty(trigger.GetNamespace().GetId())
	s.Equal(strings.Split(expectedAttributeValue.GetFqn(), "/attr/")[0], trigger.GetNamespace().GetFqn())

	s.Require().NotNil(trigger.GetAttributeValue())
	s.Equal(expectedAttributeValue.GetId(), trigger.GetAttributeValue().GetId())
	s.Equal(expectedAttributeValue.GetFqn(), trigger.GetAttributeValue().GetFqn())
	if trigger.GetAttributeValue().GetValue() != "" {
		s.Equal(expectedAttributeValue.GetValue(), trigger.GetAttributeValue().GetValue())
	}

	if expectedClientID == "" {
		s.Empty(trigger.GetContext())
		return
	}

	s.Require().Len(trigger.GetContext(), 1)
	s.Equal(expectedClientID, trigger.GetContext()[0].GetPep().GetClientId())
}

func (s *AttributeValuesSuite) assertObligations(expected, actual []*policy.Obligation) {
	s.Require().Len(actual, len(expected), "number of obligations does not match")

	expectedMap := make(map[string]*policy.Obligation)
	for _, obl := range expected {
		expectedMap[obl.GetId()] = obl
	}

	for _, actObl := range actual {
		expObl, foundObl := expectedMap[actObl.GetId()]
		s.Require().True(foundObl, "unexpected obligation with ID %s", actObl.GetId())
		s.Equal(expObl.GetName(), actObl.GetName(), "obligation name mismatch for ID %s", actObl.GetId())
		s.Require().NotNil(actObl.GetNamespace())
		s.Equal(expObl.GetNamespace().GetId(), actObl.GetNamespace().GetId(), "obligation namespace ID mismatch for ID %s", actObl.GetId())
		s.Equal(expObl.GetNamespace().GetFqn(), actObl.GetNamespace().GetFqn(), "obligation namespace FQN mismatch for ID %s", actObl.GetId())
		s.Require().Len(actObl.GetValues(), len(expObl.GetValues()), "number of obligation values does not match for obligation ID %s", actObl.GetId())
		s.Require().Equal(expObl.GetFqn(), actObl.GetFqn(), "obligation FQN mismatch for obligation ID %s", actObl.GetId())

		expValuesMap := make(map[string]*policy.ObligationValue)
		for _, val := range expObl.GetValues() {
			expValuesMap[val.GetId()] = val
		}

		for _, actVal := range actObl.GetValues() {
			expVal, foundVal := expValuesMap[actVal.GetId()]
			s.Require().True(foundVal, "unexpected obligation value with ID %s for obligation ID %s", actVal.GetId(), actObl.GetId())
			s.Require().Equal(expVal.GetValue(), actVal.GetValue(), "obligation value mismatch for value ID %s", actVal.GetId())
			s.Require().Len(actVal.GetTriggers(), len(expVal.GetTriggers()), "number of triggers does not match for obligation value ID %s", actVal.GetId())
			s.Require().Equal(expVal.GetFqn(), actVal.GetFqn(), "obligation value FQN mismatch for value ID %s", actVal.GetId())

			expTriggersMap := make(map[string]*policy.ObligationTrigger)
			for _, trig := range expVal.GetTriggers() {
				expTriggersMap[trig.GetId()] = trig
			}

			for _, actTrig := range actVal.GetTriggers() {
				expTrig, found := expTriggersMap[actTrig.GetId()]
				s.Require().True(found, "unexpected trigger with ID %s for obligation value ID %s", actTrig.GetId(), actVal.GetId())
				s.Require().Equal(expTrig.GetAction().GetId(), actTrig.GetAction().GetId(), "trigger action ID mismatch for action ID %s", actTrig.GetAction().GetId())
				s.Require().Len(actTrig.GetContext(), len(expTrig.GetContext()), "number of trigger context entries does not match for actual trigger %s", actTrig.GetId())
				if len(actTrig.GetContext()) >= 1 {
					expContextMap := make(map[string]*policy.RequestContext)
					for _, ctx := range expTrig.GetContext() {
						expContextMap[ctx.GetPep().GetClientId()] = ctx
					}

					for _, ctx := range actTrig.GetContext() {
						s.Require().Equal(expContextMap[ctx.GetPep().GetClientId()], ctx, "trigger context mismatch for actual trigger %s", actTrig.GetId())
					}
				}
				s.Require().NotNil(expTrig.GetNamespace())
				s.Require().NotNil(actTrig.GetNamespace())
				s.Require().Equal(expTrig.GetNamespace().GetId(), actTrig.GetNamespace().GetId(), "trigger namespace ID mismatch for actual trigger %s", actTrig.GetId())
				s.Require().Equal(expTrig.GetNamespace().GetFqn(), actTrig.GetNamespace().GetFqn(), "trigger namespace FQN mismatch for actual trigger %s", actTrig.GetId())
				s.Require().Equal(expTrig.GetAttributeValue().GetId(), actTrig.GetAttributeValue().GetId(), "trigger attribute value ID mismatch for actual trigger %s", actTrig.GetId())
				s.Require().Equal(expTrig.GetAttributeValue().GetFqn(), actTrig.GetAttributeValue().GetFqn(), "trigger attribute value FQN mismatch for actual trigger %s", actTrig.GetId())
			}
		}
	}
}
