package integration

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/kasregistry"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/opentdf/platform/protocol/go/policy/unsafe"
	"github.com/opentdf/platform/service/internal/fixtures"
	"github.com/opentdf/platform/service/pkg/db"
	policydb "github.com/opentdf/platform/service/policy/db"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type AttributesSuite struct {
	suite.Suite
	f   fixtures.Fixtures
	db  fixtures.DBInterface
	ctx context.Context //nolint:containedctx // context is used in the test suite
}

var (
	fixtureNamespaceID       string
	nonExistentAttrID        = "00000000-6789-4321-9876-123456765436"
	nonExistentKeyID         = "00000000-6789-4321-9876-123456765437"
	fixtureKeyAccessServerID string
)

func (s *AttributesSuite) SetupSuite() {
	slog.Info("setting up db.Attributes test suite")
	s.ctx = s.T().Context()
	fixtureNamespaceID = s.f.GetNamespaceKey("example.com").ID
	fixtureKeyAccessServerID = s.f.GetKasRegistryKey("key_access_server_1").ID
	c := *Config
	c.DB.Schema = "test_opentdf_attribute_definitions"
	s.db = fixtures.NewDBInterface(s.ctx, c)
	s.f = fixtures.NewFixture(s.db)
	s.f.Provision(s.ctx)
	stillActiveNsID, deactivatedAttrID, deactivatedAttrValueID = setupCascadeDeactivateAttribute(s)
}

func (s *AttributesSuite) TearDownSuite() {
	slog.Info("tearing down db.Attributes test suite")
	s.f.TearDown(s.ctx)
}

func (s *AttributesSuite) Test_CreateAttribute_NoMetadataSucceeds() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_no_metadata",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
}

func (s *AttributesSuite) Test_CreateAttribute_WithoutValues_DoesNotReturnEmptyValue() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_without_values",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
	}

	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.Require().NotNil(createdAttr)
	s.Empty(createdAttr.GetValues())

	gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.Require().NotNil(gotAttr)
	s.Empty(gotAttr.GetValues())

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: fixtureNamespaceID,
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
	})
	s.Require().NoError(err)
	s.Require().NotNil(listRsp)

	for _, listedAttr := range listRsp.GetAttributes() {
		if listedAttr.GetId() != createdAttr.GetId() {
			continue
		}

		s.Empty(listedAttr.GetValues())
		return
	}

	s.Failf("created attribute not found in list response", "attribute_id=%s", createdAttr.GetId())
}

func (s *AttributesSuite) Test_CreateAttribute_NormalizeName() {
	name := "NaMe_12_ShOuLdBe-NoRmAlIzEd"
	attr := &attributes.CreateAttributeRequest{
		Name:        name,
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
	s.Equal(strings.ToLower(name), createdAttr.GetName())

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(strings.ToLower(name), got.GetName(), createdAttr.GetName())
}

func (s *AttributesSuite) Test_CreateAttribute_WithValueSucceeds() {
	values := []string{"value1", "value2", "value3"}
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_with_values",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      values,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	createdVals := []string{}
	for _, v := range createdAttr.GetValues() {
		createdVals = append(createdVals, v.GetValue())
	}
	s.Equal(values, createdVals)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
}

func (s *AttributesSuite) Test_CreateAttribute_WithAllowTraversal_Succeeds() {
	attr := &attributes.CreateAttributeRequest{
		Name:           "test__create_attribute_allow_traversal",
		NamespaceId:    fixtureNamespaceID,
		Rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		AllowTraversal: &wrapperspb.BoolValue{Value: true},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
	s.Require().NotNil(createdAttr.GetAllowTraversal())
	s.True(createdAttr.GetAllowTraversal().GetValue())

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Require().NotNil(got.GetAllowTraversal())
	s.True(got.GetAllowTraversal().GetValue())
}

func (s *AttributesSuite) Test_CreateAttribute_WithMetadataSucceeds() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_with_metadata",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		Metadata: &common.MetadataMutable{
			Labels: map[string]string{
				"origin": "Some info about origin",
			},
		},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
}

func (s *AttributesSuite) Test_CreateAttribute_SetsActiveStateTrueByDefault() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_active_state_default",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
	s.True(createdAttr.GetActive().GetValue())
}

func (s *AttributesSuite) Test_CreateAttribute_WithInvalidNamespaceFails() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_invalid_namespace",
		NamespaceId: nonExistentNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().Error(err)
	s.Require().ErrorIs(err, db.ErrForeignKeyViolation)
	s.Nil(createdAttr)
}

func (s *AttributesSuite) Test_CreateAttribute_WithNonUniqueNameConflictFails() {
	attr := &attributes.CreateAttributeRequest{
		Name:        s.f.GetAttributeKey("example.com/attr/attr1").Name,
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().Error(err)
	s.Require().ErrorIs(err, db.ErrUniqueConstraintViolation)
	s.Nil(createdAttr)
}

func (s *AttributesSuite) Test_CreateAttribute_WithEveryRuleSucceeds() {
	otherNamespaceID := s.f.GetNamespaceKey("example.net").ID
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_with_any_of_rule_value",
		NamespaceId: otherNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	attr = &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_with_all_of_rule_value",
		NamespaceId: otherNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err = s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	attr = &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_with_unspecified_rule_value",
		NamespaceId: otherNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED,
	}
	createdAttr, err = s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	attr = &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_with_hierarchy_rule_value",
		NamespaceId: otherNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
	}
	createdAttr, err = s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
}

func (s *AttributesSuite) Test_CreateAttribute_WithInvalidRuleFails() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__create_attribute_with_invalid_rule",
		NamespaceId: fixtureNamespaceID,
		// fake an enum value index far beyond reason
		Rule: policy.AttributeRuleTypeEnum(100),
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().Error(err)
	s.Require().ErrorIs(err, db.ErrEnumValueInvalid)
	s.Nil(createdAttr)
}

func (s *AttributesSuite) Test_GetAttribute_OrderOfValuesIsPreserved() {
	values := []string{"first", "second", "third", "fourth"}
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__get_attribute_order_of_values",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Values:      []string{strings.ToUpper(values[0]), strings.ToUpper(values[1]), strings.ToUpper(values[2])},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
	s.Len(createdAttr.GetValues(), 3)
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, createdAttr.GetRule())

	// add a fourth value
	val := &attributes.CreateAttributeValueRequest{
		Value:       strings.ToUpper(values[3]),
		AttributeId: createdAttr.GetId(),
	}

	createdVal, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, createdAttr.GetId(), val)
	s.Require().NoError(err)
	s.NotNil(createdVal)

	// get attribute and ensure the order of the values is preserved (normalized to lower case)
	gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.Len(gotAttr.GetValues(), 4)
	s.Equal(values[0], gotAttr.GetValues()[0].GetValue())
	s.Equal(values[1], gotAttr.GetValues()[1].GetValue())
	s.Equal(values[2], gotAttr.GetValues()[2].GetValue())
	s.Equal(values[3], gotAttr.GetValues()[3].GetValue())
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, gotAttr.GetRule())

	// deactivate one of the values
	deactivatedVal, err := s.db.PolicyClient.DeactivateAttributeValue(s.ctx, gotAttr.GetValues()[1].GetId())
	s.Require().NoError(err)
	s.NotNil(deactivatedVal)

	// get attribute and ensure order stays consistent with all present
	gotAttr, err = s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.Len(gotAttr.GetValues(), 4)
	s.Equal(values[0], gotAttr.GetValues()[0].GetValue())
	s.Equal(values[1], gotAttr.GetValues()[1].GetValue())
	s.Equal(values[2], gotAttr.GetValues()[2].GetValue())
	s.Equal(values[3], gotAttr.GetValues()[3].GetValue())
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, gotAttr.GetRule())

	// get attribute by value fqn and ensure the order of the values is preserved with the deactivated not returned
	fqns := []string{fmt.Sprintf("https://%s/attr/%s/value/%s", gotAttr.GetNamespace().GetName(), createdAttr.GetName(), gotAttr.GetValues()[0].GetValue())}
	req := &attributes.GetAttributeValuesByFqnsRequest{
		Fqns: fqns,
	}
	resp, err := s.db.PolicyClient.GetAttributesByValueFqns(s.ctx, req)
	s.Require().NoError(err)
	s.NotNil(resp)
	s.Len(resp, 1)
	gotVals := resp[fqns[0]].GetAttribute().GetValues()
	s.Len(gotVals, 3)
	// the value that was originally second and deactivated should not have been returned
	s.Equal(values[0], gotVals[0].GetValue())
	s.Equal(values[2], gotVals[1].GetValue())
	s.Equal(values[3], gotVals[2].GetValue())
}

func (s *AttributesSuite) Test_GetAttributesByValueFqns_IncludesAllowTraversal() {
	attr := &attributes.CreateAttributeRequest{
		Name:           "test__get_attributes_by_value_fqns_allow_traversal",
		NamespaceId:    fixtureNamespaceID,
		Rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		AllowTraversal: &wrapperspb.BoolValue{Value: true},
		Values:         []string{"allow_traversal_value"},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	valueFqn := fmt.Sprintf("https://%s/attr/%s/value/%s", createdAttr.GetNamespace().GetName(), createdAttr.GetName(), createdAttr.GetValues()[0].GetValue())
	resp, err := s.db.PolicyClient.GetAttributesByValueFqns(s.ctx, &attributes.GetAttributeValuesByFqnsRequest{
		Fqns: []string{valueFqn},
	})
	s.Require().NoError(err)
	s.NotNil(resp)
	s.Contains(resp, valueFqn)

	gotAttr := resp[valueFqn].GetAttribute()
	s.Require().NotNil(gotAttr)
	s.Require().NotNil(gotAttr.GetAllowTraversal())
	s.True(gotAttr.GetAllowTraversal().GetValue())
}

func (s *AttributesSuite) Test_GetAttribute() {
	fixtures := s.getAttributeFixtures()

	for fqn, f := range fixtures {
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
				input:          &attributes.GetAttributeRequest_AttributeId{AttributeId: f.ID},
				identifierType: "New ID",
			},
			{
				name:           "New Identifier - FQN",
				input:          &attributes.GetAttributeRequest_Fqn{Fqn: fqn},
				identifierType: "FQN",
			},
		}

		for _, tc := range testCases {
			s.Run(fmt.Sprintf("%s - %s", fqn, tc.name), func() { // Include fqn in test name for clarity
				gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, tc.input)
				s.Require().NoError(err, "Failed to get Attribute by %s: %v", tc.identifierType, tc.input)
				s.Require().NotNil(gotAttr, "Expected non-nil Attribute for %s: %v", tc.identifierType, tc.input)

				s.Equal(f.ID, gotAttr.GetId(), "ID mismatch for %s: %v", tc.identifierType, tc.input)
				s.Equal(f.Name, gotAttr.GetName(), "Name mismatch for %s: %v", tc.identifierType, tc.input)
				s.Equal(fmt.Sprintf("%s%s", policydb.AttributeRuleTypeEnumPrefix, f.Rule), gotAttr.GetRule().Enum().String(), "Rule mismatch for %s: %v", tc.identifierType, tc.input)
				s.Empty(gotAttr.GetKasKeys())

				s.Equal(f.NamespaceID, gotAttr.GetNamespace().GetId(), "NamespaceID mismatch for %s: %v", tc.identifierType, tc.input)
				metadata := gotAttr.GetMetadata()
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
}

func (s *AttributesSuite) Test_GetAttribute_NotFound() {
	testCases := []struct {
		name           string
		input          interface{} // Could be string ID or identifier struct if needed later
		identifierType string
	}{
		{
			name:           "Not Found - Deprecated ID", // Or just "Not Found" if only one case is needed
			input:          nonExistentAttrID,
			identifierType: "Deprecated ID", // Or "UUID", "ID"
		},
		{
			name:           "Not Found - New Identifier - ID",
			input:          &attributes.GetAttributeRequest_AttributeId{AttributeId: nonExistentAttrID},
			identifierType: "New ID",
		},
		{
			name:           "Not Found - New Identifier - FQN",
			input:          &attributes.GetAttributeRequest_Fqn{Fqn: "https://example.com/attr/non_existent_attr"},
			identifierType: "FQN",
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, tc.input)
			s.Require().Error(err, "Expected error when Attribute is not found by %s: %v", tc.identifierType, tc.input)
			s.Nil(gotAttr, "Expected nil Attribute when not found by %s: %v", tc.identifierType, tc.input)
			s.Require().ErrorIs(err, db.ErrNotFound, "Expected ErrNotFound when Attribute is not found by %s: %v", tc.identifierType, tc.input)
		})
	}
}

func (s *AttributesSuite) Test_GetAttribute_Deactivated_Succeeds() {
	deactivated := s.f.GetAttributeKey("deactivated.io/attr/deactivated_attr")
	gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, deactivated.ID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.Equal(deactivated.ID, gotAttr.GetId())
	s.Equal(deactivated.Name, gotAttr.GetName())
	s.False(gotAttr.GetActive().GetValue())
}

func (s *AttributesSuite) Test_GetAttributesByNamespace_ReturnsAllNamespaceAttributes() {
	for _, tc := range []struct {
		name   string
		states []bool
	}{
		{"Empty", nil},
		{"Active", []bool{true}},
		{"Inactive", []bool{false}},
		{"Mixed", []bool{true, false, true}},
	} {
		s.Run(tc.name, func() {
			ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
				Name: "lookup-" + strings.ToLower(tc.name) + ".example.com",
			})
			s.Require().NoError(err)
			defer deleteNamespaces(s.ctx, s.T(), s.db, []string{ns.GetId()})

			expected := make(map[string]bool, len(tc.states))
			for i, active := range tc.states {
				attr, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
					Name:        fmt.Sprintf("child-%d", i),
					NamespaceId: ns.GetId(),
					Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
				})
				s.Require().NoError(err)
				if !active {
					_, err = s.db.PolicyClient.DeactivateAttribute(s.ctx, attr.GetId())
					s.Require().NoError(err)
				}
				expected[attr.GetId()] = active
			}

			attrs, err := s.db.PolicyClient.GetAttributesByNamespace(s.ctx, ns.GetId())
			s.Require().NoError(err)
			s.Require().Len(attrs, len(expected))
			for _, attr := range attrs {
				active, ok := expected[attr.GetId()]
				s.Require().True(ok, "attribute belongs to the requested namespace")
				s.Equal(ns.GetId(), attr.GetNamespace().GetId())
				s.Equal(active, attr.GetActive().GetValue())
				delete(expected, attr.GetId())
			}
			s.Empty(expected)
		})
	}
}

func (s *AttributesSuite) Test_ListAttributes_NoPagination_Succeeds() {
	fixtures := s.getAttributeFixtures()

	r := &attributes.ListAttributesRequest{
		State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
	}
	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, r)
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// all fixtures are listed
	for _, f := range fixtures {
		var found bool
		for _, l := range listRsp.GetAttributes() {
			if f.ID == l.GetId() {
				found = true
				break
			}
		}
		s.True(found)
	}
}

func (s *AttributesSuite) Test_ListAttributes_OrdersByCreatedAt_Succeeds() {
	suffix := time.Now().UnixNano()
	nsName := fmt.Sprintf("order-test-attrs-%d.com", suffix)
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: nsName})
	s.Require().NoError(err)
	s.Require().NotNil(ns)
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{ns.GetId()})

	create := func(i int) string {
		name := fmt.Sprintf("order-test-attr-%d-%d", i, suffix)
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        name,
			NamespaceId: ns.GetId(),
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		})
		s.Require().NoError(err)
		s.Require().NotNil(created)
		return created.GetId()
	}

	firstID := create(1)
	time.Sleep(5 * time.Millisecond)
	secondID := create(2)
	time.Sleep(5 * time.Millisecond)
	thirdID := create(3)

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: ns.GetId(),
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, thirdID, secondID, firstID)
}

func (s *AttributesSuite) Test_ListAttributes_SortByName_ASC() {
	nsID := s.createSortTestNamespace("sort-name-asc")
	ids := s.createSortTestAttributes(nsID, []string{"aaa-sort", "bbb-sort", "ccc-sort"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_NAME, Direction: policy.SortDirection_SORT_DIRECTION_ASC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// aaa < bbb < ccc in ASC order
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[0], ids[1], ids[2])
}

func (s *AttributesSuite) Test_ListAttributes_SortByName_DESC() {
	nsID := s.createSortTestNamespace("sort-name-desc")
	ids := s.createSortTestAttributes(nsID, []string{"aaa-sortdesc", "bbb-sortdesc", "ccc-sortdesc"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_NAME, Direction: policy.SortDirection_SORT_DIRECTION_DESC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// ccc > bbb > aaa in DESC order
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[2], ids[1], ids[0])
}

func (s *AttributesSuite) Test_ListAttributes_SortByCreatedAt_ASC() {
	nsID := s.createSortTestNamespace("sort-created-asc")
	ids := s.createSortTestAttributes(nsID, []string{"createdasc-attr-0", "createdasc-attr-1", "createdasc-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_CREATED_AT, Direction: policy.SortDirection_SORT_DIRECTION_ASC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// oldest first in ASC order
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[0], ids[1], ids[2])
}

func (s *AttributesSuite) Test_ListAttributes_SortByCreatedAt_DESC() {
	nsID := s.createSortTestNamespace("sort-created-desc")
	ids := s.createSortTestAttributes(nsID, []string{"createddesc-attr-0", "createddesc-attr-1", "createddesc-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_CREATED_AT, Direction: policy.SortDirection_SORT_DIRECTION_DESC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// newest first in DESC order
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[2], ids[1], ids[0])
}

func (s *AttributesSuite) Test_ListAttributes_SortByUpdatedAt_DESC() {
	nsID := s.createSortTestNamespace("sort-updated-desc")
	ids := s.createSortTestAttributes(nsID, []string{"upd-sort-attr-0", "upd-sort-attr-1", "upd-sort-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	// Update the first attribute so its updated_at is the most recent
	time.Sleep(5 * time.Millisecond)
	_, err := s.db.PolicyClient.UpdateAttribute(s.ctx, ids[0], &attributes.UpdateAttributeRequest{
		Id: ids[0],
		Metadata: &common.MetadataMutable{
			Labels: map[string]string{"updated": "true"},
		},
		MetadataUpdateBehavior: common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_REPLACE,
	})
	s.Require().NoError(err)

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_UPDATED_AT, Direction: policy.SortDirection_SORT_DIRECTION_DESC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// The updated attribute (ids[0]) should appear before the others
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[0], ids[2], ids[1])
}

func (s *AttributesSuite) Test_ListAttributes_SortByUpdatedAt_ASC() {
	nsID := s.createSortTestNamespace("sort-updated-asc")
	ids := s.createSortTestAttributes(nsID, []string{"upd-sort-asc-attr-0", "upd-sort-asc-attr-1", "upd-sort-asc-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	// Update the last attribute so its updated_at is the most recent
	time.Sleep(5 * time.Millisecond)
	_, err := s.db.PolicyClient.UpdateAttribute(s.ctx, ids[2], &attributes.UpdateAttributeRequest{
		Id: ids[2],
		Metadata: &common.MetadataMutable{
			Labels: map[string]string{"updated": "true"},
		},
		MetadataUpdateBehavior: common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_REPLACE,
	})
	s.Require().NoError(err)

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_UPDATED_AT, Direction: policy.SortDirection_SORT_DIRECTION_ASC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// The updated attribute (ids[2]) should appear last in ASC order
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[0], ids[1], ids[2])
}

func (s *AttributesSuite) Test_ListAttributes_SortTieBreaker_CreatedAtWithIDFallback() {
	nsID := s.createSortTestNamespace("sort-tiebreaker")
	suffix := time.Now().UnixNano()
	ids := make([]string, 3)
	for i := range 3 {
		name := fmt.Sprintf("tiebreaker-attr-%d-%d", i, suffix)
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        name,
			NamespaceId: nsID,
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		})
		s.Require().NoError(err)
		ids[i] = created.GetId()
	}
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	s.Require().NoError(forceCreatedAtTie(s.ctx, s.db, "attribute_definitions", ids))

	sorted := slices.Sorted(slices.Values(ids))

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_CREATED_AT, Direction: policy.SortDirection_SORT_DIRECTION_ASC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, sorted[0], sorted[1], sorted[2])
}

func (s *AttributesSuite) Test_ListAttributes_SortByUnspecifiedField_DefaultsToCreatedAt() {
	nsID := s.createSortTestNamespace("sort-unspecified-field")
	ids := s.createSortTestAttributes(nsID, []string{"unspecified-field-attr-0", "unspecified-field-attr-1", "unspecified-field-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_UNSPECIFIED, Direction: policy.SortDirection_SORT_DIRECTION_ASC},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// Field defaults to created_at, explicit ASC is preserved
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[0], ids[1], ids[2])
}

func (s *AttributesSuite) Test_ListAttributes_SortByUnspecifiedDirection_DefaultsToDESC() {
	nsID := s.createSortTestNamespace("sort-unspecified-dir")
	ids := s.createSortTestAttributes(nsID, []string{"unspecified-dir-attr-0", "unspecified-dir-attr-1", "unspecified-dir-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_CREATED_AT, Direction: policy.SortDirection_SORT_DIRECTION_UNSPECIFIED},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// Direction defaults to DESC, explicit created_at field is preserved
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[2], ids[1], ids[0])
}

func (s *AttributesSuite) Test_ListAttributes_SortByBothUnspecified_DefaultsToCreatedAtDESC() {
	nsID := s.createSortTestNamespace("sort-both-unspecified")
	ids := s.createSortTestAttributes(nsID, []string{"both-unspecified-attr-0", "both-unspecified-attr-1", "both-unspecified-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_UNSPECIFIED, Direction: policy.SortDirection_SORT_DIRECTION_UNSPECIFIED},
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// Both default: created_at DESC
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[2], ids[1], ids[0])
}

func (s *AttributesSuite) Test_ListAttributes_SortOmitted() {
	nsID := s.createSortTestNamespace("sort-omitted")
	ids := s.createSortTestAttributes(nsID, []string{"omitted-sort-attr-0", "omitted-sort-attr-1", "omitted-sort-attr-2"})
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{nsID})

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: nsID,
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// No sort provided: created_at DESC
	assertIDsInOrder(s.T(), listRsp.GetAttributes(), func(attr *policy.Attribute) string { return attr.GetId() }, ids[2], ids[1], ids[0])
}

func (s *AttributesSuite) Test_ListAttributes_Limit_Succeeds() {
	var limit int32 = 2
	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Pagination: &policy.PageRequest{
			Limit: limit,
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)
	listed := listRsp.GetAttributes()
	s.Equal(len(listed), int(limit))

	for _, definition := range listed {
		s.NotEmpty(definition.GetFqn())
		s.NotEmpty(definition.GetId())
		s.NotEmpty(definition.GetName())
	}

	// request with one below maximum
	listRsp, err = s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Pagination: &policy.PageRequest{
			Limit: s.db.LimitMax - 1,
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	// exactly maximum
	listRsp, err = s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Pagination: &policy.PageRequest{
			Limit: s.db.LimitMax,
		},
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)
}

func (s *NamespacesSuite) Test_ListAttributes_Limit_TooLarge_Fails() {
	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Pagination: &policy.PageRequest{
			Limit: s.db.LimitMax + 1,
		},
	})
	s.Require().Error(err)
	s.Require().ErrorIs(err, db.ErrListLimitTooLarge)
	s.Nil(listRsp)
}

func (s *AttributesSuite) Test_ListAttributes_Offset_Succeeds() {
	req := &attributes.ListAttributesRequest{
		State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
	}
	// make initial list request to compare against
	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, req)
	s.Require().NoError(err)
	s.NotNil(listRsp)
	listed := listRsp.GetAttributes()

	// set the offset pagination
	offset := 2
	req.Pagination = &policy.PageRequest{
		Offset: int32(offset),
	}
	offsetListRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, req)
	s.Require().NoError(err)
	s.NotNil(offsetListRsp)
	offsetListed := offsetListRsp.GetAttributes()

	// length is reduced by the offset amount
	s.Equal(len(offsetListed), len(listed)-offset)

	// objects are equal between offset and original list beginning at offset index
	for i, attr := range offsetListed {
		s.True(proto.Equal(attr, listed[i+offset]))
	}
}

func (s *AttributesSuite) Test_ListAttributes_SearchByFqn_Succeeds() {
	suffix := time.Now().UnixNano()
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: fmt.Sprintf("dspx-search-attrs-%d.com", suffix),
	})
	s.Require().NoError(err)
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{ns.GetId()})

	alpha, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        fmt.Sprintf("dspx-search-alpha-%d", suffix),
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	beta, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        fmt.Sprintf("dspx-search-beta-%d", suffix),
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)

	byNameSubstring, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:  common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Search: &policy.Search{Term: strings.ToUpper(alpha.GetName())},
	})
	s.Require().NoError(err)
	s.Require().Len(byNameSubstring.GetAttributes(), 1)
	s.Equal(alpha.GetId(), byNameSubstring.GetAttributes()[0].GetId())
	s.Equal(int32(1), byNameSubstring.GetPagination().GetTotal())

	byFqn, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:  common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Search: &policy.Search{Term: strings.ToUpper(beta.GetFqn())},
	})
	s.Require().NoError(err)
	s.Require().Len(byFqn.GetAttributes(), 1)
	s.Equal(beta.GetId(), byFqn.GetAttributes()[0].GetId())
	s.Equal(int32(1), byFqn.GetPagination().GetTotal())
}

func (s *AttributesSuite) Test_ListAttributes_SearchEscapesLikeWildcardLiterals_Succeeds() {
	suffix := time.Now().UnixNano()
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: fmt.Sprintf("dspx-search-like-attrs-%d.com", suffix),
	})
	s.Require().NoError(err)
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{ns.GetId()})

	_, err = s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        fmt.Sprintf("wildcarda-%d", suffix),
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	_, err = s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        fmt.Sprintf("wildcardb-%d", suffix),
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)

	for _, query := range []string{
		fmt.Sprintf("wildcard_-%d", suffix),
		fmt.Sprintf("wildcard%%-%d", suffix),
	} {
		list, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
			State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
			Namespace: ns.GetId(),
			Search:    &policy.Search{Term: query},
		})
		s.Require().NoError(err)
		s.Empty(list.GetAttributes())
		s.Equal(int32(0), list.GetPagination().GetTotal())
	}
}

func (s *AttributesSuite) Test_ListAttributes_SearchCombinesWithStateAndNamespace_Succeeds() {
	suffix := time.Now().UnixNano()
	searchQuery := fmt.Sprintf("dspx-search-state-attrs-%d", suffix)
	firstNS, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: fmt.Sprintf("dspx-search-state-attrs-a-%d.com", suffix),
	})
	s.Require().NoError(err)
	secondNS, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: fmt.Sprintf("dspx-search-state-attrs-b-%d.com", suffix),
	})
	s.Require().NoError(err)
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{firstNS.GetId(), secondNS.GetId()})

	active, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "active-" + searchQuery,
		NamespaceId: firstNS.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	inactive, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "inactive-" + searchQuery,
		NamespaceId: firstNS.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	_, err = s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "other-namespace-" + searchQuery,
		NamespaceId: secondNS.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	_, err = s.db.PolicyClient.DeactivateAttribute(s.ctx, inactive.GetId())
	s.Require().NoError(err)

	activeList, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
		Namespace: firstNS.GetId(),
		Search:    &policy.Search{Term: searchQuery},
	})
	s.Require().NoError(err)
	s.Require().Len(activeList.GetAttributes(), 1)
	s.Equal(active.GetId(), activeList.GetAttributes()[0].GetId())

	inactiveList, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_INACTIVE,
		Namespace: firstNS.GetId(),
		Search:    &policy.Search{Term: searchQuery},
	})
	s.Require().NoError(err)
	s.Require().Len(inactiveList.GetAttributes(), 1)
	s.Equal(inactive.GetId(), inactiveList.GetAttributes()[0].GetId())
}

func (s *AttributesSuite) Test_ListAttributes_SearchEmptyAndWhitespaceQuery_Succeeds() {
	suffix := time.Now().UnixNano()
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: fmt.Sprintf("dspx-search-empty-attrs-%d.com", suffix),
	})
	s.Require().NoError(err)
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{ns.GetId()})

	_, err = s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        fmt.Sprintf("dspx-search-empty-attr-%d", suffix),
		NamespaceId: ns.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)

	noSearch, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Namespace: ns.GetId(),
	})
	s.Require().NoError(err)
	emptySearch, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Namespace: ns.GetId(),
		Search:    &policy.Search{Term: ""},
	})
	s.Require().NoError(err)
	s.Equal(noSearch.GetPagination().GetTotal(), emptySearch.GetPagination().GetTotal())

	whitespaceSearch, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Namespace: ns.GetId(),
		Search:    &policy.Search{Term: " "},
	})
	s.Require().NoError(err)
	s.Equal(noSearch.GetPagination().GetTotal(), whitespaceSearch.GetPagination().GetTotal())
}

func (s *AttributesSuite) Test_ListAttributes_SearchPaginationAppliesAfterFiltering_Succeeds() {
	suffix := time.Now().UnixNano()
	searchToken := fmt.Sprintf("dspx-search-page-attrs-%d", suffix)
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: fmt.Sprintf("dspx-page-attrs-ns-%d.com", suffix),
	})
	s.Require().NoError(err)
	defer deleteNamespaces(s.ctx, s.T(), s.db, []string{ns.GetId()})

	names := []string{
		"a-" + searchToken,
		"b-" + searchToken,
		"c-" + searchToken,
		fmt.Sprintf("dspx-search-page-attrs-other-%d", suffix),
	}
	ids := make([]string, len(names))
	for i, name := range names {
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        name,
			NamespaceId: ns.GetId(),
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		})
		s.Require().NoError(err)
		ids[i] = created.GetId()
	}

	firstPage, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:      common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Namespace:  ns.GetId(),
		Search:     &policy.Search{Term: searchToken},
		Pagination: &policy.PageRequest{Limit: 2},
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_NAME, Direction: policy.SortDirection_SORT_DIRECTION_ASC},
		},
	})
	s.Require().NoError(err)
	s.Require().Len(firstPage.GetAttributes(), 2)
	s.Equal(int32(3), firstPage.GetPagination().GetTotal())
	s.Equal(int32(2), firstPage.GetPagination().GetNextOffset())
	s.Equal(ids[0], firstPage.GetAttributes()[0].GetId())
	s.Equal(ids[1], firstPage.GetAttributes()[1].GetId())

	secondPage, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:      common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Namespace:  ns.GetId(),
		Search:     &policy.Search{Term: searchToken},
		Pagination: &policy.PageRequest{Limit: 2, Offset: 2},
		Sort: []*attributes.AttributesSort{
			{Field: attributes.SortAttributesType_SORT_ATTRIBUTES_TYPE_NAME, Direction: policy.SortDirection_SORT_DIRECTION_ASC},
		},
	})
	s.Require().NoError(err)
	s.Require().Len(secondPage.GetAttributes(), 1)
	s.Equal(int32(3), secondPage.GetPagination().GetTotal())
	s.Equal(int32(2), secondPage.GetPagination().GetCurrentOffset())
	s.Equal(int32(0), secondPage.GetPagination().GetNextOffset())
	s.Equal(ids[2], secondPage.GetAttributes()[0].GetId())
}

func (s *AttributesSuite) Test_ListAttributes_FqnsIncluded() {
	// create an attribute
	attr := &attributes.CreateAttributeRequest{
		Name:        "list_attribute_fqns_new_attr",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"value1", "value2", "value3"},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	r := &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
		Namespace: fixtureNamespaceID,
	}
	list, err := s.db.PolicyClient.ListAttributes(s.ctx, r)
	s.Require().NoError(err)
	s.NotNil(list)

	for _, a := range list.GetAttributes() {
		// attr fqn
		s.NotEmpty(a.GetFqn())
		s.Equal(fmt.Sprintf("https://%s/attr/%s", a.GetNamespace().GetName(), a.GetName()), a.GetFqn())

		// namespace fqn
		s.NotEmpty(a.GetNamespace().GetFqn())
		s.Equal("https://"+a.GetNamespace().GetName(), a.GetNamespace().GetFqn())

		// value fqns
		for _, v := range a.GetValues() {
			s.NotEmpty(v.GetFqn())
			s.Equal(fmt.Sprintf("https://%s/attr/%s/value/%s", a.GetNamespace().GetName(), a.GetName(), v.GetValue()), v.GetFqn())
		}
	}
}

func (s *AttributesSuite) Test_ListAttributes_IncludesAllowTraversal() {
	attrTrue := &attributes.CreateAttributeRequest{
		Name:           "test__list_attributes_allow_traversal_true",
		NamespaceId:    fixtureNamespaceID,
		Rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		AllowTraversal: &wrapperspb.BoolValue{Value: true},
	}
	attrFalse := &attributes.CreateAttributeRequest{
		Name:        "test__list_attributes_allow_traversal_false",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdTrue, err := s.db.PolicyClient.CreateAttribute(s.ctx, attrTrue)
	s.Require().NoError(err)
	createdFalse, err := s.db.PolicyClient.CreateAttribute(s.ctx, attrFalse)
	s.Require().NoError(err)

	listRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		Namespace: fixtureNamespaceID,
	})
	s.Require().NoError(err)
	s.NotNil(listRsp)

	var foundTrue, foundFalse *policy.Attribute
	for _, attr := range listRsp.GetAttributes() {
		switch attr.GetId() {
		case createdTrue.GetId():
			foundTrue = attr
		case createdFalse.GetId():
			foundFalse = attr
		}
	}

	s.Require().NotNil(foundTrue)
	s.Require().NotNil(foundFalse)
	s.Require().NotNil(foundTrue.GetAllowTraversal())
	s.True(foundTrue.GetAllowTraversal().GetValue())
	s.Require().NotNil(foundFalse.GetAllowTraversal())
	s.False(foundFalse.GetAllowTraversal().GetValue())
}

func (s *AttributesSuite) Test_ListAttributes_ByNamespaceIdOrName() {
	// get all unique namespace_ids
	namespaces := map[string]string{}
	attrFixtures := s.getAttributeFixtures()
	for _, f := range attrFixtures {
		namespaces[f.NamespaceID] = ""
	}
	r := &attributes.ListAttributesRequest{
		State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
	}

	// list attributes by namespace id
	for nsID := range namespaces {
		r.Namespace = nsID
		rsp, err := s.db.PolicyClient.ListAttributes(s.ctx, r)
		s.Require().NoError(err)
		s.NotNil(rsp)
		listed := rsp.GetAttributes()
		s.NotEmpty(listed)
		for _, l := range listed {
			s.Equal(nsID, l.GetNamespace().GetId())
		}
		namespaces[nsID] = listed[0].GetNamespace().GetName()
	}

	// list attributes by namespace name
	for _, nsName := range namespaces {
		r.Namespace = nsName
		rsp, err := s.db.PolicyClient.ListAttributes(s.ctx, r)
		s.Require().NoError(err)
		s.NotNil(rsp)
		listed := rsp.GetAttributes()
		s.NotEmpty(listed)
		for _, l := range listed {
			s.Equal(nsName, l.GetNamespace().GetName())
		}
	}

	// list attributes by namespace name with case insensitivity
	for _, nsName := range namespaces {
		r.Namespace = strings.ToUpper(nsName)
		rsp, err := s.db.PolicyClient.ListAttributes(s.ctx, r)
		s.Require().NoError(err)
		s.NotNil(rsp)
		listed := rsp.GetAttributes()
		s.NotEmpty(listed)
		for _, l := range listed {
			s.Equal(nsName, l.GetNamespace().GetName())
		}
	}
}

func (s *AttributesSuite) Test_ListAttributes_MultipleAttributes_Succeeds() {
	// Create two test namespaces
	createdNS := make([]*policy.Namespace, 2)
	ns1, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-list-ns1.com",
	})
	s.Require().NoError(err)
	s.NotNil(ns1)
	createdNS[0] = ns1

	ns2, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test-list-ns2.com",
	})
	s.Require().NoError(err)
	s.NotNil(ns2)
	createdNS[1] = ns2

	// Cleanup function
	defer func() {
		// Delete namespaces (this will cascade delete attributes)
		for _, ns := range createdNS {
			_, err := s.db.PolicyClient.UnsafeDeleteNamespace(s.ctx, ns, ns.GetFqn())
			s.Require().NoError(err)
		}
	}()

	// Create one attribute in each namespace
	attr1, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test_attr_1",
		NamespaceId: ns1.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"value1", "value2"},
	})
	s.Require().NoError(err)
	s.NotNil(attr1)

	attr2, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test_attr_2",
		NamespaceId: ns2.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		Values:      []string{"valueA", "valueB"},
	})
	s.Require().NoError(err)
	s.NotNil(attr2)

	// Test 1: List attributes from first namespace
	listReq := &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
		Namespace: ns1.GetId(),
	}
	listResp, err := s.db.PolicyClient.ListAttributes(s.ctx, listReq)
	s.Require().NoError(err)
	s.NotNil(listResp)

	listedAttrs := listResp.GetAttributes()
	s.Require().Len(listedAttrs, 1, "Should list one attribute from first namespace")
	s.Require().Equal(attr1.GetId(), listedAttrs[0].GetId())
	s.Require().Equal(ns1.GetId(), listedAttrs[0].GetNamespace().GetId())
	s.Require().NotEmpty(listedAttrs[0].GetFqn())
	s.Require().Equal(int32(1), listResp.GetPagination().GetTotal())
	s.Require().Equal(int32(0), listResp.GetPagination().GetNextOffset())
	s.Require().Equal(int32(0), listResp.GetPagination().GetCurrentOffset())

	// Test 2: List attributes from second namespace
	listReq.Namespace = ns2.GetId()
	listResp, err = s.db.PolicyClient.ListAttributes(s.ctx, listReq)
	s.Require().NoError(err)
	s.NotNil(listResp)

	listedAttrs = listResp.GetAttributes()
	s.Require().Len(listedAttrs, 1, "Should list one attribute from second namespace")
	s.Require().Equal(attr2.GetId(), listedAttrs[0].GetId())
	s.Require().Equal(ns2.GetId(), listedAttrs[0].GetNamespace().GetId())
	s.Require().NotEmpty(listedAttrs[0].GetFqn())
	s.Require().Equal(int32(1), listResp.GetPagination().GetTotal())
	s.Require().Equal(int32(0), listResp.GetPagination().GetNextOffset())
	s.Require().Equal(int32(0), listResp.GetPagination().GetCurrentOffset())
}

func (s *AttributesSuite) Test_UpdateAttribute() {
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

	attr := &attributes.CreateAttributeRequest{
		Name:        "test__update_attribute",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED,
		Metadata: &common.MetadataMutable{
			Labels: labels,
		},
	}
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(created)

	// update with no changes
	updatedWithoutChange, err := s.db.PolicyClient.UpdateAttribute(s.ctx, created.GetId(), &attributes.UpdateAttributeRequest{})
	s.Require().NoError(err)
	s.NotNil(updatedWithoutChange)
	s.Equal(created.GetId(), updatedWithoutChange.GetId())

	// update with metadata
	updatedWithChange, err := s.db.PolicyClient.UpdateAttribute(s.ctx, created.GetId(), &attributes.UpdateAttributeRequest{
		Metadata: &common.MetadataMutable{
			Labels: updateLabels,
		},
		MetadataUpdateBehavior: common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_EXTEND,
	})
	s.Require().NoError(err)
	s.NotNil(updatedWithChange)
	s.Equal(created.GetId(), updatedWithChange.GetId())

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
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

func (s *AttributesSuite) Test_UpdateAttribute_WithInvalidIdFails() {
	update := &attributes.UpdateAttributeRequest{
		// Metadata is required otherwise there will be no database request
		Metadata: &common.MetadataMutable{
			Labels: map[string]string{
				"origin": "Some info about origin",
			},
		},
		MetadataUpdateBehavior: common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_REPLACE,
	}
	resp, err := s.db.PolicyClient.UpdateAttribute(s.ctx, nonExistentAttrID, update)
	s.Require().Error(err)
	s.Nil(resp)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributesSuite) Test_UnsafeUpdateAttribute_WithRuleAndNameAndReordering() {
	originalName := "test__update_attribute_with_rule_and_name_and_reordering"
	newName := "updated_hello"
	namespaceID := s.f.GetNamespaceKey("example.org").ID
	values := []string{"abc", "def", "xyz", "testing"}
	attr := &attributes.CreateAttributeRequest{
		Name:        originalName,
		NamespaceId: namespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      values,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	nsName := got.GetNamespace().GetName()
	updatedVals := []string{"def", "abc", "testing", "xyz"}
	updatedValIDs := make([]string, len(values))
	for i, v := range got.GetValues() {
		idx := slices.Index(updatedVals, v.GetValue())
		updatedValIDs[i] = got.GetValues()[idx].GetId()
	}

	// name, rule, order updates respected
	updated, err := s.db.PolicyClient.UnsafeUpdateAttribute(s.ctx, &unsafe.UnsafeUpdateAttributeRequest{
		Id:          createdAttr.GetId(),
		Name:        newName,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		ValuesOrder: updatedValIDs,
	})
	s.Require().NoError(err)
	s.NotNil(updated)
	s.Equal(newName, updated.GetName())
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, updated.GetRule())

	// name, rule, order updates respected and fqn is updated
	updated, err = s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(updated)
	s.Equal(newName, updated.GetName())
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, updated.GetRule())
	s.Equal(fmt.Sprintf("https://%s/attr/%s", nsName, updated.GetName()), updated.GetFqn())
	s.Len(updated.GetValues(), len(values))

	// values reflect new updated name and requested update order
	for i, v := range updated.GetValues() {
		s.Equal(updatedVals[i], v.GetValue())
		fqn := fmt.Sprintf("https://%s/attr/%s/value/%s", nsName, newName, v.GetValue())

		val, err := s.db.PolicyClient.GetAttributesByValueFqns(s.ctx, &attributes.GetAttributeValuesByFqnsRequest{
			Fqns: []string{fqn},
		})
		s.Require().NoError(err)
		s.NotNil(val)
		s.Len(val, 1)
		s.Equal(v.GetId(), val[fqn].GetValue().GetId())
	}
}

func (s *AttributesSuite) Test_UnsafeUpdateAttribute_WithRule() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__update_attribute_with_rule",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF, got.GetRule())

	updated, err := s.db.PolicyClient.UnsafeUpdateAttribute(s.ctx, &unsafe.UnsafeUpdateAttributeRequest{
		Id:   createdAttr.GetId(),
		Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
	})
	s.Require().NoError(err)
	s.NotNil(updated)
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, updated.GetRule())

	updated, err = s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(updated)
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, updated.GetRule())
}

func (s *AttributesSuite) Test_UnsafeUpdateAttribute_WithAllowTraversal() {
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__unsafe_update_attribute_allow_traversal",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
	}
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(created)
	s.Require().NotNil(created.GetAllowTraversal())
	s.False(created.GetAllowTraversal().GetValue())

	updated, err := s.db.PolicyClient.UnsafeUpdateAttribute(s.ctx, &unsafe.UnsafeUpdateAttributeRequest{
		Id:             created.GetId(),
		AllowTraversal: &wrapperspb.BoolValue{Value: true},
	})
	s.Require().NoError(err)
	s.NotNil(updated)
	s.Require().NotNil(updated.GetAllowTraversal())
	s.True(updated.GetAllowTraversal().GetValue())

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Require().NotNil(got.GetAllowTraversal())
	s.True(got.GetAllowTraversal().GetValue())
}

func (s *AttributesSuite) Test_UnsafeUpdateAttribute_WithNewName() {
	originalName := "test__update_attribute_with_new_name"
	newName := originalName + "updated"
	attr := &attributes.CreateAttributeRequest{
		Name:        originalName,
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"abc", "def"},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(got)

	originalFqn := got.GetFqn()
	s.NotEmpty(originalFqn)

	// update with a new name
	updated, err := s.db.PolicyClient.UnsafeUpdateAttribute(s.ctx, &unsafe.UnsafeUpdateAttributeRequest{
		Id:   createdAttr.GetId(),
		Name: newName,
	})
	s.Require().NoError(err)
	s.NotNil(updated)
	s.Equal(newName, updated.GetName())
	s.NotEqual(originalFqn, updated.GetFqn())

	updated, err = s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(updated)

	// ensure the fqn has changed
	s.Equal(fmt.Sprintf("https://%s/attr/%s", got.GetNamespace().GetName(), updated.GetName()), updated.GetFqn())

	// ensure the name change is reflected
	s.Equal(newName, updated.GetName())

	// ensure everything else is unchanged
	s.Equal(got.GetRule(), updated.GetRule())
	s.Len(updated.GetValues(), 2)
	s.True(updated.GetActive().GetValue())

	// values are able to be looked up by fqn with new updated name
	fqns := []string{
		fmt.Sprintf("https://%s/attr/%s/value/%s", got.GetNamespace().GetName(), updated.GetName(), updated.GetValues()[0].GetValue()),
		fmt.Sprintf("https://%s/attr/%s/value/%s", got.GetNamespace().GetName(), updated.GetName(), updated.GetValues()[1].GetValue()),
	}
	req := &attributes.GetAttributeValuesByFqnsRequest{
		Fqns: fqns,
	}
	retrieved, err := s.db.PolicyClient.GetAttributesByValueFqns(s.ctx, req)
	s.Require().NoError(err)
	s.NotNil(retrieved)
	s.Len(retrieved, 2)

	val, err := s.db.PolicyClient.GetAttributeValue(s.ctx, updated.GetValues()[0].GetId())
	s.Require().NoError(err)
	s.NotNil(val)
	s.Equal(fqns[0], val.GetFqn())
	s.Contains(val.GetFqn(), updated.GetName())

	val, err = s.db.PolicyClient.GetAttributeValue(s.ctx, updated.GetValues()[1].GetId())
	s.Require().NoError(err)
	s.NotNil(val)
	s.Equal(fqns[1], val.GetFqn())
	s.Contains(val.GetFqn(), updated.GetName())
}

func (s *AttributesSuite) Test_GetKeyMappingsByFqns() {
	keyByFixture := func(name string) *policy.KasKey {
		f := s.f.GetKasRegistryServerKeys(name)
		k, err := s.db.PolicyClient.GetKey(s.ctx, &kasregistry.GetKeyRequest_Id{Id: f.ID})
		s.Require().NoError(err)
		return k
	}
	keysByFqn := func(fqns ...string) map[string]*attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping {
		m, err := s.db.PolicyClient.GetKeyMappingsByFqns(s.ctx, &attributes.GetKeyMappingsByFqnsRequest{Fqns: fqns})
		s.Require().NoError(err)
		return m
	}
	assertSingleKey := func(m *attributes.GetKeyMappingsByFqnsResponse_AttributeKeyMapping, expectedRule policy.AttributeRuleTypeEnum, expected *policy.KasKey) {
		s.Require().NotNil(m)
		s.Equal(expectedRule, m.GetRule())
		s.Require().Len(m.GetKeys(), 1)
		validateSimpleKasKey(&s.Suite, expected, m.GetKeys()[0])
	}

	s.Run("rule returned and keys empty when none assigned", func() {
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        "test__keymap_none",
			NamespaceId: fixtureNamespaceID,
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			Values:      []string{"alpha", "beta"},
		})
		s.Require().NoError(err)
		got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
		s.Require().NoError(err)
		fqnAlpha, fqnBeta := got.GetValues()[0].GetFqn(), got.GetValues()[1].GetFqn()

		mappings := keysByFqn(fqnAlpha, fqnBeta)
		s.Len(mappings, 2)
		for _, fqn := range []string{fqnAlpha, fqnBeta} {
			m, ok := mappings[fqn]
			s.Require().True(ok)
			s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, m.GetRule())
			s.Empty(m.GetKeys())
		}
	})

	s.Run("definition-level key inherited by value with no key", func() {
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        "test__keymap_def",
			NamespaceId: fixtureNamespaceID,
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			Values:      []string{"alpha"},
		})
		s.Require().NoError(err)
		got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
		s.Require().NoError(err)
		fqnAlpha := got.GetValues()[0].GetFqn()

		key1 := keyByFixture("kas_key_1")
		_, err = s.db.PolicyClient.AssignPublicKeyToAttribute(s.ctx, &attributes.AttributeKey{
			AttributeId: created.GetId(),
			KeyId:       key1.GetKey().GetId(),
		})
		s.Require().NoError(err)

		mappings := keysByFqn(fqnAlpha)
		s.Require().Len(mappings, 1)
		assertSingleKey(mappings[fqnAlpha], policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, key1)
	})

	s.Run("value-level keys: multiple values resolve to their own keys", func() {
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        "test__keymap_values",
			NamespaceId: fixtureNamespaceID,
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			Values:      []string{"alpha", "beta"},
		})
		s.Require().NoError(err)
		got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
		s.Require().NoError(err)
		v1, v2 := got.GetValues()[0], got.GetValues()[1]

		key1, key2 := keyByFixture("kas_key_1"), keyByFixture("kas_key_2")
		_, err = s.db.PolicyClient.AssignPublicKeyToValue(s.ctx, &attributes.ValueKey{ValueId: v1.GetId(), KeyId: key1.GetKey().GetId()})
		s.Require().NoError(err)
		_, err = s.db.PolicyClient.AssignPublicKeyToValue(s.ctx, &attributes.ValueKey{ValueId: v2.GetId(), KeyId: key2.GetKey().GetId()})
		s.Require().NoError(err)

		mappings := keysByFqn(v1.GetFqn(), v2.GetFqn())
		s.Require().Len(mappings, 2)
		assertSingleKey(mappings[v1.GetFqn()], policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, key1)
		assertSingleKey(mappings[v2.GetFqn()], policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, key2)
	})

	s.Run("namespace-level key inherited when no value or definition key", func() {
		ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: "keymap-ns.example"})
		s.Require().NoError(err)
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        "test__keymap_ns",
			NamespaceId: ns.GetId(),
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			Values:      []string{"gamma"},
		})
		s.Require().NoError(err)
		got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
		s.Require().NoError(err)
		fqnGamma := got.GetValues()[0].GetFqn()

		key1 := keyByFixture("kas_key_1")
		_, err = s.db.PolicyClient.AssignPublicKeyToNamespace(s.ctx, &namespaces.NamespaceKey{NamespaceId: ns.GetId(), KeyId: key1.GetKey().GetId()})
		s.Require().NoError(err)

		mappings := keysByFqn(fqnGamma)
		s.Require().Len(mappings, 1)
		assertSingleKey(mappings[fqnGamma], policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, key1)
	})

	s.Run("legacy grants are not resolved to keys (client resolves grants)", func() {
		// value1 is configured only with legacy KeyAccessServer grants (no key
		// mappings). This API returns mapped keys only, so the key set is empty and
		// the client granter resolves the grants via GetAttributeValuesByFqns. The
		// rule is still populated.
		fqn := "https://example.com/attr/attr1/value/value1"
		mappings := keysByFqn(fqn)
		s.Require().Len(mappings, 1)
		m := mappings[fqn]
		s.Require().NotNil(m)
		s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, m.GetRule())
		s.Empty(m.GetKeys())
	})

	s.Run("missing value resolves at definition level with allow_traversal", func() {
		// allow_traversal lets a not-yet-created value fall back to its definition, so
		// GetKeyMappingsByFqns resolves the definition's key for that value and
		// front-loaded TDF creation still gets a key set.
		ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: "keymap-traversal.example"})
		s.Require().NoError(err)
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:           "test__keymap_traversal",
			NamespaceId:    ns.GetId(),
			Rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			Values:         []string{"alpha"},
			AllowTraversal: &wrapperspb.BoolValue{Value: true},
		})
		s.Require().NoError(err)

		key1 := keyByFixture("kas_key_1")
		_, err = s.db.PolicyClient.AssignPublicKeyToAttribute(s.ctx, &attributes.AttributeKey{
			AttributeId: created.GetId(),
			KeyId:       key1.GetKey().GetId(),
		})
		s.Require().NoError(err)

		missingFqn := fqnBuilder(ns.GetName(), created.GetName(), "missing_value")
		mappings := keysByFqn(missingFqn)
		s.Require().Len(mappings, 1)
		assertSingleKey(mappings[missingFqn], policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, key1)
	})

	s.Run("errors when a requested fqn does not exist", func() {
		_, err := s.db.PolicyClient.GetKeyMappingsByFqns(s.ctx, &attributes.GetKeyMappingsByFqnsRequest{
			Fqns: []string{"https://keymap-dne.example/attr/nope/value/nope"},
		})
		s.Require().Error(err)
		s.Require().ErrorIs(err, db.ErrNotFound)
	})
}

func (s *AttributesSuite) Test_GetEntitleableAttributesByFqns() {
	value1 := s.f.GetAttributeValueKey("example.com/attr/attr1/value/value1")
	value2 := s.f.GetAttributeValueKey("example.com/attr/attr1/value/value2")
	defFqn := "https://example.com/attr/attr1"
	fqn1 := "https://example.com/attr/attr1/value/value1"
	fqn2 := "https://example.com/attr/attr1/value/value2"

	resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{
		Fqns: []string{fqn1, fqn2},
	})
	s.Require().NoError(err)

	// The definition is returned once (deduped) even though two of its values were
	// requested. attr1 is ANY_OF, so its values list is empty (only hierarchy
	// definitions carry their values).
	s.Len(resp.GetDefinitions(), 1)
	def := resp.GetDefinitions()[defFqn]
	s.Require().NotNil(def)
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, def.GetRule())
	s.Empty(def.GetValues())

	// The definition carries its namespace identity (id, name, fqn) only; grants,
	// keys, and metadata are not populated.
	s.NotEmpty(def.GetNamespace().GetId())
	s.Equal("https://example.com", def.GetNamespace().GetFqn())
	s.Equal("example.com", def.GetNamespace().GetName())
	s.Empty(def.GetNamespace().GetGrants())
	s.Empty(def.GetNamespace().GetKasKeys())

	// Per-requested-value entries reference the definition and carry subject
	// mappings grouped by value FQN. Every returned mapping must belong to the
	// requested value (verifies grouping by FQN).
	s.Len(resp.GetFqnEntitleableAttributes(), 2)
	assertValueEntry := func(fqn, valueID string, minSMs int) {
		e := resp.GetFqnEntitleableAttributes()[fqn]
		s.Require().NotNil(e)
		s.Equal(defFqn, e.GetDefinitionFqn())
		s.Equal(fqn, e.GetValue().GetFqn())
		s.Equal(valueID, e.GetValue().GetValueId())
		s.GreaterOrEqual(len(e.GetValue().GetSubjectMappings()), minSMs)
		for _, sm := range e.GetValue().GetSubjectMappings() {
			s.Equal(fqn, sm.GetAttributeValue().GetFqn())
			s.NotEmpty(sm.GetId())
			s.NotNil(sm.GetSubjectConditionSet())
		}
	}
	// value1 has multiple value-level subject mappings in the fixtures; value2 has one.
	assertValueEntry(fqn1, value1.ID, 3)
	assertValueEntry(fqn2, value2.ID, 1)
}

func (s *AttributesSuite) Test_GetEntitleableAttributesByFqns_ActiveValuesAndNormalization() {
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name: "test__entitleable_active_values", NamespaceId: fixtureNamespaceID,
		Rule:   policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Values: []string{"high", "mid", "low"}, AllowTraversal: wrapperspb.Bool(true),
	})
	s.Require().NoError(err)
	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	_, err = s.db.PolicyClient.DeactivateAttributeValue(s.ctx, got.GetValues()[1].GetId())
	s.Require().NoError(err)
	high, mid, low := got.GetValues()[0].GetFqn(), got.GetValues()[1].GetFqn(), got.GetValues()[2].GetFqn()
	resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{
		Fqns: []string{strings.ToUpper(low), low},
	})
	s.Require().NoError(err)
	s.Len(resp.GetFqnEntitleableAttributes(), 1)
	values := resp.GetDefinitions()[got.GetFqn()].GetValues()
	s.Require().Len(values, 2)
	s.Equal(high, values[0].GetFqn())
	s.Equal(low, values[1].GetFqn())
	// Traversal must not turn an explicitly inactive value into an unknown value.
	resp, err = s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{Fqns: []string{low, mid}})
	s.Require().NoError(err)
	s.Require().Len(resp.GetFqnEntitleableAttributes(), 2)
	inactive := resp.GetFqnEntitleableAttributes()[mid].GetValue()
	s.Require().NotNil(inactive.GetActive())
	s.False(inactive.GetActive().GetValue())
	_, err = s.db.PolicyClient.DeactivateAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	resp, err = s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{Fqns: []string{low}})
	s.Require().NoError(err)
	s.Empty(resp.GetFqnEntitleableAttributes())
}

func (s *AttributesSuite) Test_GetEntitleableAttributesByFqns_ValueStates() {
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: "entitleable-value-states.example"})
	s.Require().NoError(err)
	for _, rule := range []policy.AttributeRuleTypeEnum{
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
	} {
		s.Run(rule.String(), func() {
			created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
				Name: strings.ToLower(rule.String()), NamespaceId: ns.GetId(), Rule: rule,
				Values: []string{"high", "mid", "low"},
			})
			s.Require().NoError(err)
			got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
			s.Require().NoError(err)
			high, mid, low := got.GetValues()[0], got.GetValues()[1], got.GetValues()[2]
			_, err = s.db.PolicyClient.DeactivateAttributeValue(s.ctx, mid.GetId())
			s.Require().NoError(err)
			missing := got.GetFqn() + "/value/new"
			unknown := "https://entitleable-value-states.example/attr/unknown/value/new"
			request := &attributes.GetEntitleableAttributesByFqnsRequest{
				Fqns: []string{high.GetFqn(), mid.GetFqn(), missing, unknown},
			}
			resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, request)
			s.Require().NoError(err)
			s.Len(resp.GetDefinitions(), 1)
			s.Len(resp.GetFqnEntitleableAttributes(), 3)
			s.NotContains(resp.GetFqnEntitleableAttributes(), unknown)
			active := resp.GetFqnEntitleableAttributes()[high.GetFqn()].GetValue()
			s.Equal(high.GetId(), active.GetValueId())
			s.True(active.GetActive().GetValue())
			inactive := resp.GetFqnEntitleableAttributes()[mid.GetFqn()].GetValue()
			s.Equal(mid.GetId(), inactive.GetValueId())
			s.Require().NotNil(inactive.GetActive())
			s.False(inactive.GetActive().GetValue())
			missingValue := resp.GetFqnEntitleableAttributes()[missing]
			s.Require().NotNil(missingValue)
			s.Equal(got.GetFqn(), missingValue.GetDefinitionFqn())
			s.Empty(missingValue.GetValue().GetValueId())
			s.Nil(missingValue.GetValue().GetActive())
			s.Empty(missingValue.GetValue().GetSubjectMappings())
			if rule == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
				values := resp.GetDefinitions()[got.GetFqn()].GetValues()
				s.Require().Len(values, 2)
				s.Equal(high.GetFqn(), values[0].GetFqn())
				s.Equal(low.GetFqn(), values[1].GetFqn())
			}
			_, err = s.db.PolicyClient.DeactivateAttribute(s.ctx, got.GetId())
			s.Require().NoError(err)
			resp, err = s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, request)
			s.Require().NoError(err)
			s.Empty(resp.GetDefinitions())
			s.Empty(resp.GetFqnEntitleableAttributes())
		})
	}
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name: "inactive_namespace", NamespaceId: ns.GetId(), Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
	})
	s.Require().NoError(err)
	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	_, err = s.db.PolicyClient.DeactivateNamespace(s.ctx, ns.GetId())
	s.Require().NoError(err)
	resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{
		Fqns: []string{got.GetFqn() + "/value/new"},
	})
	s.Require().NoError(err)
	s.Empty(resp.GetDefinitions())
	s.Empty(resp.GetFqnEntitleableAttributes())
}

func (s *AttributesSuite) Test_GetEntitleableAttributesByFqns_EmptyAndMixedMissing() {
	resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{})
	s.Require().NoError(err)
	s.Empty(resp.GetDefinitions())
	s.Empty(resp.GetFqnEntitleableAttributes())
	resp, err = s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{
		Fqns: []string{"https://example.com/attr/attr1/value/value1", "https://entitleable-dne.example/attr/nope/value/nope"},
	})
	s.Require().NoError(err)
	s.Require().Len(resp.GetFqnEntitleableAttributes(), 1)
	s.Contains(resp.GetFqnEntitleableAttributes(), "https://example.com/attr/attr1/value/value1")
}

func (s *AttributesSuite) Test_GetEntitleableAttributesByFqns_MissingValueRegardlessOfTraversal() {
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: "entitleable-traversal.example"})
	s.Require().NoError(err)
	for _, tc := range []struct {
		name           string
		allowTraversal bool
	}{
		{name: "enabled", allowTraversal: true},
		{name: "disabled", allowTraversal: false},
	} {
		s.Run(tc.name, func() {
			created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
				Name:           "test__entitleable_traversal_" + tc.name,
				NamespaceId:    ns.GetId(),
				Rule:           policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
				Values:         []string{"alpha"},
				AllowTraversal: wrapperspb.Bool(tc.allowTraversal),
			})
			s.Require().NoError(err)

			missingFqn := fqnBuilder(ns.GetName(), created.GetName(), "missing_value")
			resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{
				Fqns: []string{missingFqn},
			})
			s.Require().NoError(err)

			got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
			s.Require().NoError(err)
			defFqn := got.GetFqn()
			def := resp.GetDefinitions()[defFqn]
			s.Require().NotNil(def)
			s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF, def.GetRule())
			s.Equal(ns.GetId(), def.GetNamespace().GetId())
			s.Equal(got.GetNamespace().GetFqn(), def.GetNamespace().GetFqn())

			// Both traversal settings return definition context without a persisted value.
			e := resp.GetFqnEntitleableAttributes()[missingFqn]
			s.Require().NotNil(e)
			s.Equal(defFqn, e.GetDefinitionFqn())
			s.Equal(missingFqn, e.GetValue().GetFqn())
			s.Empty(e.GetValue().GetValueId())
			s.Empty(e.GetValue().GetSubjectMappings())
		})
	}
}

func (s *AttributesSuite) Test_GetEntitleableAttributesByFqns_Hierarchy() {
	// A hierarchy definition's full ordered values (with subject mappings) are
	// returned once, even when only one value is requested.
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test__entitleable_hierarchy",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Values:      []string{"high", "mid", "low"},
	})
	s.Require().NoError(err)

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.Require().Len(got.GetValues(), 3)
	defFqn := got.GetFqn()
	highFqn := got.GetValues()[0].GetFqn()
	midFqn := got.GetValues()[1].GetFqn()
	lowFqn := got.GetValues()[2].GetFqn()

	// A subject mapping on the middle value, to confirm hierarchy values carry SMs.
	_, err = s.db.PolicyClient.CreateSubjectMapping(s.ctx, &subjectmapping.CreateSubjectMappingRequest{
		AttributeValueId: got.GetValues()[1].GetId(),
		Actions:          []*policy.Action{s.f.GetStandardAction(policydb.ActionRead.String())},
		NewSubjectConditionSet: &subjectmapping.SubjectConditionSetCreate{
			SubjectSets: []*policy.SubjectSet{{
				ConditionGroups: []*policy.ConditionGroup{{
					BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
					Conditions: []*policy.Condition{{
						SubjectExternalSelectorValue: ".clearance",
						Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
						SubjectExternalValues:        []string{"mid"},
					}},
				}},
			}},
		},
	})
	s.Require().NoError(err)

	// Request only the lowest value; the response must still carry the whole
	// definition's ordered values plus the mid value's subject mapping.
	resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{
		Fqns: []string{lowFqn},
	})
	s.Require().NoError(err)

	// Only the requested value is in the per-FQN map; the hierarchy siblings come
	// back via the definition's values, not as extra entitleable attributes.
	s.Len(resp.GetFqnEntitleableAttributes(), 1)
	_, hasHigh := resp.GetFqnEntitleableAttributes()[highFqn]
	_, hasMid := resp.GetFqnEntitleableAttributes()[midFqn]
	s.False(hasHigh)
	s.False(hasMid)

	def := resp.GetDefinitions()[defFqn]
	s.Require().NotNil(def)
	s.Equal(policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, def.GetRule())
	s.Require().Len(def.GetValues(), 3)
	// Ordered high -> mid -> low (definition values_order).
	s.Equal(highFqn, def.GetValues()[0].GetFqn())
	s.Equal(midFqn, def.GetValues()[1].GetFqn())
	s.Equal(lowFqn, def.GetValues()[2].GetFqn())
	// The mid value carries the subject mapping; siblings have none.
	s.Len(def.GetValues()[1].GetSubjectMappings(), 1)
	s.Empty(def.GetValues()[0].GetSubjectMappings())
	s.Empty(def.GetValues()[2].GetSubjectMappings())

	e := resp.GetFqnEntitleableAttributes()[lowFqn]
	s.Require().NotNil(e)
	s.Equal(defFqn, e.GetDefinitionFqn())
	s.Equal(lowFqn, e.GetValue().GetFqn())
	// The requested low value carries no subject mappings (the only mapping is on
	// the mid value); confirms the per-value entry does not inherit sibling mappings.
	s.Empty(e.GetValue().GetSubjectMappings())
}

func (s *AttributesSuite) Test_GetEntitleableAttributesByFqns_SubjectMappingNamespace() {
	// The entitleable subject mappings must carry the subject mapping's own
	// namespace, which the PDP's strict namespaced-entitlements filter relies on.
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test__entitleable_sm_namespace",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
		Values:      []string{"v1"},
	})
	s.Require().NoError(err)
	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	val := got.GetValues()[0]

	_, err = s.db.PolicyClient.CreateSubjectMapping(s.ctx, &subjectmapping.CreateSubjectMappingRequest{
		AttributeValueId: val.GetId(),
		NamespaceId:      fixtureNamespaceID,
		// A namespaced subject mapping requires an action in the same namespace; use
		// a custom action (the standard actions are unnamespaced).
		Actions: []*policy.Action{{Name: "entitleable_ns_read"}},
		NewSubjectConditionSet: &subjectmapping.SubjectConditionSetCreate{
			SubjectSets: []*policy.SubjectSet{{
				ConditionGroups: []*policy.ConditionGroup{{
					BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
					Conditions: []*policy.Condition{{
						SubjectExternalSelectorValue: ".clearance",
						Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
						SubjectExternalValues:        []string{"secret"},
					}},
				}},
			}},
		},
	})
	s.Require().NoError(err)

	resp, err := s.db.PolicyClient.GetEntitleableAttributesByFqns(s.ctx, &attributes.GetEntitleableAttributesByFqnsRequest{
		Fqns: []string{val.GetFqn()},
	})
	s.Require().NoError(err)
	e := resp.GetFqnEntitleableAttributes()[val.GetFqn()]
	s.Require().NotNil(e)
	sms := e.GetValue().GetSubjectMappings()
	s.Require().Len(sms, 1)
	s.Require().NotNil(sms[0].GetNamespace())
	s.Equal(fixtureNamespaceID, sms[0].GetNamespace().GetId())
}

func (s *AttributesSuite) Test_UnsafeUpdateAttribute_NormalizesCasing() {
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "BANANA_PUDDING",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"fig", "jam"},
	})
	s.Require().NoError(err)
	s.NotNil(created)

	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal("banana_pudding", got.GetName())
	s.Contains(got.GetFqn(), "banana_pudding")

	updated, err := s.db.PolicyClient.UnsafeUpdateAttribute(s.ctx, &unsafe.UnsafeUpdateAttributeRequest{
		Id:   created.GetId(),
		Name: "STRAWBERRY_SHORTCAKE",
	})
	s.Require().NoError(err)
	s.NotNil(updated)
	s.Equal("strawberry_shortcake", updated.GetName())

	got, err = s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Equal("strawberry_shortcake", got.GetName())
	s.Contains(got.GetFqn(), "strawberry_shortcake")
}

func (s *AttributesSuite) Test_UnsafeUpdateAttribute_ReplaceValuesOrder() {
	toCreate := &attributes.CreateAttributeRequest{
		Name:        "test__unsafe_update_attribute_replace_values_order",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
		Values:      []string{"first", "second", "third"},
	}
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, toCreate)
	s.Require().NoError(err)
	s.NotNil(created)
	s.Len(created.GetValues(), 3)

	// reverse values order
	reversed := make([]string, len(created.GetValues()))
	for i, v := range created.GetValues() {
		reversed[len(created.GetValues())-i-1] = v.GetId()
	}
	updated, err := s.db.PolicyClient.UnsafeUpdateAttribute(s.ctx, &unsafe.UnsafeUpdateAttributeRequest{
		Id:          created.GetId(),
		ValuesOrder: reversed,
	})
	s.Require().NoError(err)
	s.NotNil(updated)

	// get attribute and ensure the order of the values is preserved and successfully reversed
	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)
	s.NotNil(got)
	s.Len(got.GetValues(), 3)
	for i, v := range got.GetValues() {
		s.Equal(reversed[i], v.GetId())
	}
}

func (s *AttributesSuite) Test_UnsafeDeleteAttribute() {
	name := "test__delete_attribute"
	attr := &attributes.CreateAttributeRequest{
		Name:        name,
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED,
		Values:      []string{"value1", "value2", "value3"},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	got, _ := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())

	deleted, err := s.db.PolicyClient.UnsafeDeleteAttribute(s.ctx, got, got.GetFqn())
	s.Require().NoError(err)
	s.NotNil(deleted)

	// attribute should not exist anymore
	resp, err := s.db.PolicyClient.GetAttribute(s.ctx, createdAttr.GetId())
	s.Require().Error(err)
	s.Nil(resp)

	// values should not exist anymore (cascade delete)
	for _, v := range createdAttr.GetValues() {
		resp, err := s.db.PolicyClient.GetAttributeValue(s.ctx, v.GetId())
		s.Require().Error(err)
		s.Nil(resp)
	}

	// namespace should still exist unaffected
	ns, err := s.db.PolicyClient.GetNamespace(s.ctx, fixtureNamespaceID)
	s.Require().NoError(err)
	s.NotNil(ns)
	s.NotEmpty(ns.GetId())

	// attribute should not be listed anymore
	rsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
		State:     common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
		Namespace: fixtureNamespaceID,
	})
	s.Require().NoError(err)
	s.NotNil(rsp)
	listed := rsp.GetAttributes()
	for _, l := range listed {
		s.NotEqual(createdAttr.GetId(), l.GetId())
	}

	// attr fqn should not be found
	fqn := fmt.Sprintf("https://%s/attr/%s", ns.GetName(), name)
	resp, err = s.db.PolicyClient.GetAttributeByFqn(s.ctx, fqn)
	s.Require().Error(err)
	s.Nil(resp)
	s.Require().ErrorIs(err, db.ErrNotFound)

	// value fqns should be deleted and not found
	for _, v := range got.GetValues() {
		fqns := []string{fmt.Sprintf("https://%s/attr/%s/value/%s", ns.GetName(), name, v.GetValue())}
		req := &attributes.GetAttributeValuesByFqnsRequest{
			Fqns: fqns,
		}
		retrieved, err := s.db.PolicyClient.GetAttributesByValueFqns(s.ctx, req)
		s.Require().Error(err)
		s.Nil(retrieved)
		s.Require().ErrorIs(err, db.ErrNotFound)
	}

	// should be able to create attribute of same name as deleted
	createdAttr, err = s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)
}

// The FQN confirmation names the same attribute in any casing; a different FQN
// is still rejected (Test_UnsafeDeleteAttribute_WithBadFqnFails).
func (s *AttributesSuite) Test_UnsafeDeleteAttribute_UpperCaseFqn_Succeeds() {
	created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test__unsafe_delete_attribute_case",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	s.Require().NoError(err)
	got, err := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.Require().NoError(err)

	deleted, err := s.db.PolicyClient.UnsafeDeleteAttribute(s.ctx, got, strings.ToUpper(got.GetFqn()))
	s.Require().NoError(err)
	s.Equal(created.GetId(), deleted.GetId())
}

func (s *AttributesSuite) Test_UnsafeDeleteAttribute_WithBadFqnFails() {
	created, _ := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
		Name:        "test__delete_attribute_with_bad_fqn",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	})
	got, _ := s.db.PolicyClient.GetAttribute(s.ctx, created.GetId())
	s.NotNil(got)
	s.NotEmpty(got.GetFqn())

	deleted, err := s.db.PolicyClient.UnsafeDeleteAttribute(s.ctx, got, "bad_fqn")
	s.Require().Error(err)
	s.Nil(deleted)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributesSuite) Test_DeactivateAttribute_WithInvalidIdFails() {
	deactivated, err := s.db.PolicyClient.DeactivateAttribute(s.ctx, nonExistentAttrID)
	s.Require().Error(err)
	s.Nil(deactivated)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

// reusable setup for creating a namespace -> attr -> value and then deactivating the attribute (cascades to value)
func setupCascadeDeactivateAttribute(s *AttributesSuite) (string, string, string) {
	// create a namespace
	n, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{
		Name: "test__cascading-deactivate-ns",
	})
	s.Require().NoError(err)
	s.NotEmpty(n.GetId())

	// add an attribute under that namespaces
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__cascading-deactivate-attr",
		NamespaceId: n.GetId(),
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	// add a value under that attribute
	val := &attributes.CreateAttributeValueRequest{
		Value: "test__cascading-deactivate-attr-value",
	}
	createdVal, err := s.db.PolicyClient.CreateAttributeValue(s.ctx, createdAttr.GetId(), val)
	s.Require().NoError(err)
	s.NotNil(createdVal)

	// deactivate the attribute
	deactivatedAttr, err := s.db.PolicyClient.DeactivateAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(deactivatedAttr)

	return n.GetId(), createdAttr.GetId(), createdVal.GetId()
}

func (s *AttributesSuite) Test_DeactivateAttribute_Cascades_List() {
	type test struct {
		name     string
		testFunc func(state common.ActiveStateEnum) bool
		state    common.ActiveStateEnum
		isFound  bool
	}

	listNamespaces := func(state common.ActiveStateEnum) bool {
		nsListRsp, err := s.db.PolicyClient.ListNamespaces(s.ctx, &namespaces.ListNamespacesRequest{
			State: state,
		})
		s.Require().NoError(err)
		s.NotNil(nsListRsp)
		listed := nsListRsp.GetNamespaces()
		for _, ns := range listed {
			if stillActiveNsID == ns.GetId() {
				return true
			}
		}
		return false
	}

	listAttributes := func(state common.ActiveStateEnum) bool {
		listAttrsRsp, err := s.db.PolicyClient.ListAttributes(s.ctx, &attributes.ListAttributesRequest{
			State: state,
		})
		s.Require().NoError(err)
		s.NotNil(listAttrsRsp)
		listed := listAttrsRsp.GetAttributes()
		for _, a := range listed {
			if deactivatedAttrID == a.GetId() {
				return true
			}
		}
		return false
	}

	listValues := func(state common.ActiveStateEnum) bool {
		gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, deactivatedAttrID)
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
			name:     "attribute is found when filtering for INACTIVE state",
			testFunc: listAttributes,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_INACTIVE,
			isFound:  true,
		},
		{
			name:     "attribute is found when filtering for ANY state",
			testFunc: listAttributes,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ANY,
			isFound:  true,
		},
		{
			name:     "attribute is NOT found when filtering for ACTIVE state",
			testFunc: listAttributes,
			state:    common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
			isFound:  false,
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

func (s *AttributesSuite) Test_DeactivateAttribute_Cascades_ToValues_Get() {
	// ensure the namespace has state active still (not bubbled up)
	gotNs, err := s.db.PolicyClient.GetNamespace(s.ctx, stillActiveNsID)
	s.Require().NoError(err)
	s.NotNil(gotNs)
	s.True(gotNs.GetActive().GetValue())

	// ensure the attribute has state inactive
	gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, deactivatedAttrID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.False(gotAttr.GetActive().GetValue())

	// ensure the value has state inactive
	gotVal, err := s.db.PolicyClient.GetAttributeValue(s.ctx, deactivatedAttrValueID)
	s.Require().NoError(err)
	s.NotNil(gotVal)
	s.False(gotVal.GetActive().GetValue())
}

func (s *AttributesSuite) Test_UnsafeReactivateAttribute() {
	// create an attribute
	attr := &attributes.CreateAttributeRequest{
		Name:        "test__unsafe_reactivate_attribute",
		NamespaceId: fixtureNamespaceID,
		Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		Values:      []string{"aa", "bb", "cc"},
	}
	createdAttr, err := s.db.PolicyClient.CreateAttribute(s.ctx, attr)
	s.Require().NoError(err)
	s.NotNil(createdAttr)

	// deactivate the attribute
	deactivatedAttr, err := s.db.PolicyClient.DeactivateAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(deactivatedAttr)
	s.False(deactivatedAttr.GetActive().GetValue())

	// reactivate the attribute
	reactivatedAttr, err := s.db.PolicyClient.UnsafeReactivateAttribute(s.ctx, createdAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(reactivatedAttr)

	// found to be active
	activated, err := s.db.PolicyClient.GetAttribute(s.ctx, reactivatedAttr.GetId())
	s.Require().NoError(err)
	s.NotNil(activated)
	s.True(activated.GetActive().GetValue())

	// found in successive lookup by fqn
	activated, err = s.db.PolicyClient.GetAttributeByFqn(s.ctx, activated.GetFqn())
	s.Require().NoError(err)
	s.NotNil(activated)

	// ensure the values are still inactive
	for _, v := range reactivatedAttr.GetValues() {
		got, err := s.db.PolicyClient.GetAttributeValue(s.ctx, v.GetId())
		s.Require().NoError(err)
		s.NotNil(got)
		s.False(got.GetActive().GetValue())
	}
}

func (s *AttributesSuite) Test_UnsafeReactivateAttribute_WithInvalidIdFails() {
	reactivatedAttr, err := s.db.PolicyClient.UnsafeReactivateAttribute(s.ctx, nonExistentAttrID)
	s.Require().Error(err)
	s.Nil(reactivatedAttr)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributesSuite) Test_AssociatePublicKeyToAttribute_Returns_Error_When_Attribute_Not_Found() {
	kasKeys := s.f.GetKasRegistryServerKeys("kas_key_1")
	resp, err := s.db.PolicyClient.AssignPublicKeyToAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: nonExistentAttrID,
		KeyId:       kasKeys.ID,
	})

	s.Require().Error(err)
	s.Nil(resp)
	s.Require().ErrorIs(err, db.ErrForeignKeyViolation)
}

func (s *AttributesSuite) Test_AssociatePublicKeyToAttribute_Returns_Error_When_Key_Not_Found() {
	resp, err := s.db.PolicyClient.AssignPublicKeyToAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: s.f.GetAttributeKey("example.com/attr/attr1").ID,
		KeyId:       nonExistentAttrID,
	})

	s.Require().Error(err)
	s.Nil(resp)
	s.Require().ErrorIs(err, db.ErrNotFound)
}

func (s *AttributesSuite) Test_AssociatePublicKeyToAttribute_NotActiveKey_Fail() {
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
		Uri: "https://example.com/kas",
		PublicKey: &policy.PublicKey{
			PublicKey: &policy.PublicKey_Remote{
				Remote: "https://example.com/kas/key/1",
			},
		},
		Name: "def_kas-name",
	}
	createdKAS, err := s.db.PolicyClient.CreateKeyAccessServer(s.ctx, kas)
	s.Require().NoError(err)
	s.NotNil(createdKAS)
	kasID = createdKAS.GetId()

	// create a key
	kasKey := &kasregistry.CreateKeyRequest{
		KasId:        kasID,
		KeyId:        "kas_key_1",
		KeyAlgorithm: policy.Algorithm_ALGORITHM_EC_P256,
		KeyMode:      policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
		PublicKeyCtx: &policy.PublicKeyCtx{
			Pem: keyCtx,
		},
	}
	toBeRotatedKey, err := s.db.PolicyClient.CreateKey(s.ctx, kasKey)
	s.Require().NoError(err)
	s.NotNil(toBeRotatedKey)
	keys = append(keys, toBeRotatedKey.GetKasKey())

	// rotate the key
	newKey := &kasregistry.RotateKeyRequest_NewKey{
		KeyId:     "kas_key_1_rotated",
		Algorithm: policy.Algorithm_ALGORITHM_EC_P256,
		KeyMode:   policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
		PublicKeyCtx: &policy.PublicKeyCtx{
			Pem: keyCtx,
		},
	}
	rotatedInKey, err := s.db.PolicyClient.RotateKey(s.ctx, toBeRotatedKey.GetKasKey(), newKey)
	s.Require().NoError(err)
	s.NotNil(rotatedInKey)
	keys = append(keys, rotatedInKey.GetKasKey())

	resp, err := s.db.PolicyClient.AssignPublicKeyToAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: s.f.GetAttributeKey("example.com/attr/attr1").ID,
		KeyId:       toBeRotatedKey.GetKasKey().GetKey().GetId(),
	})
	s.Require().Error(err)
	s.Nil(resp)
	s.Require().Contains(err.Error(), fmt.Sprintf("key with id %s is not active", toBeRotatedKey.GetKasKey().GetKey().GetId()))
}

func (s *AttributesSuite) Test_AssociatePublicKeyToAttribute_Succeeds() {
	gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, s.f.GetAttributeKey("example.com/attr/attr1").ID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.Empty(gotAttr.GetKasKeys())
	kasKeyFixture := s.f.GetKasRegistryServerKeys("kas_key_1")
	kasKey, err := s.db.PolicyClient.GetKey(s.ctx, &kasregistry.GetKeyRequest_Id{
		Id: kasKeyFixture.ID,
	})
	s.Require().NoError(err)
	resp, err := s.db.PolicyClient.AssignPublicKeyToAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: s.f.GetAttributeKey("example.com/attr/attr1").ID,
		KeyId:       kasKey.GetKey().GetId(),
	})
	s.Require().NoError(err)
	s.NotNil(resp)

	gotAttr, err = s.db.PolicyClient.GetAttribute(s.ctx, s.f.GetAttributeKey("example.com/attr/attr1").ID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)

	s.Len(gotAttr.GetKasKeys(), 1)
	validateSimpleKasKey(&s.Suite, kasKey, gotAttr.GetKasKeys()[0])

	resp, err = s.db.PolicyClient.RemovePublicKeyFromAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: resp.GetAttributeId(),
		KeyId:       resp.GetKeyId(),
	})
	s.Require().NoError(err)
	s.NotNil(resp)

	gotAttr, err = s.db.PolicyClient.GetAttribute(s.ctx, s.f.GetAttributeKey("example.com/attr/attr1").ID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.Empty(gotAttr.GetKasKeys())
}

func (s *AttributesSuite) Test_RemovePublicKeyFromAttribute_Not_Found_Fails() {
	gotAttr, err := s.db.PolicyClient.GetAttribute(s.ctx, s.f.GetAttributeKey("example.com/attr/attr1").ID)
	s.Require().NoError(err)
	s.NotNil(gotAttr)
	s.Empty(gotAttr.GetKasKeys())

	kasKey := s.f.GetKasRegistryServerKeys("kas_key_1")
	resp, err := s.db.PolicyClient.AssignPublicKeyToAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: s.f.GetAttributeKey("example.com/attr/attr1").ID,
		KeyId:       kasKey.ID,
	})
	s.Require().NoError(err)
	s.NotNil(resp)

	invalidResp, err := s.db.PolicyClient.RemovePublicKeyFromAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: nonExistentAttrID,
		KeyId:       resp.GetKeyId(),
	})
	s.Require().Error(err)
	s.Nil(invalidResp)
	s.Require().ErrorIs(err, db.ErrNotFound)

	invalidResp, err = s.db.PolicyClient.RemovePublicKeyFromAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: resp.GetAttributeId(),
		KeyId:       nonExistentKeyID,
	})
	s.Require().Error(err)
	s.Nil(invalidResp)
	s.Require().ErrorIs(err, db.ErrNotFound)

	resp, err = s.db.PolicyClient.RemovePublicKeyFromAttribute(s.ctx, &attributes.AttributeKey{
		AttributeId: resp.GetAttributeId(),
		KeyId:       resp.GetKeyId(),
	})
	s.Require().NoError(err)
	s.NotNil(resp)
}

// - Test that a Get/List attribute returns the Asymmetric Keys with the provider configs / add a key with no provider config

// Test_GetAttribute_ByIdAndFqn_ReturnSameResult validates that getAttribute works correctly
// with both ID and FQN lookups
func (s *AttributesSuite) Test_GetAttribute_ByIdAndFqn_ReturnSameResult() {
	fixtures := s.getAttributeFixtures()

	for fqn, f := range fixtures {
		// Get by ID
		attrByID, err := s.db.PolicyClient.GetAttribute(s.ctx, f.ID)
		s.Require().NoError(err, "Failed to get attribute by ID for FQN: %s", fqn)
		s.Require().NotNil(attrByID)

		// Get by FQN
		attrByFQN, err := s.db.PolicyClient.GetAttribute(s.ctx, &attributes.GetAttributeRequest_Fqn{Fqn: fqn})
		s.Require().NoError(err, "Failed to get attribute by FQN: %s", fqn)
		s.Require().NotNil(attrByFQN)

		// Verify both return the same attribute
		s.True(proto.Equal(attrByID, attrByFQN))
	}
}

// createSortTestNamespace creates an isolated namespace for sort testing.
func (s *AttributesSuite) createSortTestNamespace(label string) string {
	nsName := fmt.Sprintf("%s-%d.com", label, time.Now().UnixNano())
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: nsName})
	s.Require().NoError(err)
	return ns.GetId()
}

// createSortTestAttributes creates attributes in the given namespace with the given prefixes,
// adding 5ms gaps between creations for distinct timestamps. Returns the attribute IDs in creation order.
func (s *AttributesSuite) createSortTestAttributes(nsID string, prefixes []string) []string {
	ids := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		if i > 0 {
			time.Sleep(5 * time.Millisecond)
		}
		name := fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
		created, err := s.db.PolicyClient.CreateAttribute(s.ctx, &attributes.CreateAttributeRequest{
			Name:        name,
			NamespaceId: nsID,
			Rule:        policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
		})
		s.Require().NoError(err)
		ids[i] = created.GetId()
	}
	return ids
}

func (s *AttributesSuite) getAttributeFixtures() map[string]fixtures.FixtureDataAttribute {
	return map[string]fixtures.FixtureDataAttribute{
		"example.com/attr/attr1": s.f.GetAttributeKey("example.com/attr/attr1"),
		"example.com/attr/attr2": s.f.GetAttributeKey("example.com/attr/attr2"),
		"example.net/attr/attr1": s.f.GetAttributeKey("example.net/attr/attr1"),
		"example.net/attr/attr2": s.f.GetAttributeKey("example.net/attr/attr2"),
		"example.net/attr/attr3": s.f.GetAttributeKey("example.net/attr/attr3"),
		"example.org/attr/attr1": s.f.GetAttributeKey("example.org/attr/attr1"),
		"example.org/attr/attr2": s.f.GetAttributeKey("example.org/attr/attr2"),
		"example.org/attr/attr3": s.f.GetAttributeKey("example.org/attr/attr3"),
	}
}

func TestAttributesSuite(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping attributes integration tests")
	}
	suite.Run(t, new(AttributesSuite))
}
