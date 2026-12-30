package integration

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/resourcemapping"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/opentdf/platform/service/logger/audit"
	policydb "github.com/opentdf/platform/service/policy/db"
)

func (s *SubjectMappingsSuite) TestPolicyAuditOwnershipCommitsWithDelete() {
	mapping, err := s.db.PolicyClient.CreateSubjectMapping(s.ctx, &subjectmapping.CreateSubjectMappingRequest{
		AttributeValueId:              s.f.GetAttributeValueKey("example.net/attr/attr1/value/value2").ID,
		ExistingSubjectConditionSetId: s.f.GetSubjectConditionSetKey("subject_condition_set1").ID,
		Actions:                       []*policy.Action{s.f.GetStandardAction(policydb.ActionRead.String())},
	})
	s.Require().NoError(err)

	params := audit.PolicyEventParams{
		ObjectType: audit.ObjectTypeSubjectMapping,
		ActionType: audit.ActionTypeDelete,
		ObjectID:   mapping.GetId(),
	}
	rollback := errors.New("rollback audit mutation")
	_, err = policydb.AuditedMutation(s.ctx, &s.db.PolicyClient, &params, mapping.GetId(), func(tx *policydb.PolicyDBClient) (*policy.SubjectMapping, error) {
		_, err := tx.DeleteSubjectMapping(s.ctx, mapping.GetId())
		s.Require().NoError(err)
		return nil, rollback
	})
	s.Require().ErrorIs(err, rollback)
	s.Nil(params.ResourceFQNs)

	_, err = policydb.AuditedMutation(s.ctx, &s.db.PolicyClient, &params, mapping.GetId(), func(tx *policydb.PolicyDBClient) (*policy.SubjectMapping, error) {
		// A rename needs an exclusive lock on this namespace. The captured
		// mapping value's namespace stays locked through the deletion.
		_, err := s.db.Client.Pgx.Exec(s.ctx, "SELECT id FROM attribute_namespaces WHERE name = 'example.net' FOR UPDATE NOWAIT")
		var pgErr *pgconn.PgError
		s.Require().ErrorAs(err, &pgErr)
		s.Equal("55P03", pgErr.Code)
		return tx.DeleteSubjectMapping(s.ctx, mapping.GetId())
	})
	s.Require().NoError(err)
	s.Equal([]string{"https://example.net/attr/attr1/value/value2"}, params.ResourceFQNs)
}

func (s *SubjectMappingsSuite) TestPolicyAuditBulkPruneMatchesDeletedIDs() {
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: "audit-prune.example"})
	s.Require().NoError(err)
	condition := &subjectmapping.SubjectConditionSetCreate{
		SubjectSets: []*policy.SubjectSet{{ConditionGroups: []*policy.ConditionGroup{
			{Conditions: []*policy.Condition{{SubjectExternalSelectorValue: ".some_selector"}}},
		}}},
	}
	tenant, err := s.db.PolicyClient.CreateSubjectConditionSet(s.ctx, condition, ns.GetId(), "")
	s.Require().NoError(err)
	unowned, err := s.db.PolicyClient.CreateSubjectConditionSet(s.ctx, condition, "", "")
	s.Require().NoError(err)

	deleted, owners, err := s.db.PolicyClient.DeleteUnmappedConditionSetsWithAudit(s.ctx)
	s.Require().NoError(err)
	s.Contains(deleted, tenant.GetId())
	s.Contains(deleted, unowned.GetId())
	s.Equal([]string{"https://audit-prune.example"}, owners[tenant.GetId()])
	s.Equal([]string{}, owners[unowned.GetId()])
	for _, id := range deleted {
		s.Contains(owners, id)
	}
}

func (s *ResourceMappingsSuite) TestPolicyAuditLocksMappingOwner() {
	ns, err := s.db.PolicyClient.CreateNamespace(s.ctx, &namespaces.CreateNamespaceRequest{Name: "audit-group.example"})
	s.Require().NoError(err)
	group, err := s.db.PolicyClient.CreateResourceMappingGroup(s.ctx, &resourcemapping.CreateResourceMappingGroupRequest{
		NamespaceId: ns.GetId(),
		Name:        "audit-group",
	})
	s.Require().NoError(err)
	params := audit.PolicyEventParams{
		ObjectType: audit.ObjectTypeResourceMappingGroup,
		ActionType: audit.ActionTypeDelete,
		ObjectID:   group.GetId(),
	}
	_, err = policydb.AuditedMutation(s.ctx, &s.db.PolicyClient, &params, group.GetId(), func(tx *policydb.PolicyDBClient) (*policy.ResourceMappingGroup, error) {
		// The lock needed to move the group must wait for the deletion.
		_, err := s.db.Client.Pgx.Exec(s.ctx, "SELECT id FROM resource_mapping_groups WHERE id = $1 FOR NO KEY UPDATE NOWAIT", group.GetId())
		var pgErr *pgconn.PgError
		s.Require().ErrorAs(err, &pgErr)
		s.Equal("55P03", pgErr.Code)
		return tx.DeleteResourceMappingGroup(s.ctx, group.GetId())
	})
	s.Require().NoError(err)
	s.Equal([]string{"https://audit-group.example"}, params.ResourceFQNs)
}
