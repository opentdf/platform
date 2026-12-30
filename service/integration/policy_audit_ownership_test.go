package integration

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/obligations"
	"github.com/opentdf/platform/protocol/go/policy/resourcemapping"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/opentdf/platform/service/pkg/db"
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
	attempts := 0
	_, err = policydb.AuditedMutation(s.ctx, &s.db.PolicyClient, &params, mapping.GetId(), func(tx *policydb.PolicyDBClient) (*policy.SubjectMapping, error) {
		attempts++
		_, err := tx.DeleteSubjectMapping(s.ctx, mapping.GetId())
		s.Require().NoError(err)
		return nil, rollback
	})
	s.Require().ErrorIs(err, rollback)
	s.Nil(params.ResourceFQNs)
	s.Equal(1, attempts)

	attempts = 0
	_, err = policydb.AuditedMutation(s.ctx, &s.db.PolicyClient, &params, mapping.GetId(), func(tx *policydb.PolicyDBClient) (*policy.SubjectMapping, error) {
		attempts++
		// A rename needs an exclusive lock on this namespace. The captured
		// mapping value's namespace stays locked through the deletion.
		_, err := s.db.Client.Pgx.Exec(s.ctx, "SELECT id FROM attribute_namespaces WHERE name = 'example.net' FOR UPDATE NOWAIT")
		var pgErr *pgconn.PgError
		s.Require().ErrorAs(err, &pgErr)
		s.Equal("55P03", pgErr.Code)
		deleted, err := tx.DeleteSubjectMapping(s.ctx, mapping.GetId())
		if err == nil && attempts == 1 {
			// Exercise a new transaction after an aborted attempt that had
			// already changed the row.
			return nil, &pgconn.PgError{Code: pgerrcode.DeadlockDetected}
		}
		return deleted, err
	})
	s.Require().NoError(err)
	s.Equal(2, attempts)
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
	for _, id := range []string{tenant.GetId(), unowned.GetId()} {
		_, err := s.db.PolicyClient.GetSubjectConditionSet(s.ctx, id)
		s.Require().ErrorIs(err, db.ErrNotFound)
	}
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

func (s *ObligationsSuite) TestPolicyAuditObligationDeleteLocksNamespaceFirst() {
	for _, name := range []string{"definition", "value"} {
		s.Run(name, func() {
			ctx, cancel := context.WithTimeout(s.T().Context(), 10*time.Second)
			defer cancel()
			ns, err := s.db.PolicyClient.CreateNamespace(ctx, &namespaces.CreateNamespaceRequest{Name: name + ".audit-obligation.example"})
			s.Require().NoError(err)
			t := s.T()
			t.Cleanup(func() {
				cleanup, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancelCleanup()
				if _, err := s.db.PolicyClient.UnsafeDeleteNamespace(cleanup, ns, ns.GetFqn()); err != nil {
					t.Errorf("delete obligation audit fixture namespace: %v", err)
				}
			})
			obl, err := s.db.PolicyClient.CreateObligation(ctx, &obligations.CreateObligationRequest{
				NamespaceId: ns.GetId(), Name: "audit-obligation", Values: []string{"audit-value"},
			})
			s.Require().NoError(err)
			s.Require().Len(obl.GetValues(), 1)

			parent, err := s.db.Client.Pgx.Begin(ctx)
			s.Require().NoError(err)
			defer func() { _ = parent.Rollback(ctx) }()
			_, err = parent.Exec(ctx, "SELECT id FROM attribute_namespaces WHERE id = $1 FOR UPDATE", ns.GetId())
			s.Require().NoError(err)
			var pid int32
			s.Require().NoError(parent.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid))

			type deleteResult struct {
				owners []string
				err    error
			}
			result := make(chan deleteResult, 1)
			go func() {
				var owners []string
				var err error
				if name == "definition" {
					_, owners, err = s.db.PolicyClient.DeleteObligationWithAudit(ctx, &obligations.DeleteObligationRequest{Fqn: obl.GetFqn()})
				} else {
					_, owners, err = s.db.PolicyClient.DeleteObligationValueWithAudit(ctx, &obligations.DeleteObligationValueRequest{Id: obl.GetValues()[0].GetId()})
				}
				result <- deleteResult{owners: owners, err: err}
			}()

			s.Require().Eventually(func() bool {
				var waiting bool
				err := s.db.Client.Pgx.QueryRow(ctx, `
					SELECT EXISTS (
						SELECT 1 FROM pg_stat_activity
						WHERE $1 = ANY(pg_blocking_pids(pid))
					)
				`, pid).Scan(&waiting)
				return err == nil && waiting
			}, 5*time.Second, 25*time.Millisecond, "the delete should wait on the namespace")
			_, err = parent.Exec(ctx, "SELECT id FROM obligation_definitions WHERE id = $1 FOR UPDATE NOWAIT", obl.GetId())
			s.Require().NoError(err, "the waiting delete must leave the definition unlocked")
			_, err = parent.Exec(ctx, "SELECT id FROM obligation_values_standard WHERE id = $1 FOR UPDATE NOWAIT", obl.GetValues()[0].GetId())
			s.Require().NoError(err, "the waiting delete must leave the value unlocked")
			s.Require().NoError(parent.Commit(ctx))

			select {
			case got := <-result:
				s.Require().NoError(got.err)
				s.Equal([]string{ns.GetFqn()}, got.owners)
			case <-ctx.Done():
				s.FailNow("delete did not finish after releasing the namespace lock")
			}
		})
	}
}
