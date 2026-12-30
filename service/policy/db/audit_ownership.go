package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/opentdf/platform/lib/identifier"
	"github.com/opentdf/platform/service/logger/audit"
	policydb "github.com/opentdf/platform/service/pkg/db"
)

// AuditedMutation captures ownership from the same transaction as the write.
// Its resource ID selects the stored target; an assignment's event ID may also
// include the key ID. Only a committed write can attach the captured evidence.
func AuditedMutation[T any](ctx context.Context, client *PolicyDBClient, params *audit.PolicyEventParams, resourceID string, mutate func(*PolicyDBClient) (T, error)) (T, error) {
	params.ResourceFQNs = nil
	result, fqns, err := runAuditMutation(ctx, client, func(tx *PolicyDBClient) (T, []string, error) {
		var zero T
		var fqns []string
		if pgtypeUUID(resourceID).Valid {
			var err error
			fqns, err = tx.lockAuditOwnership(ctx, params.ObjectType, resourceID)
			// Let the mutation determine its usual status for a missing target.
			if errors.Is(err, pgx.ErrNoRows) {
				fqns = nil
			} else if err != nil {
				return zero, nil, fmt.Errorf("read policy audit ownership: %w", err)
			}
		}
		result, err := mutate(tx)
		return result, fqns, err
	})
	if err == nil {
		params.ResourceFQNs = fqns
	}
	return result, err
}

func runAuditMutation[T any](ctx context.Context, client *PolicyDBClient, mutate func(*PolicyDBClient) (T, []string, error)) (T, []string, error) {
	var result T
	var fqns []string
	err := client.runAuditTransaction(ctx, func(tx *PolicyDBClient) error {
		var err error
		result, fqns, err = mutate(tx)
		return err
	})
	if err != nil {
		var zero T
		return zero, nil, err
	}
	return result, fqns, nil
}

// Ownership reads can contend with writes that acquire locks through a
// foreign key cascade. A PostgreSQL deadlock aborts the whole transaction.
// Retry only that error after a successful rollback so each attempt reads
// fresh ownership and only the committed attempt reaches the recorder.
func (c *PolicyDBClient) runAuditTransaction(ctx context.Context, mutate func(*PolicyDBClient) error) error {
	const maxAttempts = 3
	for attempt := 1; ; attempt++ {
		err := c.RunInTx(ctx, mutate)
		var pgErr *pgconn.PgError
		if attempt == maxAttempts || ctx.Err() != nil || errors.Is(err, policydb.ErrTxRollbackFailed) ||
			!errors.As(err, &pgErr) || pgErr.Code != pgerrcode.DeadlockDetected {
			return err
		}
	}
}

func (c *PolicyDBClient) lockAuditOwnership(ctx context.Context, objectType audit.ObjectType, id string) ([]string, error) {
	switch objectType { //nolint:exhaustive // Only mutations with an ownership projection use this path.
	case audit.ObjectTypeNamespace:
		ns, err := c.queries.lockAuditNamespaceForDelete(ctx, id)
		if err != nil {
			return nil, err
		}
		return []string{namespaceAuditFQN(ns)}, nil
	case audit.ObjectTypeAttributeDefinition, audit.ObjectTypeKasAttributeDefinitionKeyAssignment, audit.ObjectTypeKasAttributeDefinitionAssignment:
		def, err := c.lockAuditAttribute(ctx, id)
		if err != nil {
			return nil, err
		}
		return []string{def.FQN()}, nil
	case audit.ObjectTypeAttributeValue, audit.ObjectTypeKasAttributeValueKeyAssignment, audit.ObjectTypeKasAttributeValueAssignment:
		fqn, err := c.lockAuditValueFQN(ctx, id)
		return []string{fqn}, err
	case audit.ObjectTypeObligationTrigger:
		// Platform derives the trigger namespace from its mapped attribute.
		// The referenced obligation can belong to a different namespace.
		valueID, err := c.queries.lockAuditTrigger(ctx, id)
		if err != nil {
			return nil, err
		}
		value, err := c.lockAuditValue(ctx, valueID)
		if err != nil {
			return nil, err
		}
		return []string{namespaceAuditFQN(value.Namespace), value.FQN()}, nil
	case audit.ObjectTypeSubjectMapping:
		row, err := c.queries.lockAuditSubjectMapping(ctx, id)
		if err != nil {
			return nil, err
		}
		return c.lockAuditMappingFQNs(ctx, UUIDToString(row.NamespaceID), row.AttributeValueID)
	case audit.ObjectTypeResourceMapping:
		row, err := c.queries.lockAuditResourceMapping(ctx, id)
		if err != nil {
			return nil, err
		}
		return c.lockAuditMappingFQNs(ctx, UUIDToString(row.NamespaceID), row.AttributeValueID)
	default:
		nsID, err := c.lockAuditNamespaceID(ctx, objectType, id)
		if err != nil {
			return nil, err
		}
		return c.lockAuditNamespaceFQNs(ctx, nsID)
	}
}

func (c *PolicyDBClient) lockAuditNamespaceID(ctx context.Context, objectType audit.ObjectType, id string) (string, error) {
	switch objectType { //nolint:exhaustive // Only mutations with an ownership projection use this path.
	case audit.ObjectTypeKasAttributeNamespaceKeyAssignment, audit.ObjectTypeKasAttributeNamespaceAssignment:
		return id, nil
	case audit.ObjectTypeResourceMappingGroup:
		return c.queries.lockAuditResourceGroup(ctx, id)
	case audit.ObjectTypeAction:
		ns, err := c.queries.lockAuditAction(ctx, id)
		return UUIDToString(ns), err
	case audit.ObjectTypeDynamicValueMapping:
		ns, err := c.queries.lockAuditDynamicValueMapping(ctx, id)
		return UUIDToString(ns), err
	case audit.ObjectTypeConditionSet:
		ns, err := c.queries.lockAuditConditionSet(ctx, id)
		return UUIDToString(ns), err
	case audit.ObjectTypeRegisteredResourceValue:
		parentID, err := c.queries.lockAuditRegisteredValue(ctx, id)
		if err != nil {
			return "", err
		}
		ns, err := c.queries.lockAuditRegisteredResource(ctx, parentID)
		return UUIDToString(ns), err
	case audit.ObjectTypeRegisteredResource:
		ns, err := c.queries.lockAuditRegisteredResource(ctx, id)
		return UUIDToString(ns), err
	default:
		return "", fmt.Errorf("unsupported policy audit resource %s", objectType)
	}
}

func (c *PolicyDBClient) lockAuditNamespaceFQNs(ctx context.Context, id string) ([]string, error) {
	if id == "" {
		return []string{}, nil
	}
	name, err := c.queries.lockAuditNamespace(ctx, id)
	if err != nil {
		return nil, err
	}
	return []string{namespaceAuditFQN(name)}, nil
}

func (c *PolicyDBClient) lockAuditMappingFQNs(ctx context.Context, namespaceID, valueID string) ([]string, error) {
	fqns, err := c.lockAuditNamespaceFQNs(ctx, namespaceID)
	if err != nil {
		return nil, err
	}
	fqn, err := c.lockAuditValueFQN(ctx, valueID)
	if err != nil {
		return nil, err
	}
	return append(fqns, fqn), nil
}

func (c *PolicyDBClient) lockAuditValueFQN(ctx context.Context, id string) (string, error) {
	value, err := c.lockAuditValue(ctx, id)
	if err != nil {
		return "", err
	}
	return value.FQN(), nil
}

func (c *PolicyDBClient) lockAuditValue(ctx context.Context, id string) (*identifier.FullyQualifiedAttribute, error) {
	value, err := c.queries.lockAuditValue(ctx, id)
	if err != nil {
		return nil, err
	}
	def, err := c.lockAuditAttribute(ctx, value.AttributeDefinitionID)
	if err != nil {
		return nil, err
	}
	def.Value = value.Value
	return def, nil
}

func (c *PolicyDBClient) lockAuditAttribute(ctx context.Context, id string) (*identifier.FullyQualifiedAttribute, error) {
	def, err := c.queries.lockAuditDefinition(ctx, id)
	if err != nil {
		return nil, err
	}
	name, err := c.queries.lockAuditNamespace(ctx, def.NamespaceID)
	if err != nil {
		return nil, err
	}
	return &identifier.FullyQualifiedAttribute{Namespace: name, Name: def.Name}, nil
}

func namespaceAuditFQN(name string) string {
	return (&identifier.FullyQualifiedAttribute{Namespace: name}).FQN()
}

// DeleteUnmappedConditionSetsWithAudit returns ownership only for rows that
// were actually pruned, keyed by the ID used in each audit event.
func (c *PolicyDBClient) DeleteUnmappedConditionSetsWithAudit(ctx context.Context) ([]string, map[string][]string, error) {
	var ids []string
	var owners map[string][]string
	err := c.runAuditTransaction(ctx, func(tx *PolicyDBClient) error {
		owners = make(map[string][]string)
		candidates, err := tx.queries.lockUnmappedConditionSetsForAudit(ctx)
		if err != nil {
			return policydb.WrapIfKnownInvalidQueryErr(err)
		}
		targets := make([]string, 0, len(candidates))
		namespaces := make(map[string][]string)
		for _, row := range candidates {
			targets = append(targets, row.ID)
			namespaceID := UUIDToString(row.NamespaceID)
			fqns, seen := namespaces[namespaceID]
			if !seen {
				fqns, err = tx.lockAuditNamespaceFQNs(ctx, namespaceID)
				if err != nil {
					return err
				}
				namespaces[namespaceID] = fqns
			}
			owners[row.ID] = fqns
		}
		ids, err = tx.queries.deleteAuditedUnmappedConditionSets(ctx, targets)
		if err != nil {
			return policydb.WrapIfKnownInvalidQueryErr(err)
		}
		if len(ids) == 0 {
			return policydb.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return ids, owners, nil
}
