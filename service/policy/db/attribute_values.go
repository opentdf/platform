package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/obligations"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/opentdf/platform/protocol/go/policy/unsafe"
	"github.com/opentdf/platform/service/pkg/db"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// CreateAttributeValueOption configures optional behavior when creating an attribute value.
type CreateAttributeValueOption func(*createAttributeValueOptions)

type createAttributeValueOptions struct {
	position *int
}

// WithHierarchyPosition places the newly created value at the 0-based index pos in a
// HIERARCHY attribute definition's values_order, where 0 is the highest rank and
// len(existing) appends at the tail (lowest rank).
//
// Rejected fail-closed when the parent attribute definition is not a HIERARCHY attribute
// (db.ErrHierarchyPositionNonHierarchy) or when pos is outside [0, len(existing)]
// (db.ErrHierarchyPositionOutOfRange).
func WithHierarchyPosition(pos int) CreateAttributeValueOption {
	return func(o *createAttributeValueOptions) {
		p := pos
		o.position = &p
	}
}

// ComputeHierarchyValuesOrder validates an explicit 0-based insertion position against
// the parent attribute definition's rule and existing ordered value IDs, and returns a
// new values_order slice with newValueID inserted at position without mutating
// existingValueIDs.
func ComputeHierarchyValuesOrder(
	rule policy.AttributeRuleTypeEnum,
	existingValueIDs []string,
	newValueID string,
	position int,
) ([]string, error) {
	if rule != policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
		return nil, fmt.Errorf("attribute rule %s does not support explicit position: %w", rule.String(), db.ErrHierarchyPositionNonHierarchy)
	}
	if position < 0 || position > len(existingValueIDs) {
		return nil, fmt.Errorf("position %d out of range [0, %d]: %w", position, len(existingValueIDs), db.ErrHierarchyPositionOutOfRange)
	}
	ordered := make([]string, 0, len(existingValueIDs)+1)
	ordered = append(ordered, existingValueIDs[:position]...)
	ordered = append(ordered, newValueID)
	ordered = append(ordered, existingValueIDs[position:]...)
	return ordered, nil
}

func (c PolicyDBClient) CreateAttributeValue(ctx context.Context, attributeID string, r *attributes.CreateAttributeValueRequest, opts ...CreateAttributeValueOption) (*policy.Value, error) {
	var options createAttributeValueOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	var (
		parentRule       policy.AttributeRuleTypeEnum
		existingValueIDs []string
	)
	if options.position != nil {
		parentAttr, err := c.GetAttribute(ctx, attributeID)
		if err != nil {
			return nil, err
		}
		parentRule = parentAttr.GetRule()
		existingValueIDs = make([]string, 0, len(parentAttr.GetValues()))
		for _, v := range parentAttr.GetValues() {
			existingValueIDs = append(existingValueIDs, v.GetId())
		}
		// Validate rule and bounds fail-closed before inserting any row.
		if _, err := ComputeHierarchyValuesOrder(parentRule, existingValueIDs, "", *options.position); err != nil {
			return nil, err
		}
	}

	value := strings.ToLower(r.GetValue())

	metadataJSON, _, err := db.MarshalCreateMetadata(r.GetMetadata())
	if err != nil {
		return nil, err
	}

	createdID, err := c.queries.createAttributeValue(ctx, createAttributeValueParams{
		AttributeDefinitionID: attributeID,
		Value:                 value,
		Metadata:              metadataJSON,
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	if options.position != nil {
		newOrder, err := ComputeHierarchyValuesOrder(parentRule, existingValueIDs, createdID, *options.position)
		if err != nil {
			return nil, err
		}
		count, err := c.queries.updateAttribute(ctx, updateAttributeParams{
			ID:          attributeID,
			ValuesOrder: newOrder,
		})
		if err != nil {
			return nil, db.WrapIfKnownInvalidQueryErr(err)
		}
		if count == 0 {
			return nil, db.ErrNotFound
		}
	}

	// Update FQN
	_, err = c.queries.upsertAttributeValueFqn(ctx, createdID)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	for _, trigger := range r.GetObligationTriggers() {
		_, err = c.CreateObligationTrigger(ctx, &obligations.AddObligationTriggerRequest{
			ObligationValue: trigger.GetObligationValue(),
			Action:          trigger.GetAction(),
			AttributeValue:  &common.IdFqnIdentifier{Id: createdID},
			Context:         trigger.GetContext(),
			Metadata:        trigger.GetMetadata(),
		})
		if err != nil {
			return nil, err
		}
	}

	var attributeNamespaceID string
	if len(r.GetSubjectMappings()) > 0 {
		attributeNamespaceID, err = c.getAttributeValueNamespaceIDByID(ctx, createdID)
		if err != nil {
			return nil, err
		}
	}

	for _, mapping := range r.GetSubjectMappings() {
		namespaceID := mapping.GetNamespaceId()
		if namespaceID == "" && mapping.GetNamespaceFqn() == "" {
			namespaceID = attributeNamespaceID
		}

		_, err := c.CreateSubjectMapping(ctx, &subjectmapping.CreateSubjectMappingRequest{
			AttributeValueId:              createdID,
			Actions:                       mapping.GetActions(),
			ExistingSubjectConditionSetId: mapping.GetExistingSubjectConditionSetId(),
			NewSubjectConditionSet:        mapping.GetNewSubjectConditionSet(),
			NamespaceId:                   namespaceID,
			NamespaceFqn:                  mapping.GetNamespaceFqn(),
			Metadata:                      mapping.GetMetadata(),
		})
		if err != nil {
			return nil, err
		}
	}

	return c.GetAttributeValue(ctx, createdID)
}

func (c PolicyDBClient) GetAttributeValue(ctx context.Context, identifier any) (*policy.Value, error) {
	var (
		av     getAttributeValueRow
		err    error
		params getAttributeValueParams
	)

	switch i := identifier.(type) {
	case *attributes.GetAttributeValueRequest_ValueId:
		id := pgtypeUUID(i.ValueId)
		if !id.Valid {
			return nil, db.ErrUUIDInvalid
		}
		params = getAttributeValueParams{ID: id}
	case *attributes.GetAttributeValueRequest_Fqn:
		fqn := pgtypeText(i.Fqn)
		if !fqn.Valid {
			return nil, db.ErrSelectIdentifierInvalid
		}
		params = getAttributeValueParams{Fqn: fqn}
	case string:
		id := pgtypeUUID(i)
		if !id.Valid {
			return nil, db.ErrUUIDInvalid
		}
		params = getAttributeValueParams{ID: pgtypeUUID(i)}
	default:
		// unexpected type
		return nil, errors.Join(db.ErrUnknownSelectIdentifier, fmt.Errorf("type [%T] value [%v]", i, i))
	}

	av, err = c.queries.getAttributeValue(ctx, params)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	metadata := &common.Metadata{}
	if err := unmarshalMetadata(av.Metadata, metadata); err != nil {
		return nil, err
	}

	var grants []*policy.KeyAccessServer
	if av.Grants != nil {
		grants, err = db.KeyAccessServerProtoJSON(av.Grants)
		if err != nil {
			c.logger.ErrorContext(ctx, "could not unmarshal key access grants", slog.String("error", err.Error()))
			return nil, err
		}
	}

	var keys []*policy.SimpleKasKey
	if av.Keys != nil {
		keys, err = db.SimpleKasKeysProtoJSON(av.Keys)
		if err != nil {
			c.logger.ErrorContext(ctx, "could not unmarshal keys", slog.String("error", err.Error()))
			return nil, err
		}
	}

	obligations, err := unmarshalObligations(av.Obligations)
	if err != nil {
		c.logger.ErrorContext(ctx, "could not unmarshal obligations", slog.String("error", err.Error()))
		return nil, err
	}

	subjectMappings := []*policy.SubjectMapping{}
	if err := unmarshalSubjectMappingsProto(av.SubjectMappings, &subjectMappings); err != nil {
		c.logger.ErrorContext(ctx, "could not unmarshal subject mappings", slog.Any("error", err))
		return nil, err
	}

	return &policy.Value{
		Id:       av.ID,
		Value:    av.Value,
		Active:   &wrapperspb.BoolValue{Value: av.Active},
		Metadata: metadata,
		Attribute: &policy.Attribute{
			Id: av.AttributeDefinitionID,
		},
		Fqn:             av.Fqn.String,
		Grants:          grants,
		KasKeys:         keys,
		Obligations:     obligations,
		SubjectMappings: subjectMappings,
	}, nil
}

// getAttributeValueNamespaceID resolves a value's namespace without hydrating its parent attribute.
func (c PolicyDBClient) getAttributeValueNamespaceID(ctx context.Context, attributeValue *common.IdFqnIdentifier) (string, error) {
	if attributeValue.GetId() != "" {
		return c.getAttributeValueNamespaceIDByID(ctx, attributeValue.GetId())
	}
	if !pgtypeText(attributeValue.GetFqn()).Valid {
		return "", db.ErrSelectIdentifierInvalid
	}
	row, err := c.queries.getAttributeValueNamespaceByFqn(ctx, attributeValue.GetFqn())
	if err != nil {
		return "", db.WrapIfKnownInvalidQueryErr(err)
	}
	return UUIDToString(row.NamespaceID), nil
}

func (c PolicyDBClient) getAttributeValueNamespaceIDByID(ctx context.Context, id string) (string, error) {
	valueID := pgtypeUUID(id)
	if !valueID.Valid {
		return "", db.ErrUUIDInvalid
	}
	rows, err := c.queries.getAttributeValueNamespaceIDs(ctx, []string{UUIDToString(valueID)})
	if err != nil {
		return "", db.WrapIfKnownInvalidQueryErr(err)
	}
	if len(rows) == 0 {
		return "", db.ErrNotFound
	}
	return rows[0].NamespaceID, nil
}

func (c PolicyDBClient) UpdateAttributeValue(ctx context.Context, r *attributes.UpdateAttributeValueRequest) (*policy.Value, error) {
	id := r.GetId()
	metadataJSON, metadata, err := db.MarshalUpdateMetadata(r.GetMetadata(), r.GetMetadataUpdateBehavior(), func() (*common.Metadata, error) {
		v, err := c.GetAttributeValue(ctx, id)
		if err != nil {
			return nil, err
		}
		return v.GetMetadata(), nil
	})
	if err != nil {
		return nil, err
	}

	count, err := c.queries.updateAttributeValue(ctx, updateAttributeValueParams{
		ID:       id,
		Metadata: metadataJSON,
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}

	return &policy.Value{
		Id:       id,
		Metadata: metadata,
	}, nil
}

func (c PolicyDBClient) UnsafeUpdateAttributeValue(ctx context.Context, r *unsafe.UnsafeUpdateAttributeValueRequest) (*policy.Value, error) {
	id := r.GetId()
	value := strings.ToLower(r.GetValue())

	count, err := c.queries.updateAttributeValue(ctx, updateAttributeValueParams{
		ID:    id,
		Value: pgtypeText(value),
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}

	// Update FQN
	_, err = c.queries.upsertAttributeValueFqn(ctx, id)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	return c.GetAttributeValue(ctx, id)
}

func (c PolicyDBClient) DeactivateAttributeValue(ctx context.Context, id string) (*policy.Value, error) {
	count, err := c.queries.updateAttributeValue(ctx, updateAttributeValueParams{
		ID:     id,
		Active: pgtypeBool(false),
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}

	return &policy.Value{
		Id:     id,
		Active: &wrapperspb.BoolValue{Value: false},
	}, nil
}

func (c PolicyDBClient) UnsafeReactivateAttributeValue(ctx context.Context, id string) (*policy.Value, error) {
	count, err := c.queries.updateAttributeValue(ctx, updateAttributeValueParams{
		ID:     id,
		Active: pgtypeBool(true),
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}

	return &policy.Value{
		Id:     id,
		Active: &wrapperspb.BoolValue{Value: true},
	}, nil
}

func (c PolicyDBClient) UnsafeDeleteAttributeValue(ctx context.Context, toDelete *policy.Value, r *unsafe.UnsafeDeleteAttributeValueRequest) (*policy.Value, error) {
	id := r.GetId()
	fqn := r.GetFqn()

	if !strings.EqualFold(fqn, toDelete.GetFqn()) {
		return nil, fmt.Errorf("fqn mismatch [%s]: %w", fqn, db.ErrNotFound)
	}

	count, err := c.queries.deleteAttributeValue(ctx, id)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}

	return &policy.Value{
		Id: id,
	}, nil
}

func (c PolicyDBClient) RemoveKeyAccessServerFromValue(ctx context.Context, k *attributes.ValueKeyAccessServer) (*attributes.ValueKeyAccessServer, error) { //nolint:staticcheck // Compatibility path for deprecated protobuf type.
	count, err := c.queries.removeKeyAccessServerFromAttributeValue(ctx, removeKeyAccessServerFromAttributeValueParams{
		AttributeValueID:  k.GetValueId(),
		KeyAccessServerID: k.GetKeyAccessServerId(),
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}

	return k, nil
}

func (c PolicyDBClient) AssignPublicKeyToValue(ctx context.Context, k *attributes.ValueKey) (*attributes.ValueKey, error) {
	if err := c.verifyKeyIsActive(ctx, k.GetKeyId()); err != nil {
		return nil, err
	}

	vk, err := c.queries.assignPublicKeyToAttributeValue(ctx, assignPublicKeyToAttributeValueParams{
		ValueID:              k.GetValueId(),
		KeyAccessServerKeyID: k.GetKeyId(),
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	return &attributes.ValueKey{
		ValueId: vk.ValueID,
		KeyId:   vk.KeyAccessServerKeyID,
	}, nil
}

func (c PolicyDBClient) RemovePublicKeyFromValue(ctx context.Context, k *attributes.ValueKey) (*attributes.ValueKey, error) {
	count, err := c.queries.removePublicKeyFromAttributeValue(ctx, removePublicKeyFromAttributeValueParams{
		ValueID:              k.GetValueId(),
		KeyAccessServerKeyID: k.GetKeyId(),
	})
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}

	return &attributes.ValueKey{
		ValueId: k.GetValueId(),
		KeyId:   k.GetKeyId(),
	}, nil
}
