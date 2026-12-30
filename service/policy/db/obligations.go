package db

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/opentdf/platform/lib/identifier"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/obligations"
	"github.com/opentdf/platform/service/pkg/db"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func setOblValFQNs(values []*policy.ObligationValue, nsFQN, name string) []*policy.ObligationValue {
	for i, v := range values {
		v.Fqn = identifier.BuildOblValFQN(nsFQN, name, v.GetValue())
		values[i] = v
	}
	return values
}

func hydrateObligationTrigger(triggerJSON, metadataJSON []byte) (*policy.ObligationTrigger, error) {
	trigger, err := unmarshalObligationTrigger(triggerJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation trigger: %w", err)
	}

	metadata := &common.Metadata{}
	if err := unmarshalMetadata(metadataJSON, metadata); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation trigger metadata: %w", err)
	}

	if returnedOblVal := trigger.GetObligationValue(); returnedOblVal != nil {
		if obligation := returnedOblVal.GetObligation(); obligation != nil && obligation.GetNamespace() != nil {
			returnedOblVal.Fqn = identifier.BuildOblValFQN(
				obligation.GetNamespace().GetFqn(),
				obligation.GetName(),
				returnedOblVal.GetValue(),
			)
		}
	}

	trigger.Metadata = metadata

	return trigger, nil
}

///
/// Obligation Definitions
///

func (c PolicyDBClient) CreateObligation(ctx context.Context, r *obligations.CreateObligationRequest) (*policy.Obligation, error) {
	namespaceID := r.GetNamespaceId()
	namespaceFqn := r.GetNamespaceFqn()

	useID := len(namespaceID) > 0
	parsedID := pgtypeUUID(namespaceID)
	idIsValid := parsedID.Valid

	// At least one of namespace_id or namespace_fqn must be provided
	if useID && !idIsValid {
		return nil, db.ErrUUIDInvalid
	}

	metadataJSON, _, err := db.MarshalCreateMetadata(r.GetMetadata())
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(r.GetName())
	values := r.GetValues()
	for idx, val := range values {
		values[idx] = strings.ToLower(val)
	}
	queryParams := createObligationParams{
		NamespaceID:  pgtypeUUID(namespaceID),
		NamespaceFqn: pgtypeText(normalizeNamespaceFQN(namespaceFqn)),
		Name:         name,
		Metadata:     metadataJSON,
		Values:       values,
	}
	row, err := c.queries.createObligation(ctx, queryParams)
	now := timestamppb.Now()
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	oblVals, err := unmarshalObligationValues(row.Values)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation values: %w", err)
	}

	namespace := &policy.Namespace{}
	if err := unmarshalNamespace(row.Namespace, namespace); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation namespace: %w", err)
	}

	metadata := &common.Metadata{}
	if err := unmarshalMetadata(row.Metadata, metadata); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation metadata: %w", err)
	}
	metadata.CreatedAt = now
	metadata.UpdatedAt = now

	nsFQN := namespace.GetFqn()
	oblVals = setOblValFQNs(oblVals, nsFQN, name)

	return &policy.Obligation{
		Id:        row.ID,
		Name:      name,
		Metadata:  metadata,
		Namespace: namespace,
		Values:    oblVals,
		Fqn:       identifier.BuildOblFQN(nsFQN, name),
	}, nil
}

func (c PolicyDBClient) GetObligation(ctx context.Context, r *obligations.GetObligationRequest) (*policy.Obligation, error) {
	id := r.GetId()
	useID := len(id) > 0
	parsedID := pgtypeUUID(id)
	idIsValid := parsedID.Valid

	if useID && !idIsValid {
		return nil, db.ErrUUIDInvalid
	}

	nsFQN, oblName := identifier.BreakOblFQN(r.GetFqn())
	queryParams := getObligationParams{
		ID:           parsedID,
		Name:         pgtypeText(oblName),
		NamespaceFqn: pgtypeText(normalizeNamespaceFQN(nsFQN)),
	}

	row, err := c.queries.getObligation(ctx, queryParams)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	name := row.Name
	oblVals, err := unmarshalObligationValues(row.Values)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation values: %w", err)
	}

	namespace := &policy.Namespace{}
	if err := unmarshalNamespace(row.Namespace, namespace); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation namespace: %w", err)
	}

	nsFQN = namespace.GetFqn()
	oblVals = setOblValFQNs(oblVals, nsFQN, name)

	metadata := &common.Metadata{}
	if err := unmarshalMetadata(row.Metadata, metadata); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation metadata: %w", err)
	}

	return &policy.Obligation{
		Id:        row.ID,
		Name:      name,
		Metadata:  metadata,
		Namespace: namespace,
		Values:    oblVals,
		Fqn:       identifier.BuildOblFQN(nsFQN, name),
	}, nil
}

func (c PolicyDBClient) GetObligationsByFQNs(ctx context.Context, r *obligations.GetObligationsByFQNsRequest) ([]*policy.Obligation, error) {
	nsFQNs := make([]string, 0, len(r.GetFqns()))
	oblNames := make([]string, 0, len(r.GetFqns()))
	for _, fqn := range r.GetFqns() {
		nsFQN, oblName := identifier.BreakOblFQN(fqn)
		nsFQNs = append(nsFQNs, normalizeNamespaceFQN(nsFQN))
		oblNames = append(oblNames, oblName)
	}

	queryParams := getObligationsByFQNsParams{
		NamespaceFqns: nsFQNs,
		Names:         oblNames,
	}

	list, err := c.queries.getObligationsByFQNs(ctx, queryParams)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	obls := make([]*policy.Obligation, len(list))

	for i, r := range list {
		metadata := &common.Metadata{}
		if err = unmarshalMetadata(r.Metadata, metadata); err != nil {
			return nil, err
		}

		namespace := &policy.Namespace{}
		if err := unmarshalNamespace(r.Namespace, namespace); err != nil {
			return nil, fmt.Errorf("failed to unmarshal obligation namespace: %w", err)
		}

		values, err := unmarshalObligationValues(r.Values)
		if err != nil {
			return nil, err
		}
		name := r.Name
		nsFQN := namespace.GetFqn()
		values = setOblValFQNs(values, nsFQN, name)

		obls[i] = &policy.Obligation{
			Id:        r.ID,
			Name:      name,
			Metadata:  metadata,
			Namespace: namespace,
			Values:    values,
			Fqn:       identifier.BuildOblFQN(nsFQN, name),
		}
	}

	return obls, nil
}

func (c PolicyDBClient) ListObligations(ctx context.Context, r *obligations.ListObligationsRequest) ([]*policy.Obligation, *policy.PageResponse, error) {
	namespaceID := r.GetNamespaceId()
	useID := len(namespaceID) > 0
	parsedID := pgtypeUUID(namespaceID)
	idIsValid := parsedID.Valid

	if useID && !idIsValid {
		return nil, nil, db.ErrUUIDInvalid
	}

	sortField, sortDirection := GetObligationsSortParams(r.GetSort())
	searchTerm := pgtypeSubstringSearchPattern(r.GetSearch().GetTerm())
	limit, offset := c.getRequestedLimitOffset(r.GetPagination())

	maxLimit := c.listCfg.limitMax
	if maxLimit > 0 && limit > maxLimit {
		return nil, nil, db.ErrListLimitTooLarge
	}

	rows, err := c.queries.listObligations(ctx, listObligationsParams{
		NamespaceID:   parsedID,
		NamespaceFqn:  pgtypeText(normalizeNamespaceFQN(r.GetNamespaceFqn())),
		Search:        searchTerm,
		Limit:         limit,
		Offset:        offset,
		SortField:     sortField,
		SortDirection: sortDirection,
	})
	if err != nil {
		return nil, nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	obls := make([]*policy.Obligation, len(rows))

	for i, r := range rows {
		metadata := &common.Metadata{}
		if err = unmarshalMetadata(r.Metadata, metadata); err != nil {
			return nil, nil, err
		}

		namespace := &policy.Namespace{}
		if err := unmarshalNamespace(r.Namespace, namespace); err != nil {
			return nil, nil, fmt.Errorf("failed to unmarshal obligation namespace: %w", err)
		}

		values, err := unmarshalObligationValues(r.Values)
		if err != nil {
			return nil, nil, err
		}

		name := r.Name
		nsFQN := namespace.GetFqn()
		values = setOblValFQNs(values, nsFQN, name)

		obls[i] = &policy.Obligation{
			Id:        r.ID,
			Name:      name,
			Metadata:  metadata,
			Namespace: namespace,
			Values:    values,
			Fqn:       identifier.BuildOblFQN(nsFQN, name),
		}
	}

	var total int32
	var nextOffset int32
	if len(rows) > 0 {
		total = int32(rows[0].Total)
		nextOffset = getNextOffset(offset, limit, total)
	}

	pagination := &policy.PageResponse{
		CurrentOffset: offset,
		Total:         total,
		NextOffset:    nextOffset,
	}

	return obls, pagination, nil
}

func (c PolicyDBClient) UpdateObligation(ctx context.Context, r *obligations.UpdateObligationRequest) (*policy.Obligation, error) {
	id := r.GetId()
	name := strings.ToLower(r.GetName())
	obl, err := c.GetObligation(ctx, &obligations.GetObligationRequest{Id: id})
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = obl.GetName()
	}
	metadataJSON, metadata, err := db.MarshalUpdateMetadata(r.GetMetadata(), r.GetMetadataUpdateBehavior(), func() (*common.Metadata, error) {
		return obl.GetMetadata(), nil
	})
	if err != nil {
		return nil, err
	}

	count, err := c.queries.updateObligation(ctx, updateObligationParams{
		ID:       id,
		Name:     pgtypeText(name),
		Metadata: metadataJSON,
	})
	now := timestamppb.Now()
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}
	if metadata == nil {
		metadata = &common.Metadata{}
	}
	metadata.CreatedAt = obl.GetMetadata().GetCreatedAt()
	metadata.UpdatedAt = now
	namespace := obl.GetNamespace()
	nsFQN := namespace.GetFqn()
	values := obl.GetValues()
	values = setOblValFQNs(values, nsFQN, name)

	return &policy.Obligation{
		Id:        id,
		Name:      name,
		Metadata:  metadata,
		Namespace: namespace,
		Values:    values,
		Fqn:       identifier.BuildOblFQN(nsFQN, name),
	}, nil
}

func (c PolicyDBClient) DeleteObligation(ctx context.Context, r *obligations.DeleteObligationRequest) (*policy.Obligation, error) {
	deleted, _, err := c.deleteObligationWithOwnership(ctx, r)
	return deleted, err
}

func (c PolicyDBClient) DeleteObligationWithAudit(ctx context.Context, r *obligations.DeleteObligationRequest) (*policy.Obligation, []string, error) {
	return runAuditMutation(ctx, &c, func(tx *PolicyDBClient) (*policy.Obligation, []string, error) {
		return tx.deleteObligationWithOwnership(ctx, r)
	})
}

func (c PolicyDBClient) deleteObligationWithOwnership(ctx context.Context, r *obligations.DeleteObligationRequest) (*policy.Obligation, []string, error) {
	if id := r.GetId(); id != "" && !pgtypeUUID(id).Valid {
		return nil, nil, db.ErrUUIDInvalid
	}
	nsFQN, oblName := identifier.BreakOblFQN(r.GetFqn())
	queryParams := deleteObligationParams{
		ID:           pgtypeText(r.GetId()),
		NamespaceFqn: pgtypeText(normalizeNamespaceFQN(nsFQN)),
		Name:         pgtypeText(oblName),
	}

	row, err := c.queries.deleteObligation(ctx, queryParams)
	if err != nil {
		return nil, nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if row.ID == "" {
		return nil, nil, db.ErrNotFound
	}

	return &policy.Obligation{
		Id: row.ID,
	}, []string{namespaceAuditFQN(row.NamespaceName)}, nil
}

///
/// Obligation Values
///

func (c PolicyDBClient) CreateObligationValue(ctx context.Context, r *obligations.CreateObligationValueRequest) (*policy.ObligationValue, error) {
	obligationID := r.GetObligationId()
	useID := len(obligationID) > 0
	parsedID := pgtypeUUID(obligationID)
	idIsValid := parsedID.Valid

	if useID && !idIsValid {
		return nil, db.ErrUUIDInvalid
	}

	nsFQN, oblName := identifier.BreakOblFQN(r.GetObligationFqn())
	value := strings.ToLower(r.GetValue())
	metadataJSON, _, err := db.MarshalCreateMetadata(r.GetMetadata())
	if err != nil {
		return nil, err
	}

	queryParams := createObligationValueParams{
		ID:           parsedID,
		Name:         pgtypeText(oblName),
		NamespaceFqn: pgtypeText(normalizeNamespaceFQN(nsFQN)),
		Value:        value,
		Metadata:     metadataJSON,
	}

	row, err := c.queries.createObligationValue(ctx, queryParams)
	now := timestamppb.Now()
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	// Create triggers for obligation value if provided
	triggers := make([]*policy.ObligationTrigger, len(r.GetTriggers()))
	if len(r.GetTriggers()) > 0 {
		for i, trigger := range r.GetTriggers() {
			createdTrigger, err := c.CreateObligationTrigger(ctx, &obligations.AddObligationTriggerRequest{
				ObligationValue: &common.IdFqnIdentifier{Id: row.ID},
				Action:          trigger.GetAction(),
				AttributeValue:  trigger.GetAttributeValue(),
				Context:         trigger.GetContext(),
			})
			if err != nil {
				return nil, err
			}
			triggers[i] = createdTrigger
		}
	}

	namespace := &policy.Namespace{}
	if err := unmarshalNamespace(row.Namespace, namespace); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation namespace: %w", err)
	}

	metadata := &common.Metadata{}
	if err := unmarshalMetadata(row.Metadata, metadata); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation metadata: %w", err)
	}

	metadata.CreatedAt = now
	metadata.UpdatedAt = now

	name := row.Name
	nsFQN = namespace.GetFqn()
	obl := &policy.Obligation{
		Id:        row.ObligationID,
		Name:      name,
		Namespace: namespace,
		Fqn:       identifier.BuildOblFQN(nsFQN, name),
	}

	return &policy.ObligationValue{
		Id:         row.ID,
		Obligation: obl,
		Value:      value,
		Metadata:   metadata,
		Triggers:   triggers,
		Fqn:        identifier.BuildOblValFQN(nsFQN, name, value),
	}, nil
}

func (c PolicyDBClient) GetObligationValue(ctx context.Context, r *obligations.GetObligationValueRequest) (*policy.ObligationValue, error) {
	id := r.GetId()
	useID := len(id) > 0
	parsedID := pgtypeUUID(id)
	idIsValid := parsedID.Valid

	if useID && !idIsValid {
		return nil, db.ErrUUIDInvalid
	}

	nsFQN, oblName, oblVal := identifier.BreakOblValFQN(r.GetFqn())
	queryParams := getObligationValueParams{
		ID:           parsedID,
		Name:         pgtypeText(oblName),
		Value:        pgtypeText(oblVal),
		NamespaceFqn: pgtypeText(normalizeNamespaceFQN(nsFQN)),
	}

	row, err := c.queries.getObligationValue(ctx, queryParams)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	namespace := &policy.Namespace{}
	if err := unmarshalNamespace(row.Namespace, namespace); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation namespace: %w", err)
	}

	metadata := &common.Metadata{}
	if err := unmarshalMetadata(row.Metadata, metadata); err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation metadata: %w", err)
	}

	triggers, err := unmarshalObligationTriggers(row.Triggers)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal obligation triggers: %w", err)
	}

	name := row.Name
	value := row.Value
	nsFQN = namespace.GetFqn()
	obl := &policy.Obligation{
		Id:        row.ObligationID,
		Name:      name,
		Namespace: namespace,
		Fqn:       identifier.BuildOblFQN(nsFQN, name),
	}

	return &policy.ObligationValue{
		Id:         row.ID,
		Obligation: obl,
		Value:      value,
		Metadata:   metadata,
		Triggers:   triggers,
		Fqn:        identifier.BuildOblValFQN(nsFQN, name, value),
	}, nil
}

func (c PolicyDBClient) GetObligationValuesByFQNs(ctx context.Context, r *obligations.GetObligationValuesByFQNsRequest) ([]*policy.ObligationValue, error) {
	nsFQNs := make([]string, 0, len(r.GetFqns()))
	oblNames := make([]string, 0, len(r.GetFqns()))
	oblVals := make([]string, 0, len(r.GetFqns()))
	for _, fqn := range r.GetFqns() {
		nsFQN, oblName, oblVal := identifier.BreakOblValFQN(fqn)
		nsFQNs = append(nsFQNs, normalizeNamespaceFQN(nsFQN))
		oblNames = append(oblNames, oblName)
		oblVals = append(oblVals, oblVal)
	}

	queryParams := getObligationValuesByFQNsParams{
		NamespaceFqns: nsFQNs,
		Names:         oblNames,
		Values:        oblVals,
	}

	list, err := c.queries.getObligationValuesByFQNs(ctx, queryParams)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	vals := make([]*policy.ObligationValue, len(list))

	for i, r := range list {
		metadata := &common.Metadata{}
		if err = unmarshalMetadata(r.Metadata, metadata); err != nil {
			return nil, err
		}

		namespace := &policy.Namespace{}
		if err := unmarshalNamespace(r.Namespace, namespace); err != nil {
			return nil, fmt.Errorf("failed to unmarshal obligation namespace: %w", err)
		}

		triggers, err := unmarshalObligationTriggers(r.Triggers)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal obligation triggers: %w", err)
		}

		name := r.Name
		value := r.Value
		nsFQN := namespace.GetFqn()
		obl := &policy.Obligation{
			Id:        r.ObligationID,
			Name:      name,
			Namespace: namespace,
			Fqn:       identifier.BuildOblFQN(nsFQN, name),
		}

		vals[i] = &policy.ObligationValue{
			Id:         r.ID,
			Value:      value,
			Metadata:   metadata,
			Obligation: obl,
			Triggers:   triggers,
			Fqn:        identifier.BuildOblValFQN(nsFQN, name, value),
		}
	}

	return vals, nil
}

func (c PolicyDBClient) UpdateObligationValue(ctx context.Context, r *obligations.UpdateObligationValueRequest) (*policy.ObligationValue, error) {
	id := r.GetId()
	value := strings.ToLower(r.GetValue())
	oblVal, err := c.GetObligationValue(ctx, &obligations.GetObligationValueRequest{Id: id})
	if err != nil {
		return nil, err
	}
	if value == "" {
		value = oblVal.GetValue()
	}
	metadataJSON, metadata, err := db.MarshalUpdateMetadata(r.GetMetadata(), r.GetMetadataUpdateBehavior(), func() (*common.Metadata, error) {
		return oblVal.GetMetadata(), nil
	})
	if err != nil {
		return nil, err
	}

	count, err := c.queries.updateObligationValue(ctx, updateObligationValueParams{
		ID:       id,
		Value:    pgtypeText(value),
		Metadata: metadataJSON,
	})
	now := timestamppb.Now()
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if count == 0 {
		return nil, db.ErrNotFound
	}
	if metadata == nil {
		metadata = &common.Metadata{}
	}
	metadata.CreatedAt = oblVal.GetMetadata().GetCreatedAt()
	metadata.UpdatedAt = now

	// Update triggers for obligation value if provided
	triggers := oblVal.GetTriggers()
	if len(r.GetTriggers()) > 0 {
		// Delete all existing triggers for this obligation value
		_, err := c.queries.deleteAllObligationTriggersForValue(ctx, id)
		if err != nil {
			return nil, db.WrapIfKnownInvalidQueryErr(err)
		}

		// Create new triggers
		triggers = make([]*policy.ObligationTrigger, len(r.GetTriggers()))
		for i, trigger := range r.GetTriggers() {
			createdTrigger, err := c.CreateObligationTrigger(ctx, &obligations.AddObligationTriggerRequest{
				ObligationValue: &common.IdFqnIdentifier{Id: id},
				Action:          trigger.GetAction(),
				AttributeValue:  trigger.GetAttributeValue(),
				Context:         trigger.GetContext(),
			})
			if err != nil {
				return nil, err
			}
			triggers[i] = createdTrigger
		}
	}

	obl := oblVal.GetObligation()
	name := obl.GetName()
	namespace := obl.GetNamespace()
	nsFQN := namespace.GetFqn()
	obl.Fqn = identifier.BuildOblFQN(nsFQN, name)
	return &policy.ObligationValue{
		Id:         id,
		Value:      value,
		Metadata:   metadata,
		Obligation: obl,
		Triggers:   triggers,
		Fqn:        identifier.BuildOblValFQN(nsFQN, name, value),
	}, nil
}

func (c PolicyDBClient) DeleteObligationValue(ctx context.Context, r *obligations.DeleteObligationValueRequest) (*policy.ObligationValue, error) {
	deleted, _, err := c.deleteObligationValueWithOwnership(ctx, r)
	return deleted, err
}

func (c PolicyDBClient) DeleteObligationValueWithAudit(ctx context.Context, r *obligations.DeleteObligationValueRequest) (*policy.ObligationValue, []string, error) {
	return runAuditMutation(ctx, &c, func(tx *PolicyDBClient) (*policy.ObligationValue, []string, error) {
		return tx.deleteObligationValueWithOwnership(ctx, r)
	})
}

func (c PolicyDBClient) deleteObligationValueWithOwnership(ctx context.Context, r *obligations.DeleteObligationValueRequest) (*policy.ObligationValue, []string, error) {
	if id := r.GetId(); id != "" && !pgtypeUUID(id).Valid {
		return nil, nil, db.ErrUUIDInvalid
	}
	nsFQN, oblName, valName := identifier.BreakOblValFQN(r.GetFqn())
	queryParams := deleteObligationValueParams{
		ID:           pgtypeText(r.GetId()),
		NamespaceFqn: pgtypeText(normalizeNamespaceFQN(nsFQN)),
		Name:         pgtypeText(oblName),
		Value:        pgtypeText(valName),
	}

	row, err := c.queries.deleteObligationValue(ctx, queryParams)
	if err != nil {
		return nil, nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if row.ID == "" {
		return nil, nil, db.ErrNotFound
	}

	return &policy.ObligationValue{
		Id: row.ID,
	}, []string{namespaceAuditFQN(row.NamespaceName)}, nil
}

// ********************************************
// ! Obligation Triggers
// ********************************************

func (c PolicyDBClient) GetObligationTrigger(ctx context.Context, r *obligations.GetObligationTriggerRequest) (*policy.ObligationTrigger, error) {
	id := r.GetId()
	row, err := c.queries.getObligationTrigger(ctx, id)
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	return hydrateObligationTrigger(row.Trigger, row.Metadata)
}

func (c PolicyDBClient) CreateObligationTrigger(ctx context.Context, r *obligations.AddObligationTriggerRequest) (*policy.ObligationTrigger, error) {
	metadataJSON, _, err := db.MarshalCreateMetadata(r.GetMetadata())
	if err != nil {
		return nil, err
	}

	var oblValReq *obligations.GetObligationValueRequest
	if r.GetObligationValue().GetId() != "" {
		oblValReq = &obligations.GetObligationValueRequest{
			Id: r.GetObligationValue().GetId(),
		}
	} else {
		oblValReq = &obligations.GetObligationValueRequest{
			Fqn: r.GetObligationValue().GetFqn(),
		}
	}

	oblVal, err := c.GetObligationValue(ctx, oblValReq)
	if err != nil {
		return nil, fmt.Errorf("failed to get obligation value: %w", err)
	}
	triggerNamespaceID, err := c.getAttributeValueNamespaceID(ctx, r.GetAttributeValue())
	if err != nil {
		return nil, err
	}

	actionID, err := c.resolveObligationTriggerActionID(ctx, r.GetAction(), triggerNamespaceID)
	if err != nil {
		return nil, err
	}

	err = c.validateObligationTriggerSourceNamespace(ctx, triggerNamespaceID, actionID)
	if err != nil {
		return nil, err
	}

	params := createObligationTriggerParams{
		ObligationValueID: pgtypeUUID(oblVal.GetId()),
		ActionID:          pgtypeUUID(actionID),
		AttributeValueID:  pgtypeUUID(r.GetAttributeValue().GetId()),
		AttributeValueFqn: pgtypeText(r.GetAttributeValue().GetFqn()),
		ClientID:          pgtypeText(r.GetContext().GetPep().GetClientId()),
		Metadata:          metadataJSON,
	}
	row, err := c.queries.createObligationTrigger(ctx, params)
	if err != nil {
		wrappedErr := db.WrapIfKnownInvalidQueryErr(err)
		if errors.Is(wrappedErr, db.ErrNotNullViolation) {
			return nil, errors.Join(db.ErrInvalidOblTriParam, wrappedErr)
		}
		return nil, wrappedErr
	}

	return hydrateObligationTrigger(row.Trigger, row.Metadata)
}

func (c PolicyDBClient) resolveObligationTriggerActionID(ctx context.Context, action *common.IdNameIdentifier, actionNamespaceID string) (string, error) {
	actionID := action.GetId()
	if actionID != "" {
		return actionID, nil
	}

	actionName := strings.ToLower(action.GetName())
	if actionName == "" {
		// this shouldnt happen due to proto validation, but just in case
		return "", errors.Join(
			db.ErrMissingValue,
			errors.New("action identifier must include either id or name"),
		)
	}

	createdOrListedActions, err := c.queries.createOrListActionsByNameInNamespace(ctx, createOrListActionsByNameInNamespaceParams{
		ActionNames: []string{actionName},
		NamespaceID: actionNamespaceID,
	})
	if err != nil {
		return "", db.WrapIfKnownInvalidQueryErr(
			errors.Join(db.ErrMissingValue, fmt.Errorf("failed to create or list action names [%v]: %w", actionName, err)),
		)
	}
	if len(createdOrListedActions) == 0 {
		return "", db.WrapIfKnownInvalidQueryErr(
			errors.Join(db.ErrMissingValue, fmt.Errorf("failed to create or list action names [%v]", actionName)),
		)
	}

	return createdOrListedActions[0].ID, nil
}

func (c PolicyDBClient) getAttributeValueNamespaceID(ctx context.Context, attributeValue *common.IdFqnIdentifier) (string, error) {
	var attributeValueIdentifier any
	if attributeValue.GetId() != "" {
		attributeValueIdentifier = &attributes.GetAttributeValueRequest_ValueId{ValueId: attributeValue.GetId()}
	} else {
		attributeValueIdentifier = &attributes.GetAttributeValueRequest_Fqn{Fqn: attributeValue.GetFqn()}
	}

	av, err := c.GetAttributeValue(ctx, attributeValueIdentifier)
	if err != nil {
		return "", db.WrapIfKnownInvalidQueryErr(err)
	}
	attr, err := c.GetAttribute(ctx, av.GetAttribute().GetId())
	if err != nil {
		return "", db.WrapIfKnownInvalidQueryErr(err)
	}

	return attr.GetNamespace().GetId(), nil
}

// validateObligationTriggerSourceNamespace ensures that the action belongs to the
// same namespace as the attribute value that anchors the trigger.
func (c PolicyDBClient) validateObligationTriggerSourceNamespace(
	ctx context.Context,
	triggerNamespaceID string,
	actionID string,
) error {
	actionRows, err := c.queries.getActionsByIDs(ctx, []string{actionID})
	if err != nil {
		return db.WrapIfKnownInvalidQueryErr(err)
	}
	if len(actionRows) == 0 {
		return errors.Join(db.ErrNotFound, fmt.Errorf("action [%s] was not found", actionID))
	}
	a := actionRows[0]
	actionNsID := UUIDToString(a.NamespaceID)
	if actionNsID != triggerNamespaceID {
		return errors.Join(db.ErrNamespaceMismatch,
			fmt.Errorf("action [%s] namespace [%s] does not match the attribute value namespace [%s]", a.ID, actionNsID, triggerNamespaceID))
	}

	return nil
}

func (c PolicyDBClient) DeleteObligationTrigger(ctx context.Context, r *obligations.RemoveObligationTriggerRequest) (*policy.ObligationTrigger, error) {
	id, err := c.queries.deleteObligationTrigger(ctx, r.GetId())
	if err != nil {
		return nil, db.WrapIfKnownInvalidQueryErr(err)
	}
	if id == "" {
		return nil, db.ErrNotFound
	}

	return &policy.ObligationTrigger{
		Id: id,
	}, nil
}

func (c PolicyDBClient) ListObligationTriggers(ctx context.Context, r *obligations.ListObligationTriggersRequest) ([]*policy.ObligationTrigger, *policy.PageResponse, error) {
	limit, offset := c.getRequestedLimitOffset(r.GetPagination())

	maxLimit := c.listCfg.limitMax
	if maxLimit > 0 && limit > maxLimit {
		return nil, nil, db.ErrListLimitTooLarge
	}

	rows, err := c.queries.listObligationTriggers(ctx, listObligationTriggersParams{
		NamespaceID:  pgtypeUUID(r.GetNamespaceId()),
		NamespaceFqn: pgtypeText(normalizeNamespaceFQN(r.GetNamespaceFqn())),
		Offset:       offset,
		Limit:        limit,
	})
	if err != nil {
		return nil, nil, db.WrapIfKnownInvalidQueryErr(err)
	}

	var result []*policy.ObligationTrigger
	for _, row := range rows {
		obligationTrigger, err := hydrateObligationTrigger(row.Trigger, row.Metadata)
		if err != nil {
			return nil, nil, err
		}

		result = append(result, obligationTrigger)
	}

	var total int32
	var nextOffset int32
	if len(rows) > 0 {
		total = int32(rows[0].Total)
		nextOffset = getNextOffset(offset, limit, total)
	}

	pageResult := &policy.PageResponse{
		CurrentOffset: offset,
		Total:         total,
		NextOffset:    nextOffset,
	}

	return result, pageResult, nil
}
