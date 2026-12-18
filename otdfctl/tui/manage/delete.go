package manage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/dynamicvaluemapping"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
)

type deletePolicyHandler interface {
	DeleteSubjectMapping(context.Context, string) (*policy.SubjectMapping, error)
	DeleteSubjectConditionSet(context.Context, string) error
	ListSubjectMappings(context.Context, int32, int32, string, string, handlers.SortOption) (*subjectmapping.ListSubjectMappingsResponse, error)
	ListDynamicValueMappings(context.Context, int32, int32, string, string, handlers.SortOption) (*dynamicvaluemapping.ListDynamicValueMappingsResponse, error)
}

var errLinkedCondition = errors.New("subject condition set is linked to a mapping")
var errMappingInventory = errors.New("could not verify mapping inventory before deletion")

func (p *policyPlan) prepareDelete() error {
	if err := p.validateDeleteTarget(); err != nil {
		return err
	}
	// Freeze the identity the user must type; use the snapshot again to check links.
	target := *p.target
	p.target = &target
	kind := "subject mapping"
	if target.Kind == "condition" {
		kind = "subject condition set"
	}
	p.form = huh.NewForm(huh.NewGroup(huh.NewInput().
		Title(fmt.Sprintf("Type the %s ID exactly to continue", kind)).
		Description("ID: " + target.ID).
		Value(&p.deleteID).
		Validate(func(id string) error { return validateDeleteID(id, target.ID) })))
	return nil
}

func validateDeleteID(typed, expected string) error {
	if typed != expected {
		return errors.New("ID does not match")
	}
	return nil
}

func (p *policyPlan) validateDeleteTarget() error {
	t := p.target
	if p.snapshot == nil || len(p.snapshot.Warnings) != 0 || t == nil || t.Ref == "" || !clean(t.ID) || !oneOf(t.Kind, "mapping", "condition") {
		return errInvalid
	}
	stored := p.node(t.Ref, t.Kind)
	if stored == nil || stored.ID != t.ID || stored.NamespaceID != t.NamespaceID {
		return errInvalid
	}
	if t.Kind == "condition" {
		// Conditions have only mapping links. Also check from the mapping side so
		// a missing backlink in the snapshot cannot make a linked set look unused.
		if stored.DynamicUse || len(stored.Links) != 0 {
			return errLinkedCondition
		}
		for _, n := range p.snapshot.Nodes {
			if n != nil && n.Kind == "mapping" && slices.Contains(n.Links, t.Ref) {
				return errLinkedCondition
			}
		}
		return nil
	}
	for _, ref := range stored.Links {
		n := p.snapshot.Nodes[ref]
		if n == nil || n.Ref != ref || !clean(n.ID) || !oneOf(n.Kind, "value", "condition", "action") {
			return errInvalid
		}
	}
	return nil
}

func (p *policyPlan) deletePreview() string {
	t := p.target
	namespace := "global"
	if t.NamespaceID != "" {
		namespace = t.NamespaceID
	}
	if t.Kind == "condition" {
		return fmt.Sprintf("Permanently delete subject condition set %q (namespace: %q).\nNo subject mappings or dynamic value mappings reference this set in the loaded inventory. All conditions in the set will be removed.\nStatic and dynamic mapping references are checked before deletion. Avoid concurrent mapping changes: a reference added after the check could be deleted too.", t.ID, namespace)
	}
	lines := []string{fmt.Sprintf("Permanently delete subject mapping %q (namespace: %q).", t.ID, namespace),
		"Subjects may lose access granted by this mapping. The linked attribute value, condition set, and actions are not deleted."}
	for _, ref := range p.snapshot.Nodes[t.Ref].Links {
		n := p.snapshot.Nodes[ref]
		label, name := n.Label, "Action"
		switch n.Kind {
		case "value":
			name = "Attribute value"
			if n.FQN != "" {
				label = n.FQN
			}
		case "condition":
			name = "Condition set"
		}
		lines = append(lines, fmt.Sprintf("%s: %q (%q)", name, label, n.ID))
	}
	return strings.Join(lines, "\n")
}

func (p *policyPlan) applyDelete(ctx context.Context, h deletePolicyHandler) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := p.target.ID
	if p.target.Kind == "mapping" {
		_, err := h.DeleteSubjectMapping(ctx, id)
		return err
	}
	// The standard condition-set delete cascades to both mapping types. Their
	// references can change after the snapshot loads, so verify both inventories
	// immediately before deletion. This is not atomic with the delete RPC.
	if err := checkMappingReferences(ctx, id, false, func(offset int32) ([]*policy.DynamicValueMapping, *policy.PageResponse, error) {
		r, err := h.ListDynamicValueMappings(ctx, 0, offset, "", "", handlers.SortOption{})
		return r.GetDynamicValueMappings(), r.GetPagination(), err
	}); err != nil {
		return err
	}
	if err := checkMappingReferences(ctx, id, true, func(offset int32) ([]*policy.SubjectMapping, *policy.PageResponse, error) {
		r, err := h.ListSubjectMappings(ctx, 0, offset, "", "", handlers.SortOption{})
		return r.GetSubjectMappings(), r.GetPagination(), err
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return h.DeleteSubjectConditionSet(ctx, id)
}

type conditionLink interface {
	GetId() string
	GetSubjectConditionSet() *policy.SubjectConditionSet
}

func checkMappingReferences[T conditionLink](ctx context.Context, id string, requiresSet bool, list func(int32) ([]T, *policy.PageResponse, error)) error {
	seen := make(map[string]bool)
	var offset, total int32
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		mappings, page, err := list(offset)
		if err != nil || page == nil || page.GetCurrentOffset() != offset || (offset != 0 && page.GetTotal() != total) {
			return errMappingInventory
		}
		total = page.GetTotal()
		end := int64(offset) + int64(len(mappings))
		next := page.GetNextOffset()
		if end > int64(total) || (next == 0 && end != int64(total)) || (next != 0 && (len(mappings) == 0 || int64(next) != end || next >= total)) {
			return errMappingInventory
		}
		for _, mapping := range mappings {
			mappingID := mapping.GetId()
			set := mapping.GetSubjectConditionSet()
			if mappingID == "" || seen[mappingID] || (set.GetId() == "" && (requiresSet || set != nil)) {
				return errMappingInventory
			}
			if set.GetId() == id {
				return errLinkedCondition
			}
			seen[mappingID] = true
		}
		if next == 0 {
			return nil
		}
		offset = next
	}
}
