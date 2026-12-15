package manage

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/lib/identifier"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type policyHandler interface {
	deletePolicyHandler
	CreateNamespace(context.Context, string, *common.MetadataMutable) (*policy.Namespace, error)
	UpdateNamespace(context.Context, string, *common.MetadataMutable, common.MetadataUpdateEnum) (*policy.Namespace, error)
	CreateAttribute(context.Context, string, string, string, []string, *common.MetadataMutable, *wrapperspb.BoolValue) (*policy.Attribute, error)
	UpdateAttribute(context.Context, string, *common.MetadataMutable, common.MetadataUpdateEnum) (*policy.Attribute, error)
	CreateAttributeValue(context.Context, string, string, *common.MetadataMutable) (*policy.Value, error)
	UpdateAttributeValue(context.Context, string, *common.MetadataMutable, common.MetadataUpdateEnum) (*policy.Value, error)
	CreateNewSubjectMapping(context.Context, string, []*policy.Action, string, *subjectmapping.SubjectConditionSetCreate, *common.MetadataMutable, string) (*policy.SubjectMapping, error)
	UpdateSubjectMapping(context.Context, string, string, []*policy.Action, *common.MetadataMutable, common.MetadataUpdateEnum) (*policy.SubjectMapping, error)
	CreateSubjectConditionSet(context.Context, []*policy.SubjectSet, *common.MetadataMutable, string) (*policy.SubjectConditionSet, error)
	UpdateSubjectConditionSet(context.Context, string, []*policy.SubjectSet, *common.MetadataMutable, common.MetadataUpdateEnum) (*policy.SubjectConditionSet, error)
	AssignKeyToAttributeNamespace(context.Context, string, string) (*namespaces.NamespaceKey, error)
	RemoveKeyFromAttributeNamespace(context.Context, string, string) error
	AssignKeyToAttribute(context.Context, string, string) (*attributes.AttributeKey, error)
	RemoveKeyFromAttribute(context.Context, string, string) error
	AssignKeyToAttributeValue(context.Context, string, string) (*attributes.ValueKey, error)
	RemoveKeyFromAttributeValue(context.Context, string, string) error
}

type policyPlan struct {
	operation                                                    string
	target                                                       *console.Node
	snapshot                                                     *console.Snapshot
	form                                                         *huh.Form
	name, rule, parent, value, condition, action, namespace, key string
	selector, operator, values                                   string
	labelKey, labelValue, change                                 string
	deleteID                                                     string
	actionRefs                                                   []string
}

const globalOption = "Global (legacy deployments)"

func inventoryLabel(n *console.Node) string {
	label := n.Label
	switch {
	case (n.Kind == "value" || n.Kind == "attribute") && n.FQN != "":
		label = strings.TrimPrefix(n.FQN, "https://")
		label = strings.Replace(label, "/attr/", " / ", 1)
		label = strings.Replace(label, "/value/", " / ", 1)
	case label == "" || label == n.ID:
		label = ansi.Truncate(n.ID, 9, "…")
	case n.Kind == "condition":
		if strings.HasSuffix(label, " / "+n.ID) {
			label = strings.TrimSuffix(label, n.ID) + ansi.Truncate(n.ID, 9, "…")
		} else {
			label += " (" + ansi.Truncate(n.ID, 13, "…") + ")"
		}
	}
	// Keep the leaf visible even on long qualified paths.
	if width := ansi.StringWidth(label); width > 48 {
		label = ansi.Truncate(label, 22, "…") + ansi.Cut(label, width-26, width)
	}
	return label
}

func inventorySelect(title string, nodes []*console.Node, dest *string, allowGlobal bool) *huh.Select[string] {
	opts := make([]huh.Option[string], 0, len(nodes)+1)
	counts := make(map[string]int, len(nodes))
	if allowGlobal {
		opts = append(opts, huh.NewOption(globalOption, ""))
		counts[globalOption]++
	}
	start := len(opts)
	for _, n := range nodes {
		label := inventoryLabel(n)
		counts[label]++
		opts = append(opts, huh.NewOption(label, n.Ref))
	}
	// Reserve literal labels as well as generated ones, even when IDs share a prefix.
	for i, n := range nodes {
		opt := &opts[start+i]
		if counts[opt.Key] > 1 {
			id := n.ID
			if width := ansi.StringWidth(id); width > 8 {
				id = "…" + ansi.Cut(id, width-8, width)
			}
			key := opt.Key + " (" + id + ")"
			for j := i + 1; counts[key] != 0; j++ {
				key = fmt.Sprintf("%s (#%d)", opt.Key, j)
			}
			counts[key]++
			opt.Key = key
		}
	}
	// Height includes the title. Set it after Value to scroll to the default.
	return huh.NewSelect[string]().Title(title).Options(opts...).Value(dest).Height(1 + min(3, len(opts)))
}

func newPolicyPlan(operation string, target *console.Node, s *console.Snapshot) (*policyPlan, error) {
	if s == nil {
		return nil, errInvalid
	}
	if target != nil {
		stored := s.Nodes[target.Ref]
		if stored == nil || stored.Ref != target.Ref || stored.Kind != target.Kind || stored.ID != target.ID {
			return nil, errInvalid
		}
		target = stored
	}
	p := &policyPlan{operation: operation, target: target, snapshot: s, rule: handlers.AttributeRuleAllOf, operator: handlers.SubjectMappingOperatorIn, change: "label"}
	var fields []huh.Field
	selectNode := func(kind, title string, dest *string, eligible func(*console.Node) bool) error {
		var nodes []*console.Node
		for _, n := range s.Nodes {
			if n != nil && n.Kind == kind && n.Ref != "" && n.ID != "" && (eligible == nil || eligible(n)) {
				nodes = append(nodes, n)
			}
		}
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Label == nodes[j].Label {
				return nodes[i].Ref < nodes[j].Ref
			}
			return nodes[i].Label < nodes[j].Label
		})
		if len(nodes) == 0 {
			return errInvalid
		}
		*dest = nodes[0].Ref
		if target != nil && target.Kind == kind {
			for _, n := range nodes {
				if n.Ref == target.Ref {
					*dest = n.Ref
					break
				}
			}
		}
		field := inventorySelect(title, nodes, dest, false)
		if operation == "create:mapping" && oneOf(kind, "value", "condition", "action") {
			field.Validate(func(ref string) error {
				n := p.node(ref, kind)
				if n == nil || !p.mappingNamespaceMatches(kind, n) {
					return errors.New("choose an item compatible with the selected namespace")
				}
				return nil
			})
		}
		fields = append(fields, field)
		return nil
	}
	selectNamespace := func() {
		nodes := make([]*console.Node, 0)
		for _, n := range s.Nodes {
			if n != nil && n.Kind == "namespace" && n.Ref != "" && n.ID != "" {
				nodes = append(nodes, n)
			}
		}
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Label == nodes[j].Label {
				return nodes[i].Ref < nodes[j].Ref
			}
			return nodes[i].Label < nodes[j].Label
		})
		for _, n := range nodes {
			if target != nil && target.Ref == n.Ref {
				p.namespace = n.Ref
			}
		}
		fields = append(fields, inventorySelect("Namespace", nodes, &p.namespace, true))
	}
	input := func(title string, dest *string) {
		fields = append(fields, huh.NewInput().Title(title).Value(dest).Validate(func(value string) error {
			if !clean(value) {
				return errors.New("enter a value without surrounding whitespace or control characters")
			}
			if dest == &p.name && !validPolicyName(operation, value) {
				return errors.New("enter a valid namespace, name, or value")
			}
			if dest == &p.values && !validComparisonValues(value) {
				return errors.New("enter nonempty comma-separated comparison values")
			}
			return nil
		}))
	}
	switch operation {
	case "delete":
		if err := p.prepareDelete(); err != nil {
			return nil, err
		}
		return p, nil
	case "create:namespace":
		input("Namespace name", &p.name)
	case "create:attribute":
		if err := selectNode("namespace", "Namespace", &p.parent, nil); err != nil {
			return nil, err
		}
		input("Attribute name", &p.name)
		fields = append(fields, huh.NewSelect[string]().Title("Rule").Options(huh.NewOption("All of", handlers.AttributeRuleAllOf), huh.NewOption("Any of", handlers.AttributeRuleAnyOf), huh.NewOption("Hierarchy", handlers.AttributeRuleHierarchy)).Value(&p.rule))
	case "create:value":
		if err := selectNode("attribute", "Attribute", &p.parent, nil); err != nil {
			return nil, err
		}
		input("Value", &p.name)
	case "create:condition":
		selectNamespace()
		input("Subject selector", &p.selector)
		fields = append(fields, huh.NewSelect[string]().Title("Operator").Options(huh.NewOption("IN", handlers.SubjectMappingOperatorIn), huh.NewOption("NOT_IN", handlers.SubjectMappingOperatorNotIn), huh.NewOption("IN_CONTAINS", handlers.SubjectMappingOperatorInContains)).Value(&p.operator))
		input("Comparison values (comma-separated)", &p.values)
	case "create:mapping":
		selectNamespace()
		if err := selectNode("value", "Attribute value", &p.value, nil); err != nil {
			return nil, err
		}
		if err := selectNode("condition", "Subject condition set", &p.condition, nil); err != nil {
			return nil, err
		}
		if err := selectNode("action", "Action", &p.action, nil); err != nil {
			return nil, err
		}
	case "update":
		if target == nil || target.ID == "" || !oneOf(target.Kind, "namespace", "attribute", "value", "mapping", "condition") {
			return nil, errInvalid
		}
		if target.Kind == "mapping" || target.Kind == "condition" {
			choices := []huh.Option[string]{huh.NewOption("Merge a metadata label", "label")}
			hasCondition, hasAction := false, false
			if target.Kind == "condition" {
				choices = append(choices, huh.NewOption("Replace the entire condition set", "sets"))
			} else {
				for _, n := range s.Nodes {
					if n == nil || n.Ref == "" || n.ID == "" || n.NamespaceID != target.NamespaceID {
						continue
					}
					if n.Kind == "condition" {
						hasCondition = true
					}
					if n.Kind == "action" {
						hasAction = true
					}
				}
				if hasCondition {
					choices = append(choices, huh.NewOption("Change condition set", "condition"))
				}
				if hasAction {
					choices = append(choices, huh.NewOption("Replace all actions", "actions"))
				}
			}
			fields = append(fields, huh.NewSelect[string]().Title("Update").Options(choices...).Value(&p.change))
			groups := []*huh.Group{huh.NewGroup(fields...)}
			fields = nil
			input("Label key (merge)", &p.labelKey)
			input("Label value", &p.labelValue)
			groups = append(groups, huh.NewGroup(fields...).WithHideFunc(func() bool { return p.change != "label" }))
			fields = nil
			if target.Kind == "condition" {
				input("Subject selector", &p.selector)
				fields = append(fields, huh.NewSelect[string]().Title("Operator").Options(huh.NewOption("IN", handlers.SubjectMappingOperatorIn), huh.NewOption("NOT_IN", handlers.SubjectMappingOperatorNotIn), huh.NewOption("IN_CONTAINS", handlers.SubjectMappingOperatorInContains)).Value(&p.operator))
				input("Comparison values (comma-separated)", &p.values)
				groups = append(groups, huh.NewGroup(fields...).Title("Replace all conditions with one condition").WithHideFunc(func() bool { return p.change != "sets" }))
			} else {
				if hasCondition {
					if err := selectNode("condition", "New condition set", &p.condition, func(n *console.Node) bool { return n.NamespaceID == target.NamespaceID }); err != nil {
						return nil, err
					}
					groups = append(groups, huh.NewGroup(fields...).WithHideFunc(func() bool { return p.change != "condition" }))
				}
				var nodes []*console.Node
				for _, n := range s.Nodes {
					if n != nil && n.Kind == "action" && n.ID != "" && n.Ref != "" && n.NamespaceID == target.NamespaceID {
						nodes = append(nodes, n)
					}
				}
				sort.Slice(nodes, func(i, j int) bool {
					if nodes[i].Label == nodes[j].Label {
						return nodes[i].Ref < nodes[j].Ref
					}
					return nodes[i].Label < nodes[j].Label
				})
				if hasAction {
					options := make([]huh.Option[string], 0, len(nodes))
					for _, n := range nodes {
						options = append(options, huh.NewOption(fmt.Sprintf("%s (%s)", n.Label, n.ID), n.Ref))
					}
					multi := huh.NewMultiSelect[string]().Title("Select the complete replacement action list").Options(options...).Value(&p.actionRefs).Validate(func(refs []string) error {
						if len(refs) == 0 {
							return errors.New("select at least one action")
						}
						return nil
					})
					groups = append(groups, huh.NewGroup(multi).WithHideFunc(func() bool { return p.change != "actions" }))
				}
			}
			p.form = huh.NewForm(groups...)
			return p, nil
		}
		input("Label key (merge)", &p.labelKey)
		input("Label value", &p.labelValue)
	case "assign", "remove":
		if target == nil || target.ID == "" || !oneOf(target.Kind, "namespace", "attribute", "value") {
			return nil, errInvalid
		}
		linked := map[string]bool{}
		for _, ref := range target.Links {
			linked[ref] = true
		}
		if err := selectNode("key", "Key", &p.key, func(n *console.Node) bool {
			if operation == "remove" {
				return linked[n.Ref]
			}
			return !linked[n.Ref] && n.Status == "active"
		}); err != nil {
			return nil, err
		}
	default:
		return nil, errInvalid
	}
	p.form = huh.NewForm(huh.NewGroup(fields...))
	return p, nil
}

func validPolicyName(operation, name string) bool {
	if !clean(name) {
		return false
	}
	if operation == "create:namespace" {
		return len(name) <= 253 && (&identifier.FullyQualifiedAttribute{Namespace: name}).Validate() == nil
	}
	return (&identifier.FullyQualifiedAttribute{Namespace: "example.com", Name: name}).Validate() == nil
}

func validComparisonValues(values string) bool {
	for _, value := range strings.Split(values, ",") {
		if !clean(strings.TrimSpace(value)) {
			return false
		}
	}
	return true
}

func oneOf(value string, choices ...string) bool {
	for _, v := range choices {
		if value == v {
			return true
		}
	}
	return false
}
func (p *policyPlan) Form() *huh.Form { return p.form }
func (p *policyPlan) node(ref, kind string) *console.Node {
	n := p.snapshot.Nodes[ref]
	if n == nil || n.Kind != kind || n.ID == "" || n.Ref != ref {
		return nil
	}
	return n
}
func (p *policyPlan) namespaceID() string {
	if p.namespace == "" {
		return ""
	}
	return p.node(p.namespace, "namespace").ID
}

func (p *policyPlan) namespaceLabel() string {
	if p.namespace == "" {
		return "global"
	}
	n := p.node(p.namespace, "namespace")
	return fmt.Sprintf("%s (%s)", n.Label, n.ID)
}

// Namespace matching mirrors the service: global mappings can reference a value
// from any namespace, but their condition and actions must themselves be global.
func (p *policyPlan) mappingNamespaceMatches(kind string, n *console.Node) bool {
	if p.namespace != "" && p.node(p.namespace, "namespace") == nil {
		return false
	}
	ns := p.namespaceID()
	return kind == "value" && ns == "" || n.NamespaceID == ns
}

func (p *policyPlan) validate() error {
	if p.snapshot == nil || len(p.snapshot.Warnings) != 0 {
		return errInvalid
	}
	switch p.operation {
	case "delete":
		if err := p.validateDeleteTarget(); err != nil {
			return err
		}
		return validateDeleteID(p.deleteID, p.target.ID)
	case "create:namespace":
		if !validPolicyName(p.operation, p.name) {
			return errInvalid
		}
	case "create:attribute":
		if !validPolicyName(p.operation, p.name) || p.node(p.parent, "namespace") == nil || !oneOf(p.rule, handlers.AttributeRuleAllOf, handlers.AttributeRuleAnyOf, handlers.AttributeRuleHierarchy) {
			return errInvalid
		}
	case "create:value":
		if !validPolicyName(p.operation, p.name) || p.node(p.parent, "attribute") == nil {
			return errInvalid
		}
	case "create:condition":
		if (p.namespace != "" && p.node(p.namespace, "namespace") == nil) || !clean(p.selector) || !oneOf(p.operator, handlers.SubjectMappingOperatorIn, handlers.SubjectMappingOperatorNotIn, handlers.SubjectMappingOperatorInContains) {
			return errInvalid
		}
		if !validComparisonValues(p.values) {
			return errInvalid
		}
	case "create:mapping":
		value, condition, action := p.node(p.value, "value"), p.node(p.condition, "condition"), p.node(p.action, "action")
		if value == nil || condition == nil || action == nil || (p.namespace != "" && p.node(p.namespace, "namespace") == nil) ||
			!p.mappingNamespaceMatches("value", value) || !p.mappingNamespaceMatches("condition", condition) || !p.mappingNamespaceMatches("action", action) {
			return errInvalid
		}
	case "update":
		if p.target == nil || p.target.ID == "" || !oneOf(p.target.Kind, "namespace", "attribute", "value", "mapping", "condition") {
			return errInvalid
		}
		switch p.change {
		case "label":
			if !clean(p.labelKey) || !clean(p.labelValue) {
				return errInvalid
			}
		case "sets":
			if p.target.Kind != "condition" || !clean(p.selector) || !oneOf(p.operator, handlers.SubjectMappingOperatorIn, handlers.SubjectMappingOperatorNotIn, handlers.SubjectMappingOperatorInContains) || !validComparisonValues(p.values) {
				return errInvalid
			}
		case "condition":
			if p.target.Kind != "mapping" || p.node(p.condition, "condition") == nil || p.node(p.condition, "condition").NamespaceID != p.target.NamespaceID {
				return errInvalid
			}
		case "actions":
			if p.target.Kind != "mapping" || len(p.actionRefs) == 0 {
				return errInvalid
			}
			seen := map[string]bool{}
			for _, ref := range p.actionRefs {
				if p.node(ref, "action") == nil || p.node(ref, "action").NamespaceID != p.target.NamespaceID || seen[ref] {
					return errInvalid
				}
				seen[ref] = true
			}
		default:
			return errInvalid
		}
	case "assign", "remove":
		k := p.node(p.key, "key")
		if p.target == nil || p.target.ID == "" || !oneOf(p.target.Kind, "namespace", "attribute", "value") || k == nil {
			return errInvalid
		}
		linked := false
		for _, ref := range p.target.Links {
			if ref == k.Ref {
				linked = true
				break
			}
		}
		if (p.operation == "assign" && (linked || k.Status != "active")) || (p.operation == "remove" && !linked) {
			return errInvalid
		}
	default:
		return errInvalid
	}
	return nil
}

func (p *policyPlan) Preview() (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	switch p.operation {
	case "delete":
		return p.deletePreview(), nil
	case "create:namespace":
		return fmt.Sprintf("Create namespace %q", p.name), nil
	case "create:attribute":
		return fmt.Sprintf("Create attribute %q under %s (%s); rule %s", p.name, p.node(p.parent, "namespace").Label, p.node(p.parent, "namespace").ID, p.rule), nil
	case "create:value":
		return fmt.Sprintf("Create value %q under %s (%s)", p.name, p.node(p.parent, "attribute").Label, p.node(p.parent, "attribute").ID), nil
	case "create:condition":
		return fmt.Sprintf("Create condition set in %s: %s %s %s", p.namespaceLabel(), p.selector, p.operator, p.values), nil
	case "create:mapping":
		return fmt.Sprintf("Create mapping: value %s (%s), condition %s (%s), action %s (%s), namespace %s", p.node(p.value, "value").Label, p.node(p.value, "value").ID, p.node(p.condition, "condition").Label, p.node(p.condition, "condition").ID, p.node(p.action, "action").Label, p.node(p.action, "action").ID, p.namespaceLabel()), nil
	case "update":
		switch p.change {
		case "sets":
			impact := fmt.Sprintf("This affects %d linked mappings", len(p.target.Links))
			if p.target.DynamicUse {
				impact += " and additional dynamic value mappings"
			}
			return fmt.Sprintf("Replace ALL conditions in set %s with one condition: %s %s %s. %s; metadata is preserved.", p.target.ID, p.selector, p.operator, p.values, impact), nil
		case "condition":
			return fmt.Sprintf("Change mapping %s to condition set %s (%s). Actions and metadata are preserved.", p.target.ID, p.node(p.condition, "condition").Label, p.node(p.condition, "condition").ID), nil
		case "actions":
			labels := make([]string, 0, len(p.actionRefs))
			for _, ref := range p.actionRefs {
				n := p.node(ref, "action")
				labels = append(labels, fmt.Sprintf("%s (%s)", n.Label, n.ID))
			}
			return fmt.Sprintf("Replace ALL actions on mapping %s with: %s. Condition and metadata are preserved.", p.target.ID, strings.Join(labels, ", ")), nil
		default:
			return fmt.Sprintf("Merge label %q=%q into %s %s (%s). Other fields and labels are preserved.", p.labelKey, p.labelValue, p.target.Kind, p.target.Label, p.target.ID), nil
		}
	case "assign", "remove":
		return fmt.Sprintf("%s key %s (%s) on %s %s (%s)", p.operation, p.node(p.key, "key").Label, p.node(p.key, "key").ID, p.target.Kind, p.target.Label, p.target.ID), nil
	}
	return "", errInvalid
}

func (p *policyPlan) subjectSets() []*policy.SubjectSet {
	vals := strings.Split(p.values, ",")
	for i := range vals {
		vals[i] = strings.TrimSpace(vals[i])
	}
	return []*policy.SubjectSet{{ConditionGroups: []*policy.ConditionGroup{{BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_OR, Conditions: []*policy.Condition{{SubjectExternalSelectorValue: p.selector, Operator: handlers.GetSubjectMappingOperatorFromChoice(p.operator), SubjectExternalValues: vals}}}}}}
}

func (p *policyPlan) Apply(ctx context.Context, h *handlers.Handler) error { return p.apply(ctx, h) }
func (p *policyPlan) apply(ctx context.Context, h policyHandler) error {
	if err := p.validate(); err != nil {
		return err
	}
	ext := common.MetadataUpdateEnum_METADATA_UPDATE_ENUM_EXTEND
	var err error
	switch p.operation {
	case "delete":
		return p.applyDelete(ctx, h)
	case "create:namespace":
		_, err = h.CreateNamespace(ctx, p.name, nil)
	case "create:attribute":
		_, err = h.CreateAttribute(ctx, p.name, p.rule, p.node(p.parent, "namespace").ID, nil, nil, nil)
	case "create:value":
		_, err = h.CreateAttributeValue(ctx, p.node(p.parent, "attribute").ID, p.name, nil)
	case "create:condition":
		_, err = h.CreateSubjectConditionSet(ctx, p.subjectSets(), nil, p.namespaceID())
	case "create:mapping":
		_, err = h.CreateNewSubjectMapping(ctx, p.node(p.value, "value").ID, []*policy.Action{{Id: p.node(p.action, "action").ID}}, p.node(p.condition, "condition").ID, nil, nil, p.namespaceID())
	case "update":
		switch p.change {
		case "sets":
			_, err = h.UpdateSubjectConditionSet(ctx, p.target.ID, p.subjectSets(), nil, ext)
			return err
		case "condition":
			_, err = h.UpdateSubjectMapping(ctx, p.target.ID, p.node(p.condition, "condition").ID, nil, nil, ext)
			return err
		case "actions":
			actions := make([]*policy.Action, 0, len(p.actionRefs))
			for _, ref := range p.actionRefs {
				actions = append(actions, &policy.Action{Id: p.node(ref, "action").ID})
			}
			_, err = h.UpdateSubjectMapping(ctx, p.target.ID, "", actions, nil, ext)
			return err
		}
		md := &common.MetadataMutable{Labels: map[string]string{p.labelKey: p.labelValue}}
		switch p.target.Kind {
		case "namespace":
			_, err = h.UpdateNamespace(ctx, p.target.ID, md, ext)
		case "attribute":
			_, err = h.UpdateAttribute(ctx, p.target.ID, md, ext)
		case "value":
			_, err = h.UpdateAttributeValue(ctx, p.target.ID, md, ext)
		case "mapping":
			_, err = h.UpdateSubjectMapping(ctx, p.target.ID, "", nil, md, ext)
		case "condition":
			_, err = h.UpdateSubjectConditionSet(ctx, p.target.ID, nil, md, ext)
		}
	case "assign":
		id := p.node(p.key, "key").ID
		switch p.target.Kind {
		case "namespace":
			_, err = h.AssignKeyToAttributeNamespace(ctx, p.target.ID, id)
		case "attribute":
			_, err = h.AssignKeyToAttribute(ctx, p.target.ID, id)
		case "value":
			_, err = h.AssignKeyToAttributeValue(ctx, p.target.ID, id)
		}
	case "remove":
		id := p.node(p.key, "key").ID
		switch p.target.Kind {
		case "namespace":
			err = h.RemoveKeyFromAttributeNamespace(ctx, p.target.ID, id)
		case "attribute":
			err = h.RemoveKeyFromAttribute(ctx, p.target.ID, id)
		case "value":
			err = h.RemoveKeyFromAttributeValue(ctx, p.target.ID, id)
		}
	default:
		return errors.New("unsupported operation")
	}
	return err
}
