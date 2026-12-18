package manage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/huh"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
)

type registryHandler interface {
	CreateKasRegistryEntry(context.Context, string, string, *common.MetadataMutable) (*policy.KeyAccessServer, error)
	CreateAction(context.Context, string, string, *common.MetadataMutable) (*policy.Action, error)
	CreateProviderConfig(context.Context, string, string, []byte, *common.MetadataMutable) (*policy.KeyProviderConfig, error)
}

type registryFields struct {
	operation, name, uri, labelKey, labelValue string
	namespace, manager                         string
}

type registryPlan struct {
	registryFields
	config   string
	snapshot *console.Snapshot
	form     *huh.Form
	approved *registryParameters
}

// Bind exact configuration bytes without retaining a second copy in the review.
type registryParameters struct {
	registryFields
	namespaceID, namespaceLabel string
	digest                      [sha256.Size]byte
}

var registryName = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_-]*[a-zA-Z0-9])?$`)

func validateRegistryName(operation, name string) error {
	if operation == "create:kas" && name == "" {
		return nil
	}
	if len(name) > 253 || !registryName.MatchString(name) {
		return errors.New("use 1–253 letters or digits, with hyphens or underscores only inside")
	}
	if operation == "create:action" && oneOf(strings.ToLower(name), "create", "read", "update", "delete") {
		return errors.New("choose a custom action, not a standard action")
	}
	return nil
}

func validateKASURI(value string) error {
	u, err := url.Parse(value)
	// Check literal delimiters too: an empty query or fragment still isn't allowed.
	if err != nil || !clean(value) || strings.IndexFunc(value, unicode.IsSpace) >= 0 ||
		strings.ContainsAny(value, "?#") || !oneOf(u.Scheme, "http", "https") ||
		u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return errors.New("enter an HTTP(S) URI without credentials, query or fragment")
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return errors.New("enter a port between 1 and 65535")
		}
	}
	return nil
}

func validateProviderField(value string) error {
	if !clean(value) || utf8.RuneCountInString(value) > 255 {
		return errors.New("enter 1–255 characters without surrounding whitespace or control characters")
	}
	return nil
}

// Managers are identifiers (e.g. aws or opentdf.io/basic), not URLs or JSON.
var managerIdentifier = regexp.MustCompile(`^[a-zA-Z0-9]+(?:[._/-][a-zA-Z0-9]+)*$`)

func validateProviderManager(value string) error {
	if len(value) > 255 || !managerIdentifier.MatchString(value) {
		return errors.New("enter a manager identifier such as aws or opentdf.io/basic")
	}
	return nil
}

func validateProviderConfig(value string) error {
	if !utf8.ValidString(value) || !strings.HasPrefix(strings.TrimSpace(value), "{") || !json.Valid([]byte(value)) {
		return errors.New("enter a JSON object, not a file path")
	}
	return nil
}

func validateOptionalLabel(value string) error {
	if value != "" && !clean(value) {
		return errors.New("omit surrounding whitespace and control characters")
	}
	return nil
}

func newRegistryPlan(operation string, target *console.Node, s *console.Snapshot) (plan, error) {
	if s == nil || len(s.Warnings) != 0 {
		return nil, errInvalid
	}
	if target != nil {
		n := s.Nodes[target.Ref]
		if target.Ref == "" || n == nil || n.Ref != target.Ref || n.Kind != target.Kind || n.ID != target.ID {
			return nil, errInvalid
		}
		target = n
	}
	p := &registryPlan{registryFields: registryFields{operation: operation}, snapshot: s}
	name := huh.NewInput().Value(&p.name).Validate(func(value string) error { return validateRegistryName(operation, value) })
	var fields []huh.Field
	switch operation {
	case "create:kas":
		fields = []huh.Field{
			huh.NewInput().Title("KAS URI").Placeholder("https://example.com/kas").Value(&p.uri).Validate(validateKASURI),
			name.Title("KAS name (optional)"),
			huh.NewInput().Title("Label key (optional)").Value(&p.labelKey).Validate(validateOptionalLabel),
			huh.NewInput().Title("Label value (optional)").Value(&p.labelValue).Validate(func(value string) error {
				if (value == "") != (p.labelKey == "") {
					return errors.New("enter both label key and value or leave both blank")
				}
				return validateOptionalLabel(value)
			}),
		}
	case "create:action":
		var nodes []*console.Node
		for ref, n := range s.Nodes {
			if n == nil || n.Kind != "namespace" {
				continue
			}
			if ref == "" || ref != n.Ref || !clean(n.ID) {
				return nil, errInvalid
			}
			nodes = append(nodes, n)
			if target != nil && (target.Ref == ref || target.NamespaceID == n.ID) {
				p.namespace = ref
			}
		}
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Label == nodes[j].Label {
				return nodes[i].Ref < nodes[j].Ref
			}
			return nodes[i].Label < nodes[j].Label
		})
		fields = []huh.Field{inventorySelect("Namespace", nodes, &p.namespace, true), name.Title("Custom action name")}
	case "create:provider":
		fields = []huh.Field{
			name.Title("Provider name").Validate(validateProviderField),
			huh.NewInput().Title("Manager").Placeholder("opentdf.io/basic").Value(&p.manager).Validate(validateProviderManager),
			huh.NewInput().Title("Configuration (JSON object, masked)").EchoMode(huh.EchoModePassword).Value(&p.config).Validate(validateProviderConfig),
		}
	default:
		return nil, errInvalid
	}
	p.form = huh.NewForm(huh.NewGroup(fields...))
	return p, nil
}

func (p *registryPlan) Form() *huh.Form { return p.form }

func (p *registryPlan) parameters() (registryParameters, error) {
	r := registryParameters{registryFields: p.registryFields}
	if p.snapshot == nil || len(p.snapshot.Warnings) != 0 {
		return r, errInvalid
	}
	switch p.operation {
	case "create:kas":
		if validateRegistryName(p.operation, p.name) != nil || validateKASURI(p.uri) != nil ||
			(p.labelKey == "") != (p.labelValue == "") ||
			validateOptionalLabel(p.labelKey) != nil || validateOptionalLabel(p.labelValue) != nil {
			return r, errInvalid
		}
	case "create:action":
		if validateRegistryName(p.operation, p.name) != nil {
			return r, errInvalid
		}
		if p.namespace != "" {
			n := p.snapshot.Nodes[p.namespace]
			if n == nil || n.Ref != p.namespace || n.Kind != "namespace" || !clean(n.ID) {
				return r, errInvalid
			}
			r.namespaceID, r.namespaceLabel = n.ID, n.Label
		}
	case "create:provider":
		if validateProviderField(p.name) != nil || validateProviderManager(p.manager) != nil || validateProviderConfig(p.config) != nil {
			return r, errInvalid
		}
		r.digest = sha256.Sum256([]byte(p.config))
	default:
		return r, errInvalid
	}
	return r, nil
}

func (p *registryPlan) Preview() (string, error) {
	p.approved = nil
	r, err := p.parameters()
	if err != nil {
		return "", err
	}
	p.approved = &r
	switch r.operation {
	case "create:kas":
		preview := fmt.Sprintf("Register KAS %q", r.uri)
		if r.name != "" {
			preview += fmt.Sprintf(" as %q", r.name)
		}
		if r.labelKey != "" {
			preview += fmt.Sprintf("; label %q=%q", r.labelKey, r.labelValue)
		}
		return preview, nil
	case "create:action":
		scope := globalOption
		if r.namespaceID != "" {
			scope = fmt.Sprintf("namespace %q (%s)", r.namespaceLabel, r.namespaceID)
		}
		return fmt.Sprintf("Create action %q in %s", r.name, scope), nil
	case "create:provider":
		return fmt.Sprintf("Create provider %q with manager %q. Configuration: [redacted]", r.name, r.manager), nil
	}
	return "", errInvalid
}

func (p *registryPlan) Apply(ctx context.Context, h *handlers.Handler) error {
	if h == nil {
		return errFailed
	}
	return p.apply(ctx, h)
}

func (p *registryPlan) apply(ctx context.Context, h registryHandler) error {
	approved := p.approved
	p.approved = nil
	r, err := p.parameters()
	if err != nil || approved == nil || *approved != r {
		return errUnconfirmed
	}
	switch r.operation {
	case "create:kas":
		var md *common.MetadataMutable
		if r.labelKey != "" {
			md = &common.MetadataMutable{Labels: map[string]string{r.labelKey: r.labelValue}}
		}
		_, err = h.CreateKasRegistryEntry(ctx, r.uri, r.name, md)
	case "create:action":
		_, err = h.CreateAction(ctx, r.name, r.namespaceID, nil)
	case "create:provider":
		_, err = h.CreateProviderConfig(ctx, r.name, r.manager, []byte(p.config), nil)
		p.config = ""
	default:
		return errInvalid
	}
	if err != nil {
		return errFailed
	}
	return nil
}
