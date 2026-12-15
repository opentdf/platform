package manage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/pkg/utils"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/kasregistry"
)

// Remote and public-key-only modes do not require private key material.
type keyPlan struct {
	operation     string
	target        console.Node
	snapshot      *console.Snapshot
	servers       []*console.Node
	kasRef        string
	impact        keyImpact
	keyID         string
	algorithm     string
	mode          string
	providerID    string
	wrappingKeyID string
	providers     map[string]string
	publicPEM     string // base64-encoded public PEM, as required by the API
	approved      *keyParameters
}

type keyImpact struct {
	namespaces map[string]struct{}
	attributes map[string]struct{}
	values     map[string]struct{}
}

type keyParameters struct {
	kas                                       keyDestination
	kid, publicPEM, providerID, wrappingKeyID string
	algorithm                                 policy.Algorithm
	mode                                      policy.KeyMode
	fingerprint                               [sha256.Size]byte
}

func newKeyPlan(operation string, target *console.Node, s *console.Snapshot) (*keyPlan, error) {
	if s == nil || len(s.Warnings) != 0 || target == nil || target.Ref == "" {
		return nil, errors.New("complete inventory and a target are required")
	}
	stored := s.Nodes[target.Ref]
	if stored == nil || stored.Ref != target.Ref || stored.Kind != target.Kind || stored.ID != target.ID ||
		stored.KID != target.KID || stored.KASURI != target.KASURI || stored.Status != target.Status || stored.Base != target.Base {
		return nil, errors.New("target is not in the current inventory")
	}
	providers, err := keyProviders(s)
	if err != nil {
		return nil, err
	}
	p := &keyPlan{operation: operation, target: *stored, algorithm: "rsa:2048", providers: providers}
	switch operation {
	case "create:key":
		if err := p.initDestinations(s, target); err != nil {
			return nil, err
		}
	case "rotate":
		if stored.Kind != "key" || stored.ID == "" || stored.KID == "" || stored.KASURI == "" || stored.Status != "active" {
			return nil, errors.New("select an active key with a complete identity")
		}
		impact, err := keySnapshotImpact(stored, s)
		if err != nil {
			return nil, err
		}
		p.impact = impact
	default:
		return nil, errors.New("unsupported key operation")
	}
	return p, nil
}

type keyDestination struct {
	ref, id, label, uri string
}

func destination(n *console.Node) keyDestination {
	label := n.Label
	if label == "" || label == n.ID {
		label = n.KASURI
	}
	return keyDestination{n.Ref, n.ID, label, n.KASURI}
}

func (p *keyPlan) initDestinations(s *console.Snapshot, target *console.Node) error {
	if target.Label != p.target.Label || target.Parent != p.target.Parent || !clean(target.ID) {
		return errInvalid
	}
	switch target.Kind {
	case "kas":
		p.kasRef = target.Ref
	case "key":
		p.kasRef = target.Parent
	default:
		return errInvalid
	}
	p.snapshot = s
	ids := make(map[string]bool)
	for _, ref := range s.Roots["kas"] {
		n := s.Nodes[ref]
		if ref == "" || n == nil || n.Ref != ref || n.Kind != "kas" || n.Parent != "" || !clean(n.ID) || ids[n.ID] {
			return errInvalid
		}
		// An unnamed registry entry uses the URI as its display label.
		u, err := url.Parse(n.KASURI)
		if err != nil || !clean(n.KASURI) || u.Scheme == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			(n.Label != "" && (!clean(n.Label) || (strings.Contains(n.Label, "://") && n.Label != n.KASURI))) {
			return errInvalid
		}
		ids[n.ID] = true
		copy := *n
		p.servers = append(p.servers, &copy)
	}
	kas, err := p.selectedKAS()
	if err != nil || kas.uri != target.KASURI {
		return errInvalid
	}
	return nil
}

func (p *keyPlan) selectedKAS() (keyDestination, error) {
	source := p.snapshot.Nodes[p.target.Ref]
	if len(p.snapshot.Warnings) != 0 || source == nil || source.Kind != p.target.Kind || source.Parent != p.target.Parent || destination(source) != destination(&p.target) {
		return keyDestination{}, errInvalid
	}
	for _, server := range p.servers {
		if server.Ref != p.kasRef {
			continue
		}
		n := p.snapshot.Nodes[p.kasRef]
		if !slices.Contains(p.snapshot.Roots["kas"], p.kasRef) || n == nil || n.Kind != "kas" || n.Parent != "" || destination(n) != destination(server) {
			break
		}
		return destination(server), nil
	}
	return keyDestination{}, errors.New("select a KAS from the current inventory")
}

func keyProviders(s *console.Snapshot) (map[string]string, error) {
	providers := make(map[string]string)
	for _, ref := range s.Roots["provider"] {
		n := s.Nodes[ref]
		if n == nil || n.Ref != ref || n.Kind != "provider" || n.ID == "" {
			return nil, errors.New("incomplete provider inventory")
		}
		if _, exists := providers[n.ID]; exists {
			return nil, errors.New("duplicate provider in inventory")
		}
		providers[n.ID] = n.Label
	}
	return providers, nil
}

func keySnapshotImpact(target *console.Node, s *console.Snapshot) (keyImpact, error) {
	impact := keyImpact{map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}}
	for _, ref := range target.Links {
		n := s.Nodes[ref]
		if n == nil || n.Ref != ref || n.ID == "" {
			return keyImpact{}, errors.New("incomplete key mapping inventory")
		}
		var dest map[string]struct{}
		switch n.Kind {
		case "namespace":
			dest = impact.namespaces
		case "attribute":
			dest = impact.attributes
		case "value":
			dest = impact.values
		case "provider":
			// Provider relationships are not policy mappings.
			continue
		default:
			return keyImpact{}, errors.New("unexpected key mapping in inventory")
		}
		if _, exists := dest[n.ID]; exists {
			return keyImpact{}, errors.New("duplicate key mapping in inventory")
		}
		dest[n.ID] = struct{}{}
	}
	return impact, nil
}

func (p *keyPlan) Form() *huh.Form {
	providers := []huh.Option[string]{huh.NewOption("Select a provider", "")}
	ids := make([]string, 0, len(p.providers))
	for id := range p.providers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		providers = append(providers, huh.NewOption(fmt.Sprintf("%q (%q)", p.providers[id], id), id))
	}
	var groups []*huh.Group
	if len(p.servers) > 1 {
		groups = append(groups, huh.NewGroup(inventorySelect("Key access server (KAS)", p.servers, &p.kasRef, false)))
	}
	groups = append(groups, huh.NewGroup(
		huh.NewInput().Title("New key ID").Value(&p.keyID).Validate(validateKeyID),
		huh.NewSelect[string]().Title("Algorithm").Options(
			huh.NewOption("RSA 2048", "rsa:2048"),
			huh.NewOption("RSA 4096", "rsa:4096"),
			huh.NewOption("EC P-256", "ec:secp256r1"),
			huh.NewOption("EC P-384", "ec:secp384r1"),
			huh.NewOption("EC P-521", "ec:secp521r1"),
			huh.NewOption("Hybrid X-Wing", "hpqt:xwing"),
			huh.NewOption("Hybrid P-256 ML-KEM-768", "hpqt:secp256r1-mlkem768"),
			huh.NewOption("Hybrid P-384 ML-KEM-1024", "hpqt:secp384r1-mlkem1024"),
			huh.NewOption("ML-KEM-768", "mlkem:768"),
			huh.NewOption("ML-KEM-1024", "mlkem:1024"),
		).Value(&p.algorithm),
		huh.NewSelect[string]().Title("Replacement mode").Description("Choose explicitly; local and provider-root modes are not supported here.").
			Options(huh.NewOption("Select a mode", ""), huh.NewOption("Remote", "remote"), huh.NewOption("Public key only", "public_key")).Value(&p.mode).Validate(p.validateMode),
	), huh.NewGroup(
		huh.NewSelect[string]().Title("Remote provider").Options(providers...).Value(&p.providerID).Validate(func(id string) error {
			if _, ok := p.providers[id]; !ok || id == "" {
				return errors.New("select a provider from the inventory")
			}
			return nil
		}),
		huh.NewInput().Title("Remote wrapping key ID").Description("Identifier only; do not enter key material.").Value(&p.wrappingKeyID).Validate(validateKeyID),
	).WithHideFunc(func() bool { return p.mode != "remote" }), huh.NewGroup(
		huh.NewInput().Title("Base64-encoded public key PEM").Description("Paste base64 on one line. Public key only; never enter private key material.").CharLimit(0).Value(&p.publicPEM).Validate(func(value string) error {
			copy := *p
			copy.publicPEM = value
			_, err := copy.parameters()
			return err
		}),
	))
	return huh.NewForm(groups...)
}

func (p *keyPlan) validateMode(mode string) error {
	switch mode {
	case "remote":
		return nil
	case "public_key":
		if p.operation == "rotate" && p.target.Base {
			return errors.New("base key rotation requires remote mode")
		}
		return nil
	default:
		return errors.New("select a supported mode")
	}
}

func validateKeyID(id string) error {
	if !clean(id) {
		return errors.New("enter a nonempty key ID without surrounding whitespace or invalid characters")
	}
	return nil
}

func (p *keyPlan) parameters() (keyParameters, error) {
	var kas keyDestination
	if p.operation == "create:key" {
		var err error
		kas, err = p.selectedKAS()
		if err != nil {
			return keyParameters{}, err
		}
	}
	if err := validateKeyID(p.keyID); err != nil {
		return keyParameters{}, err
	}
	if p.operation == "rotate" && p.keyID == p.target.KID {
		return keyParameters{}, errors.New("new key ID must differ from the active key ID")
	}
	if err := p.validateMode(p.mode); err != nil {
		return keyParameters{}, err
	}
	mode := policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY
	providerID, wrappingKeyID := "", ""
	if p.mode == "remote" {
		if _, ok := p.providers[p.providerID]; !ok || p.providerID == "" {
			return keyParameters{}, errors.New("select a provider from the inventory")
		}
		if err := validateKeyID(p.wrappingKeyID); err != nil {
			return keyParameters{}, errors.New("enter the remote wrapping key ID")
		}
		mode, providerID, wrappingKeyID = policy.KeyMode_KEY_MODE_REMOTE, p.providerID, p.wrappingKeyID
	}
	alg, err := cli.KeyAlgToEnum(p.algorithm)
	if err != nil {
		return keyParameters{}, errors.New("select a valid key algorithm")
	}
	decoded, err := base64.StdEncoding.DecodeString(p.publicPEM)
	if err != nil {
		return keyParameters{}, errors.New("enter a valid base64-encoded public key PEM")
	}
	block, rest := pem.Decode(decoded)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(rest) != 0 {
		return keyParameters{}, errors.New("public key PEM must match the selected algorithm")
	}
	// pem.Decode can skip arbitrary prefixes. Check every line, including the
	// first and last, and ensure the body is exactly the decoded DER. Accept
	// ordinary line wrapping and CRLF, but not headers, blanks, or other text.
	text := strings.ReplaceAll(string(decoded), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	lines := strings.Split(text, "\n")
	if len(lines) < 3 || lines[0] != "-----BEGIN PUBLIC KEY-----" || lines[len(lines)-1] != "-----END PUBLIC KEY-----" {
		return keyParameters{}, errors.New("public key PEM must match the selected algorithm")
	}
	for _, line := range lines[1 : len(lines)-1] {
		if line == "" {
			return keyParameters{}, errors.New("public key PEM must match the selected algorithm")
		}
	}
	if strings.Join(lines[1:len(lines)-1], "") != base64.StdEncoding.EncodeToString(block.Bytes) {
		return keyParameters{}, errors.New("public key PEM must match the selected algorithm")
	}
	canonical := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: block.Bytes})
	if utils.ValidatePublicKeyPEM(canonical, alg) != nil {
		return keyParameters{}, errors.New("public key PEM must match the selected algorithm")
	}
	return keyParameters{kas: kas, kid: p.keyID, algorithm: alg, mode: mode, providerID: providerID, wrappingKeyID: wrappingKeyID, publicPEM: base64.StdEncoding.EncodeToString(canonical), fingerprint: sha256.Sum256(block.Bytes)}, nil
}

func (p *keyPlan) Preview() (string, error) {
	p.approved = nil
	params, err := p.parameters()
	if err != nil {
		return "", err
	}
	p.approved = &params
	provider := "none"
	wrappingKey := "none"
	if params.mode == policy.KeyMode_KEY_MODE_REMOTE {
		provider = params.providerID
		wrappingKey = params.wrappingKeyID
	}
	modeDetails := fmt.Sprintf("Replacement mode: %s\nProvider ID: %q\nRemote wrapping key ID: %q\nPublic key SHA-256: %x\nNo private key material is supplied; ensure the KAS can decrypt with this key.", p.mode, provider, wrappingKey, params.fingerprint)
	if p.operation == "create:key" {
		return fmt.Sprintf("Create key\nKAS ID: %q\nKAS: %q\nKAS URI: %q\nNew KID: %q\nAlgorithm: %s\n%s\nNamespace mappings: 0\nAttribute mappings: 0\nValue mappings: 0\nBase key: no (new key)", params.kas.id, params.kas.label, params.kas.uri, params.kid, p.algorithm, modeDetails), nil
	}
	oldMode := p.target.KeyMode
	if oldMode == "" {
		oldMode = "unavailable"
	}
	return fmt.Sprintf("Rotate key\nKey ID: %q\nKAS URI: %q\nCurrent KID: %q\nCurrent mode: %q\nNew KID: %q\nAlgorithm: %s\n%s\nNamespace mappings: %d\nAttribute mappings: %d\nValue mappings: %d\nBase key: %t (global)\nMapping impact is checked again before submit, but the check is not atomic with concurrent changes.", p.target.ID, p.target.KASURI, p.target.KID, oldMode, params.kid, p.algorithm, modeDetails, len(p.impact.namespaces), len(p.impact.attributes), len(p.impact.values), p.target.Base), nil
}

// keyService is also the fake boundary for verifying the fail-closed sequence.
type keyService interface {
	GetKasRegistryEntry(context.Context, handlers.KasIdentifier) (*policy.KeyAccessServer, error)
	CreateKasKey(context.Context, string, string, policy.Algorithm, policy.KeyMode, *policy.PublicKeyCtx, *policy.PrivateKeyCtx, string, *common.MetadataMutable, bool) (*policy.KasKey, error)
	GetKasKey(context.Context, string, *kasregistry.KasKeyIdentifier) (*policy.KasKey, error)
	GetBaseKey(context.Context) (*policy.SimpleKasKey, error)
	ListKeyMappings(context.Context, int32, int32, string, *kasregistry.KasKeyIdentifier) (*kasregistry.ListKeyMappingsResponse, error)
	RotateKasKey(context.Context, string, *kasregistry.KasKeyIdentifier, *kasregistry.RotateKeyRequest_NewKey) (*handlers.RotateKeyResult, error)
}

func (p *keyPlan) Apply(ctx context.Context, h *handlers.Handler) error {
	if h == nil {
		return errors.New("key service unavailable")
	}
	return p.apply(ctx, h)
}

func (p *keyPlan) apply(ctx context.Context, svc keyService) error {
	params, err := p.parameters()
	if err != nil {
		return err
	}
	if p.approved == nil || *p.approved != params {
		return errors.New("review the current key details before applying")
	}
	public := &policy.PublicKeyCtx{Pem: params.publicPEM}
	var private *policy.PrivateKeyCtx
	if params.mode == policy.KeyMode_KEY_MODE_REMOTE {
		// The remote API uses this context for an identifier, not key material.
		private = &policy.PrivateKeyCtx{KeyId: params.wrappingKeyID}
	}
	if p.operation == "create:key" {
		kas := p.approved.kas
		server, err := svc.GetKasRegistryEntry(ctx, handlers.KasIdentifier{ID: kas.id})
		label := server.GetName()
		if label == "" || label == kas.id {
			label = server.GetUri()
		}
		if err != nil || server.GetId() != kas.id || server.GetUri() != kas.uri || label != kas.label {
			return errors.New("KAS changed or could not be verified; reload before creating a key")
		}
		_, err = svc.CreateKasKey(ctx, kas.id, params.kid, params.algorithm, params.mode, public, private, params.providerID, nil, false)
		if err != nil {
			return errors.New("could not create key")
		}
		return nil
	}
	if err = p.revalidate(ctx, svc); err != nil {
		return err
	}
	_, err = svc.RotateKasKey(ctx, p.target.ID, nil, &kasregistry.RotateKeyRequest_NewKey{
		KeyId: params.kid, Algorithm: params.algorithm, KeyMode: params.mode, PublicKeyCtx: public, PrivateKeyCtx: private, ProviderConfigId: params.providerID,
	})
	if err != nil {
		return errors.New("could not rotate key")
	}
	return nil
}

func (p *keyPlan) revalidate(ctx context.Context, svc keyService) error {
	key, err := svc.GetKasKey(ctx, p.target.ID, nil)
	if err != nil || key == nil || key.GetKey() == nil || key.GetKey().GetId() != p.target.ID || key.GetKey().GetKeyId() != p.target.KID || key.GetKasUri() != p.target.KASURI || key.GetKey().GetKeyStatus() != policy.KeyStatus_KEY_STATUS_ACTIVE {
		return errors.New("key changed or could not be verified; reload before rotating")
	}
	if mode := p.target.KeyMode; mode != "" && key.GetKey().GetKeyMode().String() != mode {
		return errors.New("key mode changed; reload before rotating")
	}
	base, err := svc.GetBaseKey(ctx)
	if err != nil {
		return errors.New("base key could not be verified; reload before rotating")
	}
	// As in inventory loading, any populated base-key field means a base
	// key was reported. Require both URI and KID to identify it.
	basePublic := base.GetPublicKey()
	baseURI, baseKID := base.GetKasUri(), basePublic.GetKid()
	hasBase := baseURI != "" || baseKID != "" || base.GetKasId() != "" ||
		basePublic.GetPem() != "" || basePublic.GetAlgorithm() != policy.Algorithm_ALGORITHM_UNSPECIFIED
	if (hasBase && (baseURI == "" || baseKID == "")) || (baseURI == p.target.KASURI && baseKID == p.target.KID) != p.target.Base {
		return errors.New("base key changed or could not be verified; reload before rotating")
	}
	response, err := svc.ListKeyMappings(ctx, 1, 0, p.target.ID, nil)
	if err != nil || response == nil || response.GetPagination() == nil || response.GetPagination().GetCurrentOffset() != 0 || response.GetPagination().GetNextOffset() != 0 || response.GetPagination().GetTotal() != int32(len(response.GetKeyMappings())) || len(response.GetKeyMappings()) > 1 {
		return errors.New("key mappings could not be verified; reload before rotating")
	}
	actual := keyImpact{map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}}
	if len(response.GetKeyMappings()) == 1 {
		m := response.GetKeyMappings()[0]
		if m == nil || m.GetKid() != p.target.KID || m.GetKasUri() != p.target.KASURI ||
			!collectKeyMappingIDs(actual.namespaces, m.GetNamespaceMappings()) || !collectKeyMappingIDs(actual.attributes, m.GetAttributeMappings()) || !collectKeyMappingIDs(actual.values, m.GetValueMappings()) {
			return errors.New("key mappings could not be verified; reload before rotating")
		}
	}
	if !maps.Equal(actual.namespaces, p.impact.namespaces) || !maps.Equal(actual.attributes, p.impact.attributes) || !maps.Equal(actual.values, p.impact.values) {
		return errors.New("key mappings changed; reload before rotating")
	}
	return nil
}

func collectKeyMappingIDs(dest map[string]struct{}, objects []*kasregistry.MappedPolicyObject) bool {
	for _, obj := range objects {
		if obj == nil || obj.GetId() == "" {
			return false
		}
		if _, exists := dest[obj.GetId()]; exists {
			return false
		}
		dest[obj.GetId()] = struct{}{}
	}
	return true
}
