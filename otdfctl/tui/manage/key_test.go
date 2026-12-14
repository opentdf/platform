package manage

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/kasregistry"
)

type fakeKeyService struct {
	key                 *policy.KasKey
	base                *policy.SimpleKasKey
	mappings            *kasregistry.ListKeyMappingsResponse
	err                 error
	created, rotated    bool
	kasID, oldID, newID string
	alg                 policy.Algorithm
	mode                policy.KeyMode
	public              *policy.PublicKeyCtx
	private             *policy.PrivateKeyCtx
	provider            string
	legacy              bool
}

func (f *fakeKeyService) CreateKasKey(_ context.Context, kasID, kid string, alg policy.Algorithm, mode policy.KeyMode, pub *policy.PublicKeyCtx, priv *policy.PrivateKeyCtx, provider string, _ *common.MetadataMutable, legacy bool) (*policy.KasKey, error) {
	f.created, f.kasID, f.newID, f.alg, f.mode, f.public, f.private, f.provider, f.legacy = true, kasID, kid, alg, mode, pub, priv, provider, legacy
	return nil, f.err
}
func (f *fakeKeyService) GetKasKey(context.Context, string, *kasregistry.KasKeyIdentifier) (*policy.KasKey, error) {
	return f.key, f.err
}
func (f *fakeKeyService) GetBaseKey(context.Context) (*policy.SimpleKasKey, error) {
	return f.base, f.err
}
func (f *fakeKeyService) ListKeyMappings(context.Context, int32, int32, string, *kasregistry.KasKeyIdentifier) (*kasregistry.ListKeyMappingsResponse, error) {
	return f.mappings, f.err
}
func (f *fakeKeyService) RotateKasKey(_ context.Context, oldID string, _ *kasregistry.KasKeyIdentifier, newKey *kasregistry.RotateKeyRequest_NewKey) (*handlers.RotateKeyResult, error) {
	f.rotated, f.oldID, f.newID, f.alg, f.mode, f.public, f.private, f.provider = true, oldID, newKey.GetKeyId(), newKey.GetAlgorithm(), newKey.GetKeyMode(), newKey.GetPublicKeyCtx(), newKey.GetPrivateKeyCtx(), newKey.GetProviderConfigId()
	return nil, f.err
}

func testPublicPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testKeyFixture(t *testing.T, base bool) (*keyPlan, *fakeKeyService) {
	t.Helper()
	n := &console.Node{Ref: "key:one", Kind: "key", ID: "key-uuid", KID: "old-kid", KASURI: "https://kas.example", Status: "active", Base: base, Links: []string{"ns", "attr", "val", "provider"}, KeyMode: "KEY_MODE_CONFIG_ROOT_KEY"}
	s := &console.Snapshot{Nodes: map[string]*console.Node{
		n.Ref: n, "ns": {Ref: "ns", Kind: "namespace", ID: "namespace-id"}, "attr": {Ref: "attr", Kind: "attribute", ID: "attribute-id"}, "val": {Ref: "val", Kind: "value", ID: "value-id"}, "provider": {Ref: "provider", Kind: "provider", ID: "provider-id"}, "second": {Ref: "second", Kind: "provider", ID: "second"},
	}, Roots: map[string][]string{"provider": {"provider", "second"}}}
	p, err := newKeyPlan("rotate", n, s)
	if err != nil {
		t.Fatal(err)
	}
	p.keyID, p.algorithm, p.publicPEM = "new-kid", "ec:secp256r1", testPublicPEM(t)
	p.mode = "public_key"
	if base {
		p.mode, p.providerID, p.wrappingKeyID = "remote", "provider-id", "remote-key-id"
	}
	f := &fakeKeyService{
		key:      &policy.KasKey{KasUri: n.KASURI, Key: &policy.AsymmetricKey{Id: n.ID, KeyId: n.KID, KeyStatus: policy.KeyStatus_KEY_STATUS_ACTIVE, KeyMode: policy.KeyMode_KEY_MODE_CONFIG_ROOT_KEY}},
		mappings: &kasregistry.ListKeyMappingsResponse{Pagination: &policy.PageResponse{Total: 1}, KeyMappings: []*kasregistry.KeyMapping{{Kid: n.KID, KasUri: n.KASURI, NamespaceMappings: []*kasregistry.MappedPolicyObject{{Id: "namespace-id"}}, AttributeMappings: []*kasregistry.MappedPolicyObject{{Id: "attribute-id"}}, ValueMappings: []*kasregistry.MappedPolicyObject{{Id: "value-id"}}}}},
	}
	if base {
		f.base = &policy.SimpleKasKey{KasUri: n.KASURI, PublicKey: &policy.SimpleKasPublicKey{Kid: n.KID}}
	}
	return p, f
}

func TestKeyCreatePublicOnly(t *testing.T) {
	n := &console.Node{Ref: "kas", Kind: "kas", ID: "kas-uuid", Label: "main"}
	p, err := newKeyPlan("create:key", n, &console.Snapshot{Nodes: map[string]*console.Node{n.Ref: n}})
	if err != nil {
		t.Fatal(err)
	}
	p.keyID, p.algorithm, p.publicPEM = "new-kid", "ec:secp256r1", testPublicPEM(t)
	p.mode = "public_key"
	if p.Form() == nil {
		t.Fatal("missing form")
	}
	f := &fakeKeyService{}
	if err := p.apply(context.Background(), f); err == nil || f.created {
		t.Fatal("write before preview")
	}
	preview, err := p.Preview()
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"kas-uuid", "new-kid", "Namespace mappings: 0", "Attribute mappings: 0", "Value mappings: 0", "Base key: no"} {
		if !strings.Contains(preview, part) {
			t.Errorf("preview missing %q: %s", part, preview)
		}
	}
	if strings.Contains(preview, p.publicPEM) {
		t.Fatal("preview exposed key material")
	}
	if err := p.apply(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if !f.created || f.kasID != "kas-uuid" || f.newID != "new-kid" || f.alg != policy.Algorithm_ALGORITHM_EC_P256 || f.mode != policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY || f.public.GetPem() != p.publicPEM || f.private != nil || f.provider != "" || f.legacy {
		t.Fatalf("invalid create request: %#v", f)
	}
	p.keyID = "changed"
	f.created = false
	if err := p.apply(context.Background(), f); err == nil || f.created {
		t.Fatal("changed input bypassed preview")
	}
}

func TestRotatePreviewAndApply(t *testing.T) {
	for _, base := range []bool{false, true} {
		p, f := testKeyFixture(t, base)
		preview, err := p.Preview()
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{"key-uuid", "https://kas.example", "old-kid", "new-kid", "Current mode: \"KEY_MODE_CONFIG_ROOT_KEY\"", "Namespace mappings: 1", "Attribute mappings: 1", "Value mappings: 1"} {
			if !strings.Contains(preview, part) {
				t.Errorf("preview missing %q", part)
			}
		}
		if !strings.Contains(preview, "Base key: "+map[bool]string{true: "true", false: "false"}[base]) {
			t.Fatal("base-key indicator missing")
		}
		if err := p.apply(context.Background(), f); err != nil {
			t.Fatal(err)
		}
		if !f.rotated || f.oldID != "key-uuid" || f.newID != "new-kid" || f.public.GetPem() != p.publicPEM {
			t.Fatalf("invalid rotate request: %#v", f)
		}
		if base {
			if !strings.Contains(preview, "Replacement mode: remote") || !strings.Contains(preview, "Provider ID: \"provider-id\"") || f.mode != policy.KeyMode_KEY_MODE_REMOTE || f.provider != "provider-id" || f.private == nil || f.private.GetKeyId() != "remote-key-id" || f.private.GetWrappedKey() != "" {
				t.Fatal("base key rotation did not use the reviewed remote configuration")
			}
		} else if !strings.Contains(preview, "Replacement mode: public_key") || f.mode != policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY || f.private != nil || f.provider != "" {
			t.Fatal("public-only rotation request mismatch")
		}
	}
}

func TestRotateRevalidationFailsClosed(t *testing.T) {
	tests := map[string]func(*fakeKeyService){
		"read failure":    func(f *fakeKeyService) { f.err = errors.New("secret server detail") },
		"changed key id":  func(f *fakeKeyService) { f.key.Key.KeyId = "other" },
		"changed status":  func(f *fakeKeyService) { f.key.Key.KeyStatus = policy.KeyStatus_KEY_STATUS_ROTATED },
		"changed mode":    func(f *fakeKeyService) { f.key.Key.KeyMode = policy.KeyMode_KEY_MODE_REMOTE },
		"changed kas uri": func(f *fakeKeyService) { f.key.KasUri = "https://other" },
		"base key changed": func(f *fakeKeyService) {
			f.base = &policy.SimpleKasKey{KasUri: "https://kas.example", PublicKey: &policy.SimpleKasPublicKey{Kid: "old-kid"}}
		},
		"incomplete base identity": func(f *fakeKeyService) { f.base = &policy.SimpleKasKey{KasUri: "https://kas.example"} },
		"base KAS ID only":         func(f *fakeKeyService) { f.base = &policy.SimpleKasKey{KasId: "kas-id"} },
		"base public key PEM only": func(f *fakeKeyService) {
			f.base = &policy.SimpleKasKey{PublicKey: &policy.SimpleKasPublicKey{Pem: "public-key"}}
		},
		"base public key algorithm only": func(f *fakeKeyService) {
			f.base = &policy.SimpleKasKey{PublicKey: &policy.SimpleKasPublicKey{Algorithm: policy.Algorithm_ALGORITHM_EC_P256}}
		},
		"changed mapping same count": func(f *fakeKeyService) { f.mappings.KeyMappings[0].ValueMappings[0].Id = "different" },
		"mapping missing id":         func(f *fakeKeyService) { f.mappings.KeyMappings[0].ValueMappings[0].Id = "" },
		"duplicate mapping": func(f *fakeKeyService) {
			f.mappings.KeyMappings[0].ValueMappings = append(f.mappings.KeyMappings[0].ValueMappings, &kasregistry.MappedPolicyObject{Id: "value-id"})
		},
		"wrong mapping identity": func(f *fakeKeyService) { f.mappings.KeyMappings[0].Kid = "other" },
		"missing pagination":     func(f *fakeKeyService) { f.mappings.Pagination = nil },
		"unread page":            func(f *fakeKeyService) { f.mappings.Pagination.NextOffset = 1 },
		"inconsistent count":     func(f *fakeKeyService) { f.mappings.Pagination.Total = 2 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			p, f := testKeyFixture(t, false)
			if _, err := p.Preview(); err != nil {
				t.Fatal(err)
			}
			mutate(f)
			err := p.apply(context.Background(), f)
			if err == nil || f.rotated {
				t.Fatal("rotation was not blocked")
			}
			if strings.Contains(err.Error(), "secret server detail") {
				t.Fatal("raw error exposed")
			}
		})
	}
}

func TestKeyPlanRejectsIncompleteAndInvalidInput(t *testing.T) {
	n := &console.Node{Ref: "key", Kind: "key", ID: "id", KID: "kid", KASURI: "uri", Status: "active", Links: []string{"missing"}}
	s := &console.Snapshot{Nodes: map[string]*console.Node{n.Ref: n}}
	if _, err := newKeyPlan("rotate", n, s); err == nil {
		t.Fatal("missing link accepted")
	}
	n.Links = nil
	s.Warnings = []string{"partial inventory"}
	if _, err := newKeyPlan("rotate", n, s); err == nil {
		t.Fatal("partial inventory accepted")
	}
	s.Warnings = nil
	n.Status = "rotated"
	if _, err := newKeyPlan("rotate", n, s); err == nil {
		t.Fatal("rotated key accepted")
	}
	p, f := testKeyFixture(t, false)
	p.publicPEM = base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("do-not-use")}))
	if _, err := p.Preview(); err == nil {
		t.Fatal("private key accepted")
	}
	if err := p.apply(context.Background(), f); err == nil || f.rotated {
		t.Fatal("invalid key was sent")
	}
	p.publicPEM = testPublicPEM(t)
	p.algorithm = "rsa:2048"
	if _, err := p.Preview(); err == nil {
		t.Fatal("mismatched algorithm accepted")
	}
}

func TestRotateWithoutMappings(t *testing.T) {
	n := &console.Node{Ref: "key", Kind: "key", ID: "id", KID: "old", KASURI: "uri", Status: "active"}
	p, err := newKeyPlan("rotate", n, &console.Snapshot{Nodes: map[string]*console.Node{"key": n}})
	if err != nil {
		t.Fatal(err)
	}
	p.keyID, p.algorithm, p.publicPEM = "new", "ec:secp256r1", testPublicPEM(t)
	p.mode = "public_key"
	f := &fakeKeyService{key: &policy.KasKey{KasUri: "uri", Key: &policy.AsymmetricKey{Id: "id", KeyId: "old", KeyStatus: policy.KeyStatus_KEY_STATUS_ACTIVE}}, mappings: &kasregistry.ListKeyMappingsResponse{Pagination: &policy.PageResponse{}}}
	// An empty base response still means no base key, even with a nested message.
	f.base = &policy.SimpleKasKey{PublicKey: &policy.SimpleKasPublicKey{}}
	if _, err := p.Preview(); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(context.Background(), f); err != nil || !f.rotated {
		t.Fatalf("zero-mapping rotation: %v", err)
	}
}

func TestRemoteKeyCreationUsesReviewedProvider(t *testing.T) {
	kas := &console.Node{Ref: "kas", Kind: "kas", ID: "kas-id", Label: "main", KASURI: "https://kas.example"}
	provider := &console.Node{Ref: "provider", Kind: "provider", ID: "provider-id", Label: "vault"}
	snapshot := &console.Snapshot{Nodes: map[string]*console.Node{"kas": kas, "provider": provider}, Roots: map[string][]string{"provider": {"provider"}}}
	p, err := newKeyPlan("create:key", kas, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	p.keyID, p.algorithm, p.publicPEM = "new-kid", "ec:secp256r1", testPublicPEM(t)
	p.mode, p.providerID, p.wrappingKeyID = "remote", "provider-id", "remote-key-id"
	if p.Form() == nil {
		t.Fatal("missing form")
	}
	preview, err := p.Preview()
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"KAS ID: \"kas-id\"", "KAS URI: \"https://kas.example\"", "Replacement mode: remote", "Provider ID: \"provider-id\"", "Remote wrapping key ID: \"remote-key-id\""} {
		if !strings.Contains(preview, part) {
			t.Errorf("preview missing %q", part)
		}
	}
	f := &fakeKeyService{}
	if err := p.apply(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if !f.created || f.mode != policy.KeyMode_KEY_MODE_REMOTE || f.provider != "provider-id" || f.private == nil || f.private.GetKeyId() != "remote-key-id" || f.private.GetWrappedKey() != "" || f.public.GetPem() != p.publicPEM {
		t.Fatal("invalid remote create request")
	}
}

func TestKeyModeAndIdentifiersFailClosed(t *testing.T) {
	tests := map[string]func(*keyPlan){
		"missing mode":                    func(p *keyPlan) { p.mode = "" },
		"unsupported local mode":          func(p *keyPlan) { p.mode = "local" },
		"unsupported provider-root mode":  func(p *keyPlan) { p.mode = "provider" },
		"unknown mode":                    func(p *keyPlan) { p.mode = "other" },
		"public-only base":                func(p *keyPlan) { p.mode = "public_key" },
		"missing provider":                func(p *keyPlan) { p.providerID = "" },
		"provider not inventoried":        func(p *keyPlan) { p.providerID = "unlisted" },
		"missing wrapping ID":             func(p *keyPlan) { p.wrappingKeyID = "" },
		"unsafe wrapping ID":              func(p *keyPlan) { p.wrappingKeyID = "id\nother" },
		"format character in wrapping ID": func(p *keyPlan) { p.wrappingKeyID = "id\u200bother" },
		"format character in new key ID":  func(p *keyPlan) { p.keyID = "new\u202ekid" },
		"line separator in new key ID":    func(p *keyPlan) { p.keyID = "new\u2028kid" },
		"invalid UTF-8 in new key ID":     func(p *keyPlan) { p.keyID = "new\xffkid" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			p, f := testKeyFixture(t, true)
			mutate(p)
			if _, err := p.Preview(); err == nil {
				t.Fatal("invalid key parameters accepted")
			}
			if err := p.apply(context.Background(), f); err == nil || f.rotated {
				t.Fatal("invalid rotation applied")
			}
		})
	}
}

func TestRemoteReviewAndImpactCannotChange(t *testing.T) {
	tests := map[string]func(*keyPlan, *fakeKeyService){
		"wrapping key changed": func(p *keyPlan, _ *fakeKeyService) { p.wrappingKeyID = "different" },
		"provider changed":     func(p *keyPlan, _ *fakeKeyService) { p.providerID = "second" },
		"mode changed":         func(p *keyPlan, _ *fakeKeyService) { p.mode = "public_key" },
		"base changed": func(_ *keyPlan, f *fakeKeyService) {
			f.base = &policy.SimpleKasKey{KasUri: "https://other", PublicKey: &policy.SimpleKasPublicKey{Kid: "old-kid"}}
		},
		"mapping changed": func(_ *keyPlan, f *fakeKeyService) {
			f.mappings.KeyMappings[0].NamespaceMappings[0].Id = "new-namespace"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			p, f := testKeyFixture(t, true)
			if _, err := p.Preview(); err != nil {
				t.Fatal(err)
			}
			mutate(p, f)
			if err := p.apply(context.Background(), f); err == nil || f.rotated {
				t.Fatal("changed approved rotation applied")
			}
		})
	}
}

func TestGlobalBaseKeyUsesBothURIAndKID(t *testing.T) {
	p, f := testKeyFixture(t, false)
	// Same KID on a different KAS is a different, global base key.
	f.base = &policy.SimpleKasKey{KasUri: "https://another-kas", PublicKey: &policy.SimpleKasPublicKey{Kid: "old-kid"}}
	if _, err := p.Preview(); err != nil {
		t.Fatal(err)
	}
	if err := p.apply(context.Background(), f); err != nil || !f.rotated || f.mode != policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY {
		t.Fatalf("unrelated global base key blocked rotation: %v", err)
	}

	p, f = testKeyFixture(t, false)
	if _, err := p.Preview(); err != nil {
		t.Fatal(err)
	}
	f.base = &policy.SimpleKasKey{KasUri: "https://kas.example", PublicKey: &policy.SimpleKasPublicKey{Kid: "old-kid"}}
	if err := p.apply(context.Background(), f); err == nil || f.rotated {
		t.Fatal("new global base key did not block public-only rotation")
	}
}

func TestProviderInventoryMustBeConsistent(t *testing.T) {
	kas := &console.Node{Ref: "kas", Kind: "kas", ID: "kas-id"}
	for name, snapshot := range map[string]*console.Snapshot{
		"missing":    {Nodes: map[string]*console.Node{"kas": kas}, Roots: map[string][]string{"provider": {"missing"}}},
		"wrong kind": {Nodes: map[string]*console.Node{"kas": kas, "provider": {Ref: "provider", Kind: "key", ID: "id"}}, Roots: map[string][]string{"provider": {"provider"}}},
		"duplicate":  {Nodes: map[string]*console.Node{"kas": kas, "provider": {Ref: "provider", Kind: "provider", ID: "id"}}, Roots: map[string][]string{"provider": {"provider", "provider"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newKeyPlan("create:key", kas, snapshot); err == nil {
				t.Fatal("invalid inventory accepted")
			}
		})
	}
}

func advanceKeyForm(form *huh.Form, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, item := range batch {
			advanceKeyForm(form, item)
		}
		return
	}
	switch fmt.Sprintf("%T", msg) {
	case "huh.nextFieldMsg", "huh.nextGroupMsg", "huh.prevFieldMsg", "huh.prevGroupMsg":
		_, next := form.Update(msg)
		advanceKeyForm(form, next)
	}
}

func sendKeyForm(form *huh.Form, msg tea.Msg) {
	_, cmd := form.Update(msg)
	advanceKeyForm(form, cmd)
}

func TestRemoteFormRequiresModeAndProvider(t *testing.T) {
	p, _ := testKeyFixture(t, true)
	p.mode, p.providerID = "", ""
	form := p.Form()
	_ = form.Init()
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	down := tea.KeyMsg{Type: tea.KeyDown}
	sendKeyForm(form, enter) // key ID
	sendKeyForm(form, enter) // algorithm
	sendKeyForm(form, enter) // mode placeholder must not advance
	if p.mode != "" || !strings.Contains(form.View(), "Replacement mode") {
		t.Fatal("mode was selected implicitly")
	}
	sendKeyForm(form, down)
	sendKeyForm(form, enter)
	if p.mode != "remote" || !strings.Contains(form.View(), "Remote provider") {
		t.Fatalf("remote fields not shown: %q", form.View())
	}
	sendKeyForm(form, enter) // provider placeholder must not advance
	if p.providerID != "" || !strings.Contains(form.View(), "Remote provider") {
		t.Fatal("provider was selected implicitly")
	}
	sendKeyForm(form, down)
	sendKeyForm(form, enter)
	if p.providerID == "" {
		t.Fatal("provider selection was not retained")
	}
	sendKeyForm(form, enter) // wrapping ID
	if !strings.Contains(form.View(), "public key PEM") {
		t.Fatalf("public key field not reached: %q", form.View())
	}
	sendKeyForm(form, enter)
	if form.State != huh.StateCompleted {
		t.Fatalf("valid remote form did not complete: %q", form.View())
	}
	if _, err := p.Preview(); err != nil {
		t.Fatalf("valid form rejected: %v", err)
	}
}

func TestPublicOnlyFormSkipsRemoteFields(t *testing.T) {
	p, _ := testKeyFixture(t, false)
	p.mode, p.providerID, p.wrappingKeyID = "", "", ""
	form := p.Form()
	_ = form.Init()
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	down := tea.KeyMsg{Type: tea.KeyDown}
	sendKeyForm(form, enter)
	sendKeyForm(form, enter)
	sendKeyForm(form, down)
	sendKeyForm(form, down)
	sendKeyForm(form, enter)
	if p.mode != "public_key" || !strings.Contains(form.View(), "public key PEM") {
		t.Fatalf("public-only form did not skip remote fields: %q", form.View())
	}
	sendKeyForm(form, enter)
	if form.State != huh.StateCompleted {
		t.Fatalf("public-only form did not complete: %q", form.View())
	}
}

func TestNonBaseModeChangeRequiresNewPreview(t *testing.T) {
	p, f := testKeyFixture(t, false)
	p.mode, p.providerID, p.wrappingKeyID = "remote", "provider-id", "remote-key-id"
	if _, err := p.Preview(); err != nil {
		t.Fatal(err)
	}
	p.mode = "public_key"
	if err := p.apply(context.Background(), f); err == nil || f.rotated {
		t.Fatal("replacement mode changed without a new preview")
	}
}

func TestPublicPEMRejectsUnexpectedContent(t *testing.T) {
	p, _ := testKeyFixture(t, false)
	public, err := base64.StdEncoding.DecodeString(p.publicPEM)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(public)
	header := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"Comment": "unexpected"}, Bytes: block.Bytes})
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("private-material")})
	cases := map[string][]byte{
		"hidden prefix before valid block": append([]byte("-----BEGIN PUBLIC KEY-----\nnot-base64!\n"), public...),
		"PEM headers":                      header,
		"trailing private key":             append(append([]byte(nil), public...), private...),
		"leading whitespace":               append([]byte("\n"), public...),
		"trailing text":                    append(append([]byte(nil), public...), []byte("unexpected")...),
	}
	for name, decoded := range cases {
		t.Run(name, func(t *testing.T) {
			p, f := testKeyFixture(t, false)
			if _, err := p.Preview(); err != nil {
				t.Fatal(err)
			}
			p.publicPEM = base64.StdEncoding.EncodeToString(decoded)
			if err := p.apply(context.Background(), f); err == nil || f.rotated {
				t.Fatal("unexpected PEM content submitted after review")
			}
			if _, err := p.Preview(); err == nil {
				t.Fatal("unexpected PEM content accepted")
			}
			if err := p.apply(context.Background(), f); err == nil || f.rotated {
				t.Fatal("unexpected PEM content submitted")
			}
		})
	}
}

func TestCanonicalPublicPEMSubmitted(t *testing.T) {
	p, f := testKeyFixture(t, false)
	canonical, err := base64.StdEncoding.DecodeString(p.publicPEM)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(canonical)
	if block == nil || len(rest) != 0 {
		t.Fatal("bad test public key")
	}
	// Different wrapping and CRLF are valid but must not reach the service.
	noncanonical := "-----BEGIN PUBLIC KEY-----\r\n" + base64.StdEncoding.EncodeToString(block.Bytes) + "\r\n-----END PUBLIC KEY-----\r\n"
	p.publicPEM = base64.StdEncoding.EncodeToString([]byte(noncanonical))
	preview, err := p.Preview()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(preview, "checked again before submit") || !strings.Contains(preview, "not atomic") {
		t.Fatal("preview lacks concurrent-change limitation")
	}
	if err := p.apply(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if !f.rotated || f.public.GetPem() != base64.StdEncoding.EncodeToString(canonical) || f.public.GetPem() == p.publicPEM {
		t.Fatal("service did not receive canonical public PEM")
	}
}

func keyCommandStartsProcess(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, nested := range batch {
			if keyCommandStartsProcess(nested) {
				return true
			}
		}
		return false
	}
	return fmt.Sprintf("%T", msg) == "tea.execMsg"
}

func TestPublicKeyInputHasNoEditorOrLengthLimit(t *testing.T) {
	p, _ := testKeyFixture(t, false)
	p.publicPEM = ""
	form := p.Form()
	_ = form.Init()
	enter := tea.KeyMsg{Type: tea.KeyEnter}
	sendKeyForm(form, enter)
	sendKeyForm(form, enter)
	sendKeyForm(form, enter)
	if !strings.Contains(form.View(), "public key PEM") {
		t.Fatal("public key input not reached")
	}
	long := strings.Repeat("A", 4096)
	sendKeyForm(form, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(long)})
	if p.publicPEM != long {
		t.Fatalf("input truncated: got %d characters", len(p.publicPEM))
	}
	_, cmd := form.Update(tea.KeyMsg{Type: tea.KeyCtrlE})
	if keyCommandStartsProcess(cmd) {
		t.Fatal("public key input launched an external editor")
	}
	if p.publicPEM != long {
		t.Fatal("Ctrl+E changed key input")
	}
}

func TestCanonicalPublicPEMSubmittedOnCreate(t *testing.T) {
	kas := &console.Node{Ref: "kas", Kind: "kas", ID: "kas-id"}
	p, err := newKeyPlan("create:key", kas, &console.Snapshot{Nodes: map[string]*console.Node{"kas": kas}})
	if err != nil {
		t.Fatal(err)
	}
	p.keyID, p.mode, p.algorithm = "new-kid", "public_key", "ec:secp256r1"
	canonical := testPublicPEM(t)
	decoded, err := base64.StdEncoding.DecodeString(canonical)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(decoded)
	body := base64.StdEncoding.EncodeToString(block.Bytes)
	// An unusual, valid line width is normalized before a create request too.
	p.publicPEM = base64.StdEncoding.EncodeToString([]byte("-----BEGIN PUBLIC KEY-----\n" + body[:40] + "\n" + body[40:] + "\n-----END PUBLIC KEY-----"))
	if _, err := p.Preview(); err != nil {
		t.Fatal(err)
	}
	f := &fakeKeyService{}
	if err := p.apply(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if !f.created || f.public.GetPem() != canonical {
		t.Fatal("create did not send canonical public PEM")
	}
}
