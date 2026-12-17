package sdk

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/sdk/sdkconnect"
)

var ErrInvalid = errors.New("invalid type")

// Attribute rule types: operators!
const (
	hierarchy   = "hierarchy"
	allOf       = "allOf"
	anyOf       = "anyOf"
	unspecified = "unspecified"
	emptyTerm   = "DEFAULT"
)

// keySplitStep represents a which KAS a split with the associated ID should be shared with.
type keySplitStep struct {
	KAS, SplitID string
}

// Template for a KAS Access Object (KAO).
// It is filled in during manifest creation by splitting the key material (DEK) across each split ID,
// then wrapping each split with the KAS public key identified by the KID at each element.
type kaoTpl struct {
	KAS, SplitID string
	kid          string
	pem          string
	algorithm    ocrypto.KeyType
}

// AttributeNameFQN represents the FQN for an attribute.
type AttributeNameFQN struct {
	url, key string
}

// Lookup Table for KAS keys, indexed by ResourceLocator.
type rlKeyCache struct {
	c map[ResourceLocator]*policy.SimpleKasKey
}

func attributeURLPartsValid(parts []string) error {
	for i, part := range parts {
		if part == "" {
			return fmt.Errorf("%w: empty url path parts are not allowed", ErrInvalid)
		} else if i > 1 && // skip first two parts as they will have protocol slashes
			strings.Contains(part, "/") {
			return fmt.Errorf("%w: slash not allowed in name or values", ErrInvalid)
		}
	}
	return nil
}

func NewAttributeNameFQN(u string) (AttributeNameFQN, error) {
	re := regexp.MustCompile(`^(https?://[\w./-]+)/attr/([^/\s]*)$`)
	m := re.FindStringSubmatch(u)
	if len(m) < 3 || len(m[0]) == 0 {
		return AttributeNameFQN{}, fmt.Errorf("%w: attribute regex fail", ErrInvalid)
	}

	_, err := url.PathUnescape(m[2])
	if err != nil {
		return AttributeNameFQN{}, fmt.Errorf("%w: error in attribute name [%s]", ErrInvalid, m[2])
	}

	if err := attributeURLPartsValid(m); err != nil {
		return AttributeNameFQN{}, err
	}

	return AttributeNameFQN{u, strings.ToLower(u)}, nil
}

func (a AttributeNameFQN) String() string {
	return a.url
}

func (a AttributeNameFQN) Select(v string) AttributeValueFQN {
	u := fmt.Sprintf("%s/value/%s", a.url, url.PathEscape(v))
	return AttributeValueFQN{u, strings.ToLower(u)}
}

func (a AttributeNameFQN) Prefix() string {
	return a.url
}

func (a AttributeNameFQN) Authority() string {
	re := regexp.MustCompile(`^(https?://[\w./-]+)/attr/[^/\s]*$`)
	m := re.FindStringSubmatch(a.url)
	if m == nil {
		panic(ErrInvalid)
	}
	return m[1]
}

func (a AttributeNameFQN) Name() string {
	re := regexp.MustCompile(`^https?://[\w./-]+/attr/([^/\s]*)$`)
	m := re.FindStringSubmatch(a.url)
	if m == nil {
		panic("invalid attribute")
	}
	v, err := url.PathUnescape(m[1])
	if err != nil {
		panic(ErrInvalid)
	}
	return v
}

// AttributeValueFQN is a utility type to represent an FQN for an attribute value.
type AttributeValueFQN struct {
	url, key string
}

func NewAttributeValueFQN(u string) (AttributeValueFQN, error) {
	re := regexp.MustCompile(`^(https?://[\w./-]+)/attr/(\S*)/value/(\S*)$`)
	m := re.FindStringSubmatch(u)
	if len(m) < 4 || len(m[0]) == 0 {
		return AttributeValueFQN{}, fmt.Errorf("%w: attribute regex fail for [%s]", ErrInvalid, u)
	}

	_, err := url.PathUnescape(m[2])
	if err != nil {
		return AttributeValueFQN{}, fmt.Errorf("%w: error in attribute name [%s]", ErrInvalid, m[2])
	}
	_, err = url.PathUnescape(m[3])
	if err != nil {
		return AttributeValueFQN{}, fmt.Errorf("%w: error in attribute value [%s]", ErrInvalid, m[3])
	}

	if err := attributeURLPartsValid(m); err != nil {
		return AttributeValueFQN{}, err
	}

	return AttributeValueFQN{u, strings.ToLower(u)}, nil
}

func (a AttributeValueFQN) String() string {
	return a.url
}

func (a AttributeValueFQN) Authority() string {
	re := regexp.MustCompile(`^(https?://[\w./-]+)/attr/\S*/value/\S*$`)
	m := re.FindStringSubmatch(a.url)
	if m == nil {
		panic(ErrInvalid)
	}
	return m[1]
}

func (a AttributeValueFQN) Prefix() AttributeNameFQN {
	re := regexp.MustCompile(`^(https?://[\w./-]+/attr/\S*)/value/\S*$`)
	m := re.FindStringSubmatch(a.url)
	if m == nil {
		panic(ErrInvalid)
	}
	p, err := NewAttributeNameFQN(m[1])
	if err != nil {
		panic(ErrInvalid)
	}
	return p
}

func (a AttributeValueFQN) Value() string {
	re := regexp.MustCompile(`^https?://[\w./-]+/attr/\S*/value/(\S*)$`)
	m := re.FindStringSubmatch(a.String())
	if m == nil {
		panic(ErrInvalid)
	}
	v, err := url.PathUnescape(m[1])
	if err != nil {
		panic(ErrInvalid)
	}
	return v
}

func (a AttributeValueFQN) Name() string {
	re := regexp.MustCompile(`^https?://[\w./-]+/attr/(\S*)/value/\S*$`)
	m := re.FindStringSubmatch(a.url)
	if m == nil {
		panic("invalid attributeInstance")
	}
	v, err := url.PathUnescape(m[1])
	if err != nil {
		panic("invalid attributeInstance")
	}
	return v
}

// Structure capable of generating a split plan from a given set of data tags.
type granter struct {
	logger *slog.Logger

	// The data attributes (tags) that this granter is responsible for.
	tags []AttributeValueFQN

	// Attribute definitions supply rule information for split planning.
	attributes map[string]*policy.Attribute

	// Map from attribute values to KAS and key identifier.
	mapTable map[string][]*ResourceLocator

	// Whether mapped keys were found.
	typ grantType

	// The key cache to store KAS keys.
	keyCache *rlKeyCache
}

func (r *granter) addMappedKey(fqn AttributeValueFQN, sk *policy.SimpleKasKey) error {
	key := sk.GetPublicKey()
	if key == nil || key.GetKid() == "" || key.GetPem() == "" {
		r.logger.Debug(
			"invalid cached key in policy service",
			slog.String("kas", sk.GetKasUri()),
			slog.Any("value", fqn),
		)
		return fmt.Errorf("invalid cached key in policy service associated with [%s]", fqn)
	}
	if r.mapTable == nil {
		r.mapTable = make(map[string][]*ResourceLocator)
	}
	rls := r.mapTable[fqn.key]
	if rls == nil {
		rls = make([]*ResourceLocator, 0)
		r.mapTable[fqn.key] = rls
	}

	rl, err := newKASResourceLocator(sk.GetKasUri())
	if err != nil {
		r.logger.Debug(
			"invalid KAS URL in policy service",
			slog.String("kas", sk.GetKasUri()),
			slog.Any("value", fqn),
			slog.Any("error", err),
		)
		return fmt.Errorf("invalid KAS URL in policy service associated with [%s]: %w", fqn, err)
	}
	rl.identifier = key.GetKid()
	r.logger.Debug(
		"added mapped key",
		slog.Any("fqn", fqn),
		slog.String("kas", sk.GetKasUri()),
		slog.String("kid", key.GetKid()),
		slog.String("alg", algProto2String(policy.KasPublicKeyAlgEnum(key.GetAlgorithm()))),
	)
	rls = append(rls, rl)
	r.mapTable[fqn.key] = rls
	r.keyCache.c[*rl] = sk
	return nil
}

// newKASResourceLocator also requires an actual host; NewResourceLocator accepts
// scheme-only strings, which would otherwise disappear during split reduction.
func newKASResourceLocator(endpoint string) (*ResourceLocator, error) {
	rl, err := NewResourceLocator(endpoint)
	if err != nil {
		return nil, err
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("invalid KAS endpoint: %w", err)
	}
	if parsed.Hostname() == "" {
		return nil, errors.New("KAS endpoint must have a host")
	}
	return rl, nil
}

type grantType int

const (
	noKeysFound grantType = iota
	mappedFound
)

// newGranterFromService resolves effective mapped keys for each requested value.
func newGranterFromService(ctx context.Context, logger *slog.Logger, keyCache *kasKeyCache, as sdkconnect.AttributesServiceClient, fqns ...AttributeValueFQN) (granter, error) {
	fqnsStr := make([]string, len(fqns))
	for i, v := range fqns {
		fqnsStr[i] = v.String()
	}
	g := granter{
		logger:     logger,
		tags:       fqns,
		attributes: make(map[string]*policy.Attribute),
		keyCache:   &rlKeyCache{c: make(map[ResourceLocator]*policy.SimpleKasKey)},
	}
	km, err := as.GetKeyMappingsByFqns(ctx, &attributes.GetKeyMappingsByFqnsRequest{Fqns: fqnsStr})
	if err != nil {
		return granter{}, fmt.Errorf("failed to resolve attribute key mappings: %w", err)
	}
	for _, fqn := range fqns {
		m := km.GetFqnKeyMappings()[fqn.key]
		g.attributes[fqn.key] = &policy.Attribute{Fqn: fqn.Prefix().String(), Rule: m.GetRule()}
		for _, key := range m.GetKeys() {
			if err := g.addMappedKey(fqn, key); err != nil {
				return granter{}, err
			}
			g.typ = mappedFound
			storeKeysToCache([]*policy.SimpleKasKey{key}, keyCache)
		}
	}
	return g, nil
}

func algProto2String(e policy.KasPublicKeyAlgEnum) string {
	switch e {
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_EC_SECP256R1:
		return string(ocrypto.EC256Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_EC_SECP384R1:
		return string(ocrypto.EC384Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_EC_SECP521R1:
		return string(ocrypto.EC521Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_RSA_2048:
		return string(ocrypto.RSA2048Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_RSA_4096:
		return string(ocrypto.RSA4096Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_HPQT_XWING:
		return string(ocrypto.HybridXWingKey)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_HPQT_SECP256R1_MLKEM768:
		return string(ocrypto.HybridSecp256r1MLKEM768Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_HPQT_SECP384R1_MLKEM1024:
		return string(ocrypto.HybridSecp384r1MLKEM1024Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_MLKEM_768:
		return string(ocrypto.MLKEM768Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_MLKEM_1024:
		return string(ocrypto.MLKEM1024Key)
	case policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_UNSPECIFIED:
		return ""
	}
	return ""
}

func storeKeysToCache(keys []*policy.SimpleKasKey, c *kasKeyCache) {
	for _, key := range keys {
		alg, err := formatAlg(key.GetPublicKey().GetAlgorithm())
		if err != nil {
			continue
		}
		c.store(KASInfo{URL: key.GetKasUri(), KID: key.GetPublicKey().GetKid(), Algorithm: alg, PublicKey: key.GetPublicKey().GetPem()})
	}
}

// newGranterFromAttributes resolves mapped keys offline using value, definition,
// then namespace precedence.
func newGranterFromAttributes(logger *slog.Logger, keyCache *kasKeyCache, attrs ...*policy.Value) (granter, error) {
	g := granter{
		logger:     logger,
		attributes: make(map[string]*policy.Attribute),
		tags:       make([]AttributeValueFQN, len(attrs)),
		keyCache:   &rlKeyCache{c: make(map[ResourceLocator]*policy.SimpleKasKey)},
	}
	for i, v := range attrs {
		fqn, err := NewAttributeValueFQN(v.GetFqn())
		if err != nil {
			return granter{}, err
		}
		g.tags[i] = fqn
		def := v.GetAttribute()
		if def == nil {
			return granter{}, fmt.Errorf("no associated definition with value [%s]", fqn)
		}
		ns := def.GetNamespace()
		if ns == nil {
			return granter{}, fmt.Errorf("no associated namespace with definition [%s] from value [%s]", def.GetFqn(), fqn)
		}
		g.attributes[fqn.key] = def
		keys := v.GetKasKeys()
		if len(keys) == 0 {
			keys = def.GetKasKeys()
		}
		if len(keys) == 0 {
			keys = ns.GetKasKeys()
		}
		for _, key := range keys {
			if err := g.addMappedKey(fqn, key); err != nil {
				return granter{}, err
			}
			g.typ = mappedFound
			storeKeysToCache([]*policy.SimpleKasKey{key}, keyCache)
		}
	}
	return g, nil
}

type singleAttributeClause struct {
	def    *policy.Attribute
	values []AttributeValueFQN
}

type attributeBooleanExpression struct {
	must []singleAttributeClause
}

func (e attributeBooleanExpression) String() string {
	if len(e.must) == 0 {
		return "∅"
	}
	var sb strings.Builder
	for i, clause := range e.must {
		if i > 0 {
			sb.WriteString("&")
		}
		switch len(clause.values) {
		case 0:
			sb.WriteString(clause.def.GetFqn())
		case 1:
			sb.WriteString(clause.values[0].String())
		default:
			sb.WriteString(clause.def.GetFqn())
			sb.WriteString("/value/{")
			for j, v := range clause.values {
				if j > 0 {
					sb.WriteString(",")
				}
				sb.WriteString(v.Value())
			}
			sb.WriteString("}")
		}
	}
	return sb.String()
}

func (r granter) resolveTemplate(_ context.Context, _ string, genSplitID func() string) ([]kaoTpl, error) {
	b := r.constructAttributeBoolean()
	k := r.assignKeysTo(*b)

	k = k.reduce()
	l := k.Len()
	if l == 0 {
		return []kaoTpl{}, nil
	}
	p := make([]kaoTpl, 0, l)
	for _, v := range k.values {
		splitID := ""
		if l > 1 {
			splitID = genSplitID()
		}
		for _, o := range v.values {
			kpub, ok := r.keyCache.c[*o]
			if !ok || kpub.GetPublicKey() == nil || kpub.GetPublicKey().GetPem() == "" {
				return nil, fmt.Errorf("no key found for resource locator [%s]", o)
			}
			algorithm, err := PolicyAlgorithmToKeyType(kpub.GetPublicKey().GetAlgorithm())
			if err != nil {
				return nil, fmt.Errorf("invalid algorithm [%v] for kas %s with kid [%s]: %w", kpub.GetPublicKey().GetAlgorithm(), kpub.GetKasUri(), kpub.GetPublicKey().GetKid(), err)
			}
			p = append(p, kaoTpl{o.KASURI(), splitID, o.ID(), kpub.GetPublicKey().GetPem(), algorithm})
		}
	}
	return p, nil
}

func (r granter) constructAttributeBoolean() *attributeBooleanExpression {
	prefixes := make(map[string]*singleAttributeClause)
	sortedPrefixes := make([]string, 0)
	for _, aP := range r.tags {
		a := aP
		p := strings.ToLower(a.Prefix().String())
		if clause, ok := prefixes[p]; ok {
			// An omitted mapping may not carry a rule; prefer the definition
			// of a value that actually has mapped keys.
			if len(r.mapTable[clause.values[0].key]) == 0 && len(r.mapTable[a.key]) > 0 {
				clause.def = r.attributes[a.key]
			}
			clause.values = append(clause.values, a)
		} else if attr := r.attributes[a.key]; attr != nil {
			prefixes[p] = &singleAttributeClause{attr, []AttributeValueFQN{a}}
			sortedPrefixes = append(sortedPrefixes, p)
		}
	}
	must := make([]singleAttributeClause, 0, len(prefixes))[0:0]
	for _, p := range sortedPrefixes {
		must = append(must, *prefixes[p])
	}
	return &attributeBooleanExpression{must}
}

type keyClause struct {
	operator string
	values   []*ResourceLocator
}

func (e keyClause) String() string {
	if len(e.values) == 1 && e.values[0].KASURI() == "" {
		return "[" + emptyTerm + "]"
	}
	if len(e.values) == 1 {
		return "(" + e.values[0].String() + ")"
	}
	var sb strings.Builder
	sb.WriteString("(")
	op := "⋀"
	if e.operator == anyOf {
		op = "⋁"
	}
	for i, v := range e.values {
		if i > 0 {
			sb.WriteString(op)
		}
		sb.WriteString(v.String())
	}
	sb.WriteString(")")
	return sb.String()
}

type booleanKeyExpression struct {
	values []keyClause
}

func (e booleanKeyExpression) String() string {
	var sb strings.Builder
	for i, v := range e.values {
		if i > 0 {
			sb.WriteString("&")
		}
		sb.WriteString(v.String())
	}
	return sb.String()
}

func ruleToOperator(e policy.AttributeRuleTypeEnum) string {
	switch e {
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF:
		return allOf
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF:
		return anyOf
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY:
		return hierarchy
	case policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED:
		return unspecified
	}
	return ""
}

func (r *granter) assignKeysTo(e attributeBooleanExpression) booleanKeyExpression {
	kcs := make([]keyClause, 0, len(e.must))
	for _, clause := range e.must {
		kcv := make([]*ResourceLocator, 0, len(clause.values))
		for _, term := range clause.values {
			mv, ok := r.mapTable[term.key]
			if ok {
				kcv = append(kcv, mv...)
			}
		}
		op := ruleToOperator(clause.def.GetRule())
		if op == unspecified {
			r.logger.Warn("unknown attribute rule type", slog.Any("rule", clause))
		}
		kc := keyClause{
			operator: op,
			values:   kcv,
		}
		kcs = append(kcs, kc)
	}

	return booleanKeyExpression{
		values: kcs,
	}
}

// remove duplicates, sort a set of strings
func sortedNoDupes(l []*ResourceLocator) disjunction {
	set := map[string]bool{}
	list := make([]*ResourceLocator, 0)
	for _, e := range l {
		kas := e.String()
		if kas != "" && !set[kas] {
			set[kas] = true
			list = append(list, e)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Less(list[j])
	})
	return list
}

type disjunction []*ResourceLocator

func (l disjunction) Less(r disjunction) bool {
	m := min(len(l), len(r))
	for i := 1; i <= m; i++ {
		if l[i].Less(r[i]) {
			return true
		}
		if r[i].Less(l[i]) {
			return false
		}
	}
	return len(l) < len(r)
}

func (l disjunction) Equal(r disjunction) bool {
	if len(l) != len(r) {
		return false
	}
	for i, v := range l {
		if !v.Equals(*r[i]) {
			return false
		}
	}
	return true
}

func within(l []disjunction, e disjunction) bool {
	for _, v := range l {
		if e.Equal(v) {
			return true
		}
	}
	return false
}

func (e booleanKeyExpression) Len() int {
	c := 0
	for _, v := range e.values {
		c += len(v.values)
	}
	return c
}

func (e booleanKeyExpression) reduce() booleanKeyExpression {
	var conjunction []disjunction
	for _, v := range e.values {
		switch v.operator {
		case anyOf:
			terms := sortedNoDupes(v.values)
			if len(terms) > 0 && !within(conjunction, terms) {
				conjunction = append(conjunction, terms)
			}
		default:
			for _, k := range v.values {
				if k.KASURI() == "" {
					continue
				}
				terms := []*ResourceLocator{k}
				if !within(conjunction, terms) {
					conjunction = append(conjunction, terms)
				}
			}
		}
	}
	if len(conjunction) == 0 {
		return booleanKeyExpression{}
	}
	values := make([]keyClause, len(conjunction))
	for i, d := range conjunction {
		pki := make([]*ResourceLocator, len(d))
		copy(pki, d)
		values[i] = keyClause{
			operator: anyOf,
			values:   pki,
		}
	}
	return booleanKeyExpression{values}
}
