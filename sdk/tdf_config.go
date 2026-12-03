package sdk

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/protocol/go/policy"
)

const (
	tdf3KeySize        = 2048
	defaultSegmentSize = 2 * 1024 * 1024 // 2mb
	maxSegmentSize     = defaultSegmentSize * 2
	minSegmentSize     = 16 * 1024
	DefaultRSAKeySize  = 2048
	ECKeySize256       = 256
	ECKeySize384       = 384
	ECKeySize521       = 521

	// inputSizeUnknown marks a payload whose length cannot be established
	// before it is read.
	inputSizeUnknown = -1
)

// TDFFormat once selected a manifest serialization. Only JSON was ever
// implemented, and nothing reads this.
//
// Deprecated: unused; the manifest is always JSON.
type TDFFormat = int

const (
	// Deprecated: unused; the manifest is always JSON.
	JSONFormat = iota
	// Deprecated: never implemented.
	XMLFormat
)

const (
	schemeHTTPS     = "https"
	schemeSeperator = "://"
)

// IntegrityAlgorithm named an integrity algorithm without saying what it was
// allowed to protect.
//
// Deprecated: the root signature and the segment hashes accept different sets
// of algorithms, which one type cannot express. Use [RootIntegrityAlg] or
// [SegmentIntegrityAlg].
type IntegrityAlgorithm = int

const (
	// HS256 selects HMAC-SHA256.
	//
	// Deprecated: use [RootHS256] or [SegmentHS256].
	HS256 = iota
	// GMAC selects AES-GCM tag extraction.
	//
	// Deprecated: use [SegmentGMAC]. GMAC is not a legal root algorithm.
	GMAC
)

// RootIntegrityAlg is the algorithm that signs a TDF's aggregate hash -- the
// concatenation of every segment hash, in manifest order. The root signature is
// the only thing that authenticates the manifest's description of the payload,
// so a segment list that has been truncated, reordered, or duplicated is caught
// here or not at all.
//
// HS256 is the only value, and this type exists to say so at compile time. The
// aggregate hash is manifest data that never passed through the AEAD, so
// tag extraction has nothing to extract: a "GMAC" root signature is just a copy
// of the last segment hash, producible by an attacker with no key.
type RootIntegrityAlg int

// RootHS256 is an HMAC-SHA256 over the aggregate hash, keyed by the payload
// key. It is the default, the only supported value, and what every TDF in the
// wild already declares.
const RootHS256 RootIntegrityAlg = iota

// SegmentIntegrityAlg is the algorithm that authenticates a single segment's
// bytes. Unlike the root, both values are genuine authenticators, because the
// input is data the cipher itself produced.
type SegmentIntegrityAlg int

const (
	// SegmentHS256 is an HMAC-SHA256 over the segment's bytes, keyed by the
	// payload key. It is the only meaningful choice when those bytes are not
	// AEAD output -- a plaintext segment has no tag to read out -- which the
	// experimental writer can produce and the stable one cannot. Readers must
	// keep accepting it either way.
	SegmentHS256 SegmentIntegrityAlg = iota
	// SegmentGMAC reads out the AES-GCM tag the cipher already computed over
	// exactly this segment's ciphertext. It is the default, and what
	// essentially every existing TDF declares.
	SegmentGMAC
)

// String returns the manifest spelling of the algorithm. Out-of-range values
// have no spelling: the type is int-backed, so they are representable, and
// naming one "HS256" in a manifest would claim a signature that was never
// computed.
func (a RootIntegrityAlg) String() string {
	if a == RootHS256 {
		return hmacIntegrityAlgorithm
	}
	return fmt.Sprintf("RootIntegrityAlg(%d)", int(a))
}

// String returns the manifest spelling of the algorithm. See
// [RootIntegrityAlg.String] on out-of-range values.
func (a SegmentIntegrityAlg) String() string {
	switch a {
	case SegmentHS256:
		return hmacIntegrityAlgorithm
	case SegmentGMAC:
		return gmacIntegrityAlgorithm
	}
	return fmt.Sprintf("SegmentIntegrityAlg(%d)", int(a))
}

// KASInfo contains Key Access Server information.
type KASInfo struct {
	// URL of the KAS server
	URL string
	// Public key can be empty.
	// If it is empty, the public key will be fetched from the KAS server.
	PublicKey string
	// Key identifier associated with the given key, if present.
	KID string
	// The algorithm associated with this key
	Algorithm string
	// If this KAS should be used as the default for 'encrypt' calls
	Default bool
}

type TDFOption func(*TDFConfig) error

// TDFConfig Internal config struct for building TDF options.
type TDFConfig struct {
	autoconfigure              bool
	defaultSegmentSize         int64
	inputSize                  int64
	metaData                   string
	mimeType                   string
	assertions                 []AssertionConfig
	attributes                 []AttributeValueFQN
	attributeValues            []*policy.Value
	kasInfoList                []KASInfo
	kaoTemplate                []kaoTpl
	splitPlan                  []keySplitStep
	preferredKeyWrapAlg        ocrypto.KeyType
	useHex                     bool
	excludeVersionFromManifest bool
	addDefaultAssertion        bool
	// maxSegmentEncryptions overrides maxAESGCMSegmentsPerDEK when non-zero.
	// Only tests set it, through withMaxSegmentEncryptions.
	maxSegmentEncryptions uint64
}

func newTDFConfig(opt ...TDFOption) (*TDFConfig, error) {
	c := &TDFConfig{
		autoconfigure:       true,
		defaultSegmentSize:  defaultSegmentSize,
		inputSize:           inputSizeUnknown,
		addDefaultAssertion: false,
	}

	for _, o := range opt {
		err := o(c)
		if err != nil {
			return nil, err
		}
	}

	return c, nil
}

// WithDataAttributes appends the given data attributes to the bound policy
func WithDataAttributes(attributes ...string) TDFOption {
	return func(c *TDFConfig) error {
		c.attributeValues = nil
		for _, a := range attributes {
			v, err := NewAttributeValueFQN(a)
			if err != nil {
				return err
			}
			c.attributes = append(c.attributes, v)
		}
		return nil
	}
}

// WithDataAttributeValues appends the given data attributes to the bound policy.
// Unlike `WithDataAttributes`, this will not trigger an attribute definition lookup
// during autoconfigure. That is, to use autoconfigure in an 'offline' context,
// you must first store the relevant attribute information locally and load
// it to the `CreateTDF` method with this option.
// DEPRECATION: This option is deprecated and will be removed in a future release.
func WithDataAttributeValues(attributes ...*policy.Value) TDFOption {
	return func(c *TDFConfig) error {
		c.attributes = make([]AttributeValueFQN, len(attributes))
		c.attributeValues = make([]*policy.Value, len(attributes))
		for i, a := range attributes {
			c.attributeValues[i] = a
			afqn, err := NewAttributeValueFQN(a.GetFqn())
			if err != nil {
				// TODO: update service to validate and encode FQNs properly
				return err
			}
			c.attributes[i] = afqn
		}
		return nil
	}
}

// WithKasInformation adds all the kas urls and their corresponding public keys
// that is required to create and read the tdf.
// For writing TDFs, this is optional, but adding it can bypass key lookup.
//
// During creation, if the public key is set, the kas will not be contacted for the latest key.
// Please make sure to set the KID if the PublicKey is set to include a KID in any key wrappers.
func WithKasInformation(kasInfoList ...KASInfo) TDFOption {
	return func(c *TDFConfig) error {
		newKasInfos := make([]KASInfo, 0)
		newKasInfos = append(newKasInfos, kasInfoList...)
		c.kasInfoList = newKasInfos

		return nil
	}
}

func withSplitPlan(p ...keySplitStep) TDFOption {
	return func(c *TDFConfig) error {
		c.splitPlan = make([]keySplitStep, len(p))
		copy(c.splitPlan, p)
		c.autoconfigure = false
		return nil
	}
}

// WithMetaData returns an Option that add metadata to TDF.
func WithMetaData(metaData string) TDFOption {
	return func(c *TDFConfig) error {
		c.metaData = metaData
		return nil
	}
}

func WithMimeType(mimeType string) TDFOption {
	return func(c *TDFConfig) error {
		c.mimeType = mimeType
		return nil
	}
}

// withMaxSegmentEncryptions lowers the AES-GCM segment encryption cap so tests
// can reach ErrAESGCMExhausted without encrypting 2^32 segments.
func withMaxSegmentEncryptions(n uint64) TDFOption {
	return func(c *TDFConfig) error {
		c.maxSegmentEncryptions = n
		return nil
	}
}

// WithSegmentSize returns an Option that set the default segment size within the TDF. Any excessively large or small
// values will be replaced with a supported value.
func WithSegmentSize(size int64) TDFOption {
	if size > maxSegmentSize {
		size = maxSegmentSize
	} else if size < minSegmentSize {
		size = minSegmentSize
	}
	return func(c *TDFConfig) error {
		c.defaultSegmentSize = size
		return nil
	}
}

// WithInputSize declares the payload length, in bytes, for the reader passed to
// CreateTDF. Supply it when the reader cannot report its own length — a pipe, a
// network stream — but the length is known anyway: it lets the archive keep the
// compact ZIP32 layout that an unmeasurable payload has to give up. When the reader
// is seekable the length is recovered automatically and this option is unnecessary.
//
// The declared length is exact, not an upper bound: reading stops after size bytes
// even if the reader has more to give, and a reader that reaches EOF first fails the
// call rather than producing a TDF that is silently short of the payload.
func WithInputSize(size int64) TDFOption {
	return func(c *TDFConfig) error {
		if size < 0 {
			return fmt.Errorf("WithInputSize: size must not be negative, got %d", size)
		}
		c.inputSize = size
		return nil
	}
}

// WithDefaultAssertion returns an Option that adds a default assertion to the TDF.
func WithSystemMetadataAssertion() TDFOption {
	return func(c *TDFConfig) error {
		c.addDefaultAssertion = true
		return nil
	}
}

// WithAssertions returns an Option that add assertions to TDF.
func WithAssertions(assertionList ...AssertionConfig) TDFOption {
	return func(c *TDFConfig) error {
		c.assertions = append(c.assertions, assertionList...)
		return nil
	}
}

// WithAutoconfigure toggles inferring KAS info for encrypt from data attributes.
// This will use the Attributes service to look up key access grants.
// These are KAS URLs associated with attributes.
// Defaults to enabled.
func WithAutoconfigure(enable bool) TDFOption {
	return func(c *TDFConfig) error {
		c.autoconfigure = enable
		c.splitPlan = nil
		return nil
	}
}

// Deprecated: WithWrappingKeyAlg sets the key type for the TDF wrapping key for both storage and transit.
func WithWrappingKeyAlg(keyType ocrypto.KeyType) TDFOption {
	return func(c *TDFConfig) error {
		if keyType == "" {
			return errors.New("key type missing")
		}
		c.preferredKeyWrapAlg = keyType
		return nil
	}
}

// WithTargetMode sets the target schema mode for the TDF
func WithTargetMode(mode string) TDFOption {
	return func(c *TDFConfig) error {
		if mode != "" {
			lessThan, err := isLessThanSemver(mode, hexSemverThreshold)
			if err != nil {
				return fmt.Errorf("isLessThanSemver failed: %w", err)
			}
			c.useHex = lessThan
			c.excludeVersionFromManifest = lessThan
		} else {
			c.useHex = false
			c.excludeVersionFromManifest = false
		}
		return nil
	}
}

// Schema Validation where 0 = none (skip), 1 = lax (allowing novel entries, 'falsy' values for unkowns), 2 = strict (rejecting novel entries, strict match to manifest schema)
type SchemaValidationIntensity int

const (
	Skip SchemaValidationIntensity = iota
	Lax
	Strict
	unreasonable = 100
)

type TDFReaderOption func(*TDFReaderConfig) error

type TDFReaderConfig struct {
	verifiers                    AssertionVerificationKeys
	disableAssertionVerification bool

	schemaValidationIntensity SchemaValidationIntensity
	kasSessionKey             ocrypto.KeyPair
	kasAllowlist              AllowList   // KAS URLs that are allowed to be used for reading TDFs
	ignoreAllowList           bool        // If true, the kasAllowlist will be ignored, and all KAS URLs will be allowed
	kasResolver               KASResolver // Optional resolver mapping logical KAS identities to candidate endpoints
	preserveKASPath           bool        // Copied from the SDK's WithKASPathPrefixPreservation setting
	fulfillableObligationFQNs []string
	maxManifestSize           int64 // 0 means no limit; see WithMaxManifestSize
}

// AllowList is the set of KAS endpoints a reader may contact. Keys are
// normalized "scheme://host:port" addresses, optionally followed by a KAS path
// prefix (see Add).
//
// By default only the host is compared: a KAS URL is allowed when its
// "scheme://host:port" key is present, whatever the URL's path. This is safe
// because, by default, the SDK dials only scheme://host:port.
//
// When the SDK honours KAS path prefixes (WithKASPathPrefixPreservation, or a
// reader configured with WithKASResolver), matching is path-aware: a host key
// whose value is true allows every path on that host; otherwise the URL's
// normalized path prefix must match a path-scoped key exactly.
type AllowList map[string]bool

func getKasAddress(kasURL string) (string, error) {
	// default to https if no scheme is provided
	if !strings.Contains(kasURL, schemeSeperator) {
		kasURL = schemeHTTPS + schemeSeperator + kasURL
	}
	parsedURL, err := url.Parse(kasURL)
	if err != nil {
		return "", fmt.Errorf("cannot parse kas url(%s): %w", kasURL, err)
	}
	if parsedURL.Hostname() == "" {
		return "", fmt.Errorf("no host parsed from url: %s", kasURL)
	}

	// Default to port 443 if scheme is https and no port is provided
	if parsedURL.Port() != "" {
		parsedURL.Host = net.JoinHostPort(parsedURL.Hostname(), parsedURL.Port())
	} else if parsedURL.Scheme == schemeHTTPS {
		parsedURL.Host = net.JoinHostPort(parsedURL.Hostname(), "443")
	}

	// Reconstruct the URL with only the scheme, host, and port
	parsedURL.Path = ""
	parsedURL.RawQuery = ""
	parsedURL.Fragment = ""

	return parsedURL.String(), nil
}

func newAllowList(kasList []string) (AllowList, error) {
	allowList := make(AllowList, len(kasList))
	for _, kasURL := range kasList {
		err := allowList.Add(kasURL)
		if err != nil {
			return nil, fmt.Errorf("error adding kas url(%s) to allowlist: %w", kasURL, err)
		}
	}
	return allowList, nil
}

// IsAllowed reports whether kasURL's scheme, host and port are on the
// allowlist. It ignores the path; see AllowList.
func (a AllowList) IsAllowed(kasURL string) bool {
	if a == nil {
		return false // No allowlist, so no URLs are allowed
	}
	kasAddress, err := getKasAddress(kasURL)
	if err != nil {
		return false // If we can't parse the URL, we can't allow it
	}
	_, ok := a[kasAddress]
	return ok
}

// Add adds kasURL to the allowlist. A URL without a path (or whose path is
// only "/kas") allows its whole host and is stored as host key = true. A URL
// with a path prefix, such as "https://gw.example/gateway/kas", is stored as
// the path-scoped key "https://gw.example:443/gateway" = true; its host key is
// recorded as false (unless the host is already allowed host-wide) so that
// host-only matching keeps working while path-aware matching only allows that
// exact prefix.
func (a AllowList) Add(kasURL string) error {
	if a == nil {
		a = make(AllowList)
	}
	kasAddress, err := getKasAddress(kasURL)
	if err != nil {
		// If we can't parse the URL, we can't add it to the allowlist
		return fmt.Errorf("error parsing kas url(%s): %w", kasURL, err)
	} else if kasAddress == "" {
		return fmt.Errorf("kas url(%s) not parsed", kasURL)
	}

	prefix, prefixErr := kasURLPathPrefix(kasURL)
	if prefixErr == nil && prefix == "" {
		a[kasAddress] = true
		return nil
	}
	if _, ok := a[kasAddress]; !ok {
		a[kasAddress] = false
	}
	// A path that is not a valid KAS prefix keeps host-only matching working
	// but allows nothing under path-aware matching.
	if prefixErr == nil {
		a[kasAddress+prefix] = true
	}
	return nil
}

// allows reports whether kasURL is allowed, using path-aware matching when
// pathAware is set and host-only matching (IsAllowed) otherwise.
func (a AllowList) allows(kasURL string, pathAware bool) bool {
	if !pathAware {
		return a.IsAllowed(kasURL)
	}
	if a == nil {
		return false
	}
	kasAddress, err := getKasAddress(kasURL)
	if err != nil {
		return false
	}
	prefix, err := kasURLPathPrefix(kasURL)
	if err != nil {
		return false
	}
	if a[kasAddress] {
		return true
	}
	return prefix != "" && a[kasAddress+prefix]
}

// kasURLPathPrefix returns the normalized KAS path prefix of kasURL, applying
// the same scheme default as getKasAddress.
func kasURLPathPrefix(kasURL string) (string, error) {
	if !strings.Contains(kasURL, schemeSeperator) {
		kasURL = schemeHTTPS + schemeSeperator + kasURL
	}
	u, err := url.Parse(kasURL)
	if err != nil {
		return "", err
	}
	return kasPathPrefix(u)
}

func newTDFReaderConfig(opt ...TDFReaderOption) (*TDFReaderConfig, error) {
	c := &TDFReaderConfig{
		disableAssertionVerification: false,
	}

	for _, o := range opt {
		err := o(c)
		if err != nil {
			return nil, err
		}
	}

	if c.kasSessionKey == nil {
		// Default to RSA 2048
		err := WithSessionKeyType(ocrypto.RSA2048Key)(c)
		if err != nil {
			return nil, err
		}
	}

	return c, nil
}

// WithMaxManifestSize sets the maximum allowed manifest size, in bytes, for the TDF reader.
// By default there is no limit: the manifest grows with the policy size and the number of
// segments, so very large payloads legitimately carry very large manifests. A declared
// manifest size is always bounded by the archive itself, so this option is not needed to
// reject forged ZIP sizes; use it to cap how much memory a manifest read may allocate.
// size must be greater than 0.
func WithMaxManifestSize(size int64) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		if size <= 0 {
			return errors.New("max manifest size must be greater than 0")
		}
		c.maxManifestSize = size
		return nil
	}
}

func WithAssertionVerificationKeys(keys AssertionVerificationKeys) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.verifiers = keys
		return nil
	}
}

func WithSchemaValidation(intensity SchemaValidationIntensity) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.schemaValidationIntensity = intensity
		return nil
	}
}

func WithDisableAssertionVerification(disable bool) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.disableAssertionVerification = disable
		return nil
	}
}

func WithSessionKeyType(keyType ocrypto.KeyType) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		kasSessionKey, err := ocrypto.NewKeyPair(keyType)
		if err != nil {
			return fmt.Errorf("failed to create %v key pair: %w", keyType, err)
		}
		c.kasSessionKey = kasSessionKey
		return nil
	}
}

func WithKasAllowlist(kasList []string) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		allowlist, err := newAllowList(kasList)
		if err != nil {
			return fmt.Errorf("failed to create kas allowlist: %w", err)
		}
		c.kasAllowlist = allowlist
		return nil
	}
}

func withKasAllowlist(kasList AllowList) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.kasAllowlist = kasList
		return nil
	}
}

func WithIgnoreAllowlist(ignore bool) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.ignoreAllowList = ignore
		return nil
	}
}

func WithTDFFulfillableObligationFQNs(fqns []string) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.fulfillableObligationFQNs = fqns
		return nil
	}
}

// WithKASResolver configures a pluggable resolver that maps each logical KAS
// identity from a TDF manifest to an ordered list of candidate network
// locations. The KAS allowlist is evaluated, path-aware, against the logical
// KAS URI before the resolver is invoked. Resolved locations are dialed with
// their path prefix and are not allowlist-checked: the resolver is trusted
// code that decides where the caller's credentials are sent (see
// KASResolver). Passing nil preserves default direct-dial behavior.
func WithKASResolver(r KASResolver) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.kasResolver = r
		return nil
	}
}

func withSessionKey(k ocrypto.KeyPair) TDFReaderOption {
	return func(c *TDFReaderConfig) error {
		c.kasSessionKey = k
		return nil
	}
}
