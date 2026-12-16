package handlers

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/otdfctl/pkg/tdf"
	"github.com/opentdf/platform/otdfctl/pkg/utils"
	"github.com/opentdf/platform/sdk"
)

var (
	ErrTDFInspectFailNotValidTDF                = errors.New("file or input is not a valid TDF")
	ErrTDFInspectFailNotInspectable             = errors.New("file or input is not inspectable")
	ErrTDFUnableToReadAttributes                = errors.New("unable to read attributes from TDF")
	ErrTDFUnableToReadUnencryptedMetadata       = errors.New("unable to read unencrypted metadata from TDF")
	ErrTDFUnableToReadAssertions                = errors.New("unable to read assertions")
	ErrTDFUnableToReadAssertionVerificationKeys = errors.New("unable to read assertion verification keys")
)

const (
	MaxAssertionsFileSize = int64(5 * 1024 * 1024) // 5MB
)

type TDFInspect struct {
	ZTDFManifest        *sdk.Manifest
	Attributes          []string
	UnencryptedMetadata []byte
}

// EncryptOptions carries the non-stream inputs to Encrypt.
type EncryptOptions struct {
	TDFType              string
	Attributes           []string
	MimeType             string
	KASURLPath           string
	Assertions           string
	WrappingKeyAlgorithm ocrypto.KeyType
	TargetMode           string
}

// Encrypt streams the plaintext from in to a TDF written to out. Memory use is
// bounded by the SDK's segment size rather than by the payload length, so the
// payload may be larger than RAM.
//
// in need not be seekable, but a seekable one is measurable, and the SDK gives a
// measured payload two things an unmeasurable one cannot have. It gets the
// compact ZIP32 layout below ~2 GiB, where an unmeasurable payload pays a few
// dozen bytes for ZIP64 — a choice fixed before the first segment goes out. And
// it gets a length check, so a reader that runs dry early fails instead of
// yielding a complete-looking TDF holding a truncated payload.
//
// Neither is worth spooling a stream to disk for: needing a writable temp
// directory to encrypt a pipe costs more than it buys. This is what the rest of
// otdfctl means by "keeping the payload measurable"; see streamio.Measurable.
func (h Handler) Encrypt(ctx context.Context, out io.Writer, in io.Reader, o EncryptOptions) error {
	switch o.TDFType {
	// Encrypt the data as a ZTDF
	case "", tdf.TypeTDF3, tdf.TypeZTDF:
		opts := []sdk.TDFOption{
			sdk.WithDataAttributes(o.Attributes...),
			sdk.WithKasInformation(sdk.KASInfo{
				URL: h.platformEndpoint + o.KASURLPath,
			}),
			sdk.WithMimeType(o.MimeType),
			sdk.WithWrappingKeyAlg(o.WrappingKeyAlgorithm), //nolint:staticcheck // SDK option is deprecated but no replacement is available in this SDK version.
		}

		var assertionConfigs []sdk.AssertionConfig
		//nolint:nestif // nested its mainly for error catching and handling case of string vs file
		if o.Assertions != "" {
			err := json.Unmarshal([]byte(o.Assertions), &assertionConfigs)
			if err != nil {
				// if unable to marshal to json, interpret as file string and try to read from file
				assertionBytes, err := utils.ReadBytesFromFile(o.Assertions, MaxAssertionsFileSize)
				if err != nil {
					return fmt.Errorf("unable to read assertions file: %w", err)
				}
				err = json.Unmarshal(assertionBytes, &assertionConfigs)
				if err != nil {
					return fmt.Errorf("unable to unmarshal assertions json: %w", err)
				}
			}
			for i, config := range assertionConfigs {
				if !config.SigningKey.IsEmpty() {
					correctedKey, err := correctKeyType(config.SigningKey, false)
					if err != nil {
						return fmt.Errorf("error with assertion signing key: %w", err)
					}
					assertionConfigs[i].SigningKey.Key = correctedKey
				}
			}
			opts = append(opts, sdk.WithAssertions(assertionConfigs...))
		}

		if o.TargetMode != "" {
			opts = append(opts, sdk.WithTargetMode(o.TargetMode))
		}

		_, err := h.sdk.CreateTDFContext(ctx, out, in, opts...)
		return err
	default:
		return errors.New("unknown TDF type")
	}
}

// DecryptOptions carries the non-stream inputs to Decrypt.
//
// Every field is optional. With no assertion verification keys, assertions
// are unchecked unless EnableAssertionCheck is set. DisableAssertionCheck
// takes precedence over EnableAssertionCheck. An unset
// SessionKeyAlgorithm uses the SDK default. A nil RangeLimit reads to the end;
// a pointer to zero requests no plaintext bytes.
type DecryptOptions struct {
	AssertionVerificationKeysFile string
	DisableAssertionCheck         bool
	EnableAssertionCheck          bool
	SessionKeyAlgorithm           ocrypto.KeyType
	KASAllowList                  []string
	IgnoreAllowlist               bool
	FulfillableObligations        []string
	// RangeOffset and RangeLimit select a plaintext byte range. A nil or
	// negative RangeLimit reads to the end; zero reads no plaintext. Only the
	// segments covering the range are decrypted.
	RangeOffset int64
	RangeLimit  *int64
}

// errRangeComplete stops Reader.WriteTo once the requested range is written.
var errRangeComplete = errors.New("requested range written")

// rangeWriter passes through at most remaining bytes, then returns
// errRangeComplete so the reader stops before fetching another segment.
type rangeWriter struct {
	w         io.Writer
	remaining int64
}

func (rw *rangeWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > rw.remaining {
		p = p[:rw.remaining]
	}
	n, err := rw.w.Write(p)
	rw.remaining -= int64(n)
	if err == nil && rw.remaining == 0 {
		err = errRangeComplete
	}
	return n, err
}

// The assertion below is what keeps Decrypt's io.Copy streaming one segment at
// a time.
//
// io.Copy prefers WriteTo when the source implements it, and sdk.Reader's
// WriteTo decrypts segment by segment. Without it, io.Copy would fall back to
// Read, which serves bytes from an internal buffer grown by ReadAt — putting
// the whole payload back in memory and silently undoing this change with no
// test failure to show for it.
var _ io.WriterTo = (*sdk.Reader)(nil)

// Decrypt streams the plaintext of the TDF in in to out. Memory use is bounded
// by the SDK's segment size rather than by the payload length.
//
// in must be seekable because the TDF's manifest lives at the end of the
// archive; callers with a pipe need to spool it first.
func (h Handler) Decrypt(ctx context.Context, out io.Writer, in io.ReadSeeker, o DecryptOptions) error {
	if o.RangeOffset < 0 {
		return errors.New("offset must not be negative")
	}
	assertionKeys, disableAssertionVerification, err := resolveAssertionVerification(o)
	if err != nil {
		return err
	}

	opts := []sdk.TDFReaderOption{
		sdk.WithDisableAssertionVerification(disableAssertionVerification),
		sdk.WithIgnoreAllowlist(o.IgnoreAllowlist),
		sdk.WithTDFFulfillableObligationFQNs(o.FulfillableObligations),
	}
	// Forwarding an unset algorithm would fail in ocrypto.NewKeyPair before
	// the TDF is read at all. Omitting the option instead lets the SDK apply
	// its own RSA-2048 default, which is the algorithm the CLI asks for.
	if o.SessionKeyAlgorithm != "" {
		opts = append(opts, sdk.WithSessionKeyType(o.SessionKeyAlgorithm))
	}
	if o.KASAllowList != nil {
		opts = append(opts, sdk.WithKasAllowlist(o.KASAllowList))
	}
	if !assertionKeys.IsEmpty() {
		opts = append(opts, sdk.WithAssertionVerificationKeys(assertionKeys))
	}

	var r *sdk.Reader
	switch sdk.GetTdfType(in) {
	case sdk.Standard:
		r, err = h.sdk.LoadTDF(in, opts...)
	case sdk.Invalid:
		return errors.New("invalid TDF")
	default:
		return errors.New("unknown TDF type")
	}
	if err != nil {
		return err
	}

	if _, err := r.Seek(o.RangeOffset, io.SeekStart); err != nil {
		return fmt.Errorf("offset %d is beyond the end of the payload: %w", o.RangeOffset, err)
	}
	// Authorize before anything is written: unwrap the key and, when enabled,
	// verify assertions with the caller's ctx (WriteTo would otherwise unwrap
	// with context.Background()). Every decrypt, including one that produces
	// no bytes, therefore succeeds only when the caller may read the TDF.
	if err := r.Init(ctx); err != nil {
		return formatDecryptError(ctx, r.Obligations, err)
	}
	if disableAssertionVerification && !o.DisableAssertionCheck && len(r.Manifest().Assertions) > 0 {
		// This is a security warning, not a diagnostic log: it must remain
		// visible even when the caller filters warning-level logs.
		_, _ = fmt.Fprintln(os.Stderr, "warning: assertion verification skipped: no verification keys configured; assertion contents are untrusted")
	}
	if o.RangeLimit != nil {
		if *o.RangeLimit == 0 {
			return nil
		}
		if *o.RangeLimit > 0 {
			out = &rangeWriter{w: out, remaining: *o.RangeLimit}
		}
	}
	//nolint:errorlint // callers intended to test error equality directly
	if _, err := io.Copy(out, r); err != nil && err != io.EOF && !errors.Is(err, errRangeComplete) {
		return formatDecryptError(ctx, r.Obligations, err)
	}
	return nil
}

// resolveAssertionVerification applies the CLI's default to a fully parsed
// keys file. A named file is always read, so a missing or malformed file is an
// error rather than a request to disable verification.
func resolveAssertionVerification(o DecryptOptions) (sdk.AssertionVerificationKeys, bool, error) {
	var keys sdk.AssertionVerificationKeys
	if o.AssertionVerificationKeysFile != "" {
		var err error
		keys, err = readAssertionVerificationKeys(o.AssertionVerificationKeysFile)
		if err != nil {
			return keys, false, err
		}
	}
	return keys, o.DisableAssertionCheck || (keys.IsEmpty() && !o.EnableAssertionCheck), nil
}

// InspectTDF reads the manifest and attributes of a TDF.
//
// It takes an io.ReadSeeker rather than a byte slice because only the manifest
// at the end of the archive is needed; buffering the whole payload to reach it
// costs memory proportional to the file. GetTdfType rewinds to the start, so
// the reader is positioned for LoadTDF.
func (h Handler) InspectTDF(toInspect io.ReadSeeker) (TDFInspect, []error) {
	switch sdk.GetTdfType(toInspect) {
	case sdk.Standard:
		// grouping errors so we don't impact the piping of the data
		errs := []error{}

		tdfreader, err := h.sdk.LoadTDF(toInspect)
		if err != nil {
			if strings.Contains(err.Error(), "zip: not a valid zip file") {
				return TDFInspect{}, []error{ErrTDFInspectFailNotInspectable}
			}
			return TDFInspect{}, []error{errors.Join(ErrTDFInspectFailNotValidTDF, err)}
		}

		attributes, err := tdfreader.DataAttributes()
		if err != nil {
			errs = append(errs, errors.Join(ErrTDFUnableToReadAttributes, err))
		}

		unencryptedMetadata, err := tdfreader.UnencryptedMetadata()
		if err != nil {
			errs = append(errs, errors.Join(ErrTDFUnableToReadUnencryptedMetadata, err))
		}

		m := tdfreader.Manifest()
		return TDFInspect{
			ZTDFManifest:        &m,
			Attributes:          attributes,
			UnencryptedMetadata: unencryptedMetadata,
		}, errs
	case sdk.Invalid:
		return TDFInspect{}, []error{ErrTDFInspectFailNotValidTDF}
	default:
		return TDFInspect{}, []error{errors.New("tdf format unrecognized")}
	}
}

// readAssertionVerificationKeys reads an assertion verification keys file:
//
//	{"keys": {"<assertion id>": {"alg": "RS256", "key": "<PEM>"}},
//	 "defaultKey": {"alg": "HS256", "key": "<secret>"}}
//
// Keys under "keys" verify the assertion with exactly that id; "defaultKey",
// if present, verifies assertions with no entry of their own. An RS256 key is
// a PEM public (or private) key and an HS256 key is the secret's UTF-8 bytes.
// A key that cannot be used is an error naming reason=configuration-error.
func readAssertionVerificationKeys(path string) (sdk.AssertionVerificationKeys, error) {
	var keys sdk.AssertionVerificationKeys
	data, err := utils.ReadBytesFromFile(path, MaxAssertionsFileSize)
	if err != nil {
		return keys, fmt.Errorf("unable to read assertions verification keys file: %w", err)
	}
	if err := json.Unmarshal(data, &keys); err != nil {
		return keys, fmt.Errorf("unable to unmarshal assertion verification keys json: %w", err)
	}
	rawKeys, rawDefaultKey, err := checkVerificationKeysMembers(data)
	if err != nil {
		return keys, fmt.Errorf("assertion verification keys file, reason=configuration-error: %w", err)
	}
	if len(rawKeys) > 0 {
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(rawKeys, &entries); err != nil {
			return keys, fmt.Errorf("assertion verification keys file, reason=configuration-error: keys is not a JSON object: %w", err)
		}
		for id, raw := range entries {
			if err := checkAssertionKeyMembers(raw, false); err != nil {
				return keys, fmt.Errorf("error with assertion verification key for %q, reason=configuration-error: %w", id, err)
			}
		}
	}
	if len(rawDefaultKey) > 0 {
		if err := checkAssertionKeyMembers(rawDefaultKey, true); err != nil {
			return keys, fmt.Errorf("error with default assertion verification key, reason=configuration-error: %w", err)
		}
	}
	for id, key := range keys.Keys {
		converted, err := correctKeyType(key, true)
		if err != nil {
			return keys, fmt.Errorf("error with assertion verification key for %q, reason=configuration-error: %w", id, err)
		}
		keys.Keys[id] = sdk.AssertionKey{Alg: key.Alg, Key: converted}
	}
	if !keys.DefaultKey.IsEmpty() {
		converted, err := correctKeyType(keys.DefaultKey, true)
		if err != nil {
			return keys, fmt.Errorf("error with default assertion verification key, reason=configuration-error: %w", err)
		}
		keys.DefaultKey = sdk.AssertionKey{Alg: keys.DefaultKey.Alg, Key: converted}
	}
	return keys, nil
}

// checkVerificationKeysMembers refuses non-object JSON (including null) and
// top-level members of a keys file other than "keys" and "defaultKey". Their
// names have always been matched without regard to case, so "DefaultKey" is
// accepted too, but a misspelling such as "default_key" would otherwise be
// silently ignored, leaving verification skipped or falling back to the
// payload key.
func checkVerificationKeysMembers(data []byte) (json.RawMessage, json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, nil, fmt.Errorf("not a JSON object: %w", err)
	}
	if members == nil {
		return nil, nil, errors.New("not a JSON object: null")
	}
	var rawKeys, rawDefaultKey json.RawMessage
	seen := map[string]string{}
	for name, raw := range members {
		var field string
		switch {
		case strings.EqualFold(name, "keys"):
			field = "keys"
			rawKeys = raw
		case strings.EqualFold(name, "defaultKey"):
			field = "defaultKey"
			rawDefaultKey = raw
		default:
			return nil, nil, fmt.Errorf("unknown member %q; expected \"keys\" and \"defaultKey\"", name)
		}
		if other, dup := seen[field]; dup {
			return nil, nil, fmt.Errorf("members %q and %q both set %q", other, name, field)
		}
		seen[field] = name
	}
	return rawKeys, rawDefaultKey, nil
}

// checkAssertionKeyMembers refuses unknown or case-colliding members inside an
// assertion key entry. Without this check, a misspelled defaultKey entry such
// as {"algorithm":"HS256","secret":"..."} would unmarshal to an empty
// sdk.AssertionKey and silently disable verification.
func checkAssertionKeyMembers(raw json.RawMessage, allowNull bool) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return fmt.Errorf("not a JSON object: %w", err)
	}
	if members == nil {
		if allowNull {
			return nil
		}
		return errors.New("not a JSON object: null")
	}
	seen := map[string]string{}
	for name := range members {
		var field string
		switch {
		case strings.EqualFold(name, "alg"):
			field = "alg"
		case strings.EqualFold(name, "key"):
			field = "key"
		default:
			return fmt.Errorf("unknown member %q; expected \"alg\" and \"key\"", name)
		}
		if other, dup := seen[field]; dup {
			return fmt.Errorf("members %q and %q both set %q", other, name, field)
		}
		seen[field] = name
	}
	return nil
}

func correctKeyType(assertionKey sdk.AssertionKey, public bool) (interface{}, error) {
	strKey, ok := assertionKey.Key.(string)
	if !ok {
		return nil, errors.New("unable to convert assertion key to string")
	}

	switch assertionKey.Alg {
	case sdk.AssertionKeyAlgHS256:
		if strKey == "" {
			return nil, errors.New("HS256 key must not be empty")
		}
		// The secret is the string's UTF-8 bytes. PEM text is public-key
		// material, which must never serve as an HMAC secret.
		if strings.Contains(strKey, "-----BEGIN") {
			return nil, errors.New("HS256 key is PEM text, not a shared secret")
		}
		return []byte(strKey), nil
	case sdk.AssertionKeyAlgRS256:
		// Decode the PEM block
		block, _ := pem.Decode([]byte(strKey))
		if block == nil {
			return nil, errors.New("failed to decode PEM block")
		}

		// Check the block type and parse accordingly
		var privateKey *rsa.PrivateKey
		var publicKey *rsa.PublicKey
		var err error
		switch block.Type {
		case "RSA PRIVATE KEY":
			privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
			if err == nil {
				publicKey = &privateKey.PublicKey
			}
		case "PRIVATE KEY":
			parsedKey, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
			if parseErr != nil {
				return nil, fmt.Errorf("failed to parse PKCS#8 private key: %w", parseErr)
			}
			privateKey, ok = parsedKey.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("parsed key is not an RSA private key")
			}
			publicKey = &privateKey.PublicKey
		case "RSA PUBLIC KEY":
			publicKey, err = x509.ParsePKCS1PublicKey(block.Bytes)
		case "PUBLIC KEY":
			parsedKey, parseErr := x509.ParsePKIXPublicKey(block.Bytes)
			if parseErr != nil {
				return nil, fmt.Errorf("failed to parse PKIX public key: %w", parseErr)
			}
			publicKey, ok = parsedKey.(*rsa.PublicKey)
			if !ok {
				return nil, errors.New("parsed key is not an RSA public key")
			}
		default:
			return nil, fmt.Errorf("unsupported key type: %s", block.Type)
		}

		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}
		if public {
			return publicKey, nil
		}
		return privateKey, nil
	}
	return nil, fmt.Errorf("unsupported signing key alg: %v", assertionKey.Alg)
}

func formatDecryptError(ctx context.Context, getObligations func(ctx context.Context) (sdk.RequiredObligations, error), err error) error {
	// Avoid calling Rewrap again, if the error is a 500 error from KAS
	if errors.Is(err, sdk.ErrRewrapForbidden) {
		obligations, oblErr := getObligations(ctx)
		if oblErr != nil {
			slog.DebugContext(ctx, "failed to get obligations after decrypt, obligations must not be cached",
				slog.Any("error", oblErr),
			)
		}

		if len(obligations.FQNs) > 0 {
			err = errors.Join(err, fmt.Errorf("\nrequired obligations: %v", obligations.FQNs))
		}
	}
	return err
}
