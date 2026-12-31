package sdk

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/opentdf/platform/sdk/auth"
)

const (
	secondsPerMinute              = 60
	statusFail                    = "fail"
	statusPermit                  = "permit"
	additionalRewrapContextHeader = "X-Rewrap-Additional-Context"
	triggeredObligationsHeader    = "X-Required-Obligations"
)

type KASClient struct {
	accessTokenSource auth.AccessTokenSource
	httpClient        *http.Client
	connectOptions    []connect.ClientOption
	sessionKey        ocrypto.KeyPair

	// Set this to enable legacy, non-batch rewrap requests
	supportSingleRewrapEndpoint bool
	fulfillableObligations      []string
	// kasResolver, when set, maps each logical KAS URI to candidate endpoints.
	kasResolver KASResolver
	// preserveKASPath keeps the path prefix of KAO KAS URLs when dialing them
	// directly. Resolved locations always keep their path prefix.
	preserveKASPath bool
}

type kaoResult struct {
	SymmetricKey        []byte
	Error               error
	KeyAccessObjectID   string
	RequiredObligations []string
}

type decryptor interface {
	CreateRewrapRequest(ctx context.Context) (map[string]*kas.UnsignedRewrapRequest_WithPolicyRequest, error)
	Decrypt(ctx context.Context, results []kaoResult) (int, error)
}

type obligationContext struct {
	FulfillableFQNs []string `json:"fulfillableFQNs"`
}

type additionalRewrapContext struct {
	Obligations obligationContext `json:"obligations"`
}

func newKASClient(httpClient *http.Client, options []connect.ClientOption, accessTokenSource auth.AccessTokenSource, sessionKey ocrypto.KeyPair, fulfillableObligations []string) *KASClient {
	return &KASClient{
		accessTokenSource:           accessTokenSource,
		httpClient:                  httpClient,
		connectOptions:              options,
		sessionKey:                  sessionKey,
		supportSingleRewrapEndpoint: true,
		fulfillableObligations:      fulfillableObligations,
	}
}

// there is no connection caching as of now
func (k *KASClient) makeRewrapRequest(ctx context.Context, requests []*kas.UnsignedRewrapRequest_WithPolicyRequest, pubKey string) (*kas.RewrapResponse, error) {
	rewrapRequest, err := k.getRewrapRequest(requests, pubKey)
	if err != nil {
		return nil, err
	}
	if len(requests[0].GetKeyAccessObjects()) == 0 {
		return nil, errors.New("no key access objects provided")
	}
	firstKAO := requests[0].GetKeyAccessObjects()[0].GetKeyAccessObject()
	kasURL := firstKAO.GetKasUrl()

	if k.kasResolver != nil {
		return k.makeResolvedRewrapRequest(ctx, kasURL, firstKAO.GetKid(), rewrapRequest, requests)
	}

	parsedURL, err := kasBaseURL(kasURL, k.preserveKASPath)
	if err != nil {
		return nil, fmt.Errorf("cannot parse kas url(%s): %w", kasURL, err)
	}

	serviceClient := kasconnect.NewAccessServiceClient(k.httpClient, parsedURL, k.connectOptions...)

	rewrapReq, err := k.newConnectRewrapRequest(rewrapRequest)
	if err != nil {
		return nil, fmt.Errorf("error creating rewrap request: %w", err)
	}
	response, err := serviceClient.Rewrap(ctx, rewrapReq)
	if err != nil {
		return upgradeRewrapErrorV1(err, requests)
	}

	upgradeRewrapResponseV1(response.Msg, requests)

	return response.Msg, nil
}

// makeResolvedRewrapRequest sends the rewrap request to the locations the
// KASResolver returns for kasURL, in order. It moves to the next candidate only
// on transport or availability failures; any other KAS response is final.
func (k *KASClient) makeResolvedRewrapRequest(
	ctx context.Context,
	kasURL string,
	kid string,
	rewrapRequest *kas.RewrapRequest,
	requests []*kas.UnsignedRewrapRequest_WithPolicyRequest,
) (*kas.RewrapResponse, error) {
	locations, err := k.kasResolver.Resolve(ctx, KASIdentity{
		URI: kasURL,
		KID: kid,
	})
	if err != nil {
		return nil, fmt.Errorf("kas resolver failed for %s: %w", kasURL, err)
	}
	if len(locations) == 0 {
		return nil, fmt.Errorf("kas resolver returned no locations for %s", kasURL)
	}

	var candidateErrs []error
	for _, loc := range locations {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("rewrap for %s stopped: %w", kasURL, ctxErr)
		}
		parsedURL, parseErr := kasBaseURL(loc.BaseURL, true)
		if parseErr != nil {
			candidateErrs = append(candidateErrs, fmt.Errorf("cannot parse resolved kas url(%s): %w", loc.BaseURL, parseErr))
			continue
		}

		response, rpcErr := k.rewrapAt(ctx, parsedURL, loc.AttemptTimeout, rewrapRequest)
		if rpcErr == nil {
			upgradeRewrapResponseV1(response, requests)
			return response, nil
		}
		if !isKASFailoverError(ctx, rpcErr) {
			return upgradeRewrapErrorV1(fmt.Errorf("candidate %s: %w", parsedURL, rpcErr), requests)
		}
		candidateErrs = append(candidateErrs, fmt.Errorf("candidate %s: %w", parsedURL, rpcErr))
	}

	return upgradeRewrapErrorV1(fmt.Errorf("all resolved KAS locations failed for %s: %w", kasURL, errors.Join(candidateErrs...)), requests)
}

// rewrapAt sends one rewrap attempt to baseURL, bounded by timeout when it is
// positive.
func (k *KASClient) rewrapAt(ctx context.Context, baseURL string, timeout time.Duration, rewrapRequest *kas.RewrapRequest) (*kas.RewrapResponse, error) {
	rewrapReq, err := k.newConnectRewrapRequest(rewrapRequest)
	if err != nil {
		return nil, fmt.Errorf("error creating rewrap request: %w", err)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	serviceClient := kasconnect.NewAccessServiceClient(k.httpClient, baseURL, k.connectOptions...)
	response, err := serviceClient.Rewrap(ctx, rewrapReq)
	if err != nil {
		return nil, err
	}
	return response.Msg, nil
}

// isKASFailoverError reports whether a failed attempt against one resolved KAS
// location may be retried against the next one. Only transport and
// availability failures qualify: connection errors and HTTP 502/503/504
// (Unavailable), an expired per-attempt timeout while the caller's context is
// still live (DeadlineExceeded), and an endpoint that does not serve the KAS
// API at all, such as an HTTP 404 from a misrouted prefix (Unimplemented).
// Every other code is a decision by a KAS and must not be retried elsewhere.
func isKASFailoverError(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	switch connect.CodeOf(err) { //nolint:exhaustive // every other code is final
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeUnimplemented:
		return true
	default:
		return false
	}
}

func (k *KASClient) newConnectRewrapRequest(rewrapReq *kas.RewrapRequest) (*connect.Request[kas.RewrapRequest], error) {
	req := connect.NewRequest(rewrapReq)
	rewrapContext := &additionalRewrapContext{
		Obligations: obligationContext{
			FulfillableFQNs: k.fulfillableObligations,
		},
	}
	rewrapContextJSON, err := json.Marshal(rewrapContext)
	if err != nil {
		return nil, fmt.Errorf("error marshaling additional rewrap context: %w", err)
	}

	rewrapContextBase64 := base64.StdEncoding.EncodeToString(rewrapContextJSON)
	req.Header().Set(additionalRewrapContextHeader, rewrapContextBase64)
	return req, nil
}

// convert v1 responses to v2
func upgradeRewrapResponseV1(response *kas.RewrapResponse, requests []*kas.UnsignedRewrapRequest_WithPolicyRequest) {
	if len(response.GetResponses()) > 0 {
		return
	}
	if len(response.GetEntityWrappedKey()) == 0 { //nolint:staticcheck // SA1019: use of deprecated method required for compatibility
		return
	}
	if len(requests) == 0 {
		return
	}
	response.Responses = []*kas.PolicyRewrapResult{
		{
			PolicyId: requests[0].GetPolicy().GetId(),
			Results: []*kas.KeyAccessRewrapResult{
				{
					KeyAccessObjectId: requests[0].GetKeyAccessObjects()[0].GetKeyAccessObjectId(),
					Status:            statusPermit,
					Result: &kas.KeyAccessRewrapResult_KasWrappedKey{
						KasWrappedKey: response.GetEntityWrappedKey(), //nolint:staticcheck // SA1019: use of deprecated method
					},
				},
			},
		},
	}
}

// convert v1 errors to v2 responses
func upgradeRewrapErrorV1(err error, requests []*kas.UnsignedRewrapRequest_WithPolicyRequest) (*kas.RewrapResponse, error) {
	if len(requests) != 1 {
		return nil, fmt.Errorf("error making rewrap request: %w", err)
	}

	return &kas.RewrapResponse{
		Responses: []*kas.PolicyRewrapResult{
			{
				PolicyId: requests[0].GetPolicy().GetId(),
				Results: []*kas.KeyAccessRewrapResult{
					{
						KeyAccessObjectId: requests[0].GetKeyAccessObjects()[0].GetKeyAccessObjectId(),
						Status:            statusFail,
						Result: &kas.KeyAccessRewrapResult_Error{
							Error: err.Error(),
						},
					},
				},
			},
		},
	}, nil
}

func (k *KASClient) unwrap(ctx context.Context, requests ...*kas.UnsignedRewrapRequest_WithPolicyRequest) (map[string][]kaoResult, error) {
	if k.sessionKey == nil {
		return nil, errors.New("session key is nil")
	}
	pubKey, err := k.sessionKey.PublicKeyInPemFormat()
	if err != nil {
		return nil, fmt.Errorf("ocrypto.PublicKeyInPermFormat failed: %w", err)
	}
	if k.kasResolver == nil {
		return k.unwrapBatch(ctx, requests, pubKey)
	}

	// A resolver may route by KID, so each Resolve call must cover a single
	// KID. Split mixed-KID batches and merge the per-policy results.
	groups := groupRewrapRequestsByKID(requests)
	if len(groups) == 1 {
		return k.unwrapBatch(ctx, groups[0], pubKey)
	}
	merged := make(map[string][]kaoResult)
	for _, group := range groups {
		results, err := k.unwrapBatch(ctx, group, pubKey)
		if err != nil {
			return nil, err
		}
		for policyID, res := range results {
			merged[policyID] = append(merged[policyID], res...)
		}
	}
	return merged, nil
}

func (k *KASClient) unwrapBatch(ctx context.Context, requests []*kas.UnsignedRewrapRequest_WithPolicyRequest, pubKey string) (map[string][]kaoResult, error) {
	response, err := k.makeRewrapRequest(ctx, requests, pubKey)
	if err != nil {
		return nil, fmt.Errorf("error making rewrap request to kas: %w", err)
	}

	return k.handleKeyResponse(response)
}

// groupRewrapRequestsByKID splits requests so that every KAO in a group has the
// same KID. Groups are ordered by first appearance of each KID, and each
// request keeps its policy and the relative order of its KAOs. A batch with a
// single KID is returned unchanged as one group.
func groupRewrapRequestsByKID(requests []*kas.UnsignedRewrapRequest_WithPolicyRequest) [][]*kas.UnsignedRewrapRequest_WithPolicyRequest {
	var kids []string
	byKID := make(map[string][]*kas.UnsignedRewrapRequest_WithPolicyRequest)
	for _, req := range requests {
		perKID := make(map[string]*kas.UnsignedRewrapRequest_WithPolicyRequest)
		for _, kao := range req.GetKeyAccessObjects() {
			kid := kao.GetKeyAccessObject().GetKid()
			sub, ok := perKID[kid]
			if !ok {
				if _, seen := byKID[kid]; !seen {
					kids = append(kids, kid)
				}
				sub = &kas.UnsignedRewrapRequest_WithPolicyRequest{
					Policy:    req.GetPolicy(),
					Algorithm: req.GetAlgorithm(),
				}
				perKID[kid] = sub
				byKID[kid] = append(byKID[kid], sub)
			}
			sub.KeyAccessObjects = append(sub.KeyAccessObjects, kao)
		}
	}
	if len(kids) <= 1 {
		return [][]*kas.UnsignedRewrapRequest_WithPolicyRequest{requests}
	}
	groups := make([][]*kas.UnsignedRewrapRequest_WithPolicyRequest, 0, len(kids))
	for _, kid := range kids {
		groups = append(groups, byKID[kid])
	}
	return groups
}

// handleKeyResponse unwraps a rewrap response with the handler matching the
// session key type.
func (k *KASClient) handleKeyResponse(response *kas.RewrapResponse) (map[string][]kaoResult, error) {
	switch {
	case ocrypto.IsECKeyType(k.sessionKey.GetKeyType()):
		return k.handleECKeyResponse(response)
	case ocrypto.IsMLKEMKeyType(k.sessionKey.GetKeyType()):
		return k.handleKEMKeyResponse(response)
	default:
		return k.handleRSAKeyResponse(response)
	}
}

func (k *KASClient) handleECKeyResponse(response *kas.RewrapResponse) (map[string][]kaoResult, error) {
	kasEphemeralPublicKey := response.GetSessionPublicKey()
	clientPrivateKey, err := k.sessionKey.PrivateKeyInPemFormat()
	if err != nil {
		return nil, fmt.Errorf("failed to get private key: %w", err)
	}
	ecdhKey, err := ocrypto.ComputeECDHKey([]byte(clientPrivateKey), []byte(kasEphemeralPublicKey))
	if err != nil {
		return nil, fmt.Errorf("ocrypto.ComputeECDHKey failed: %w", err)
	}

	digest := sha256.New()
	digest.Write([]byte("TDF"))
	salt := digest.Sum(nil)
	sessionKey, err := ocrypto.CalculateHKDF(salt, ecdhKey)
	if err != nil {
		return nil, fmt.Errorf("ocrypto.CalculateHKDF failed: %w", err)
	}

	aesGcm, err := ocrypto.NewAESGcm(sessionKey)
	if err != nil {
		return nil, fmt.Errorf("ocrypto.NewAESGcm failed: %w", err)
	}

	return k.processResponse(response, aesGcm)
}

/*
Metadata will be in the following form, per kao:

	{
	   "metadata": {
		  "X-Required-Obligations": [<Required obligation FQNs>]
	   }
	}
*/
func (k *KASClient) retrieveObligationsFromMetadata(metadata map[string]*structpb.Value) []string {
	var requiredObligations []string

	if metadata == nil {
		return requiredObligations
	}

	triggerOblsValue, ok := metadata[triggeredObligationsHeader]
	if !ok {
		return requiredObligations
	}

	triggerOblsList := triggerOblsValue.GetListValue().GetValues()
	for _, v := range triggerOblsList {
		requiredObligations = append(requiredObligations, v.GetStringValue())
	}

	return requiredObligations
}

func (k *KASClient) handleRSAKeyResponse(response *kas.RewrapResponse) (map[string][]kaoResult, error) {
	clientPrivateKey, err := k.sessionKey.PrivateKeyInPemFormat()
	if err != nil {
		return nil, fmt.Errorf("ocrypto.PrivateKeyInPemFormat failed: %w", err)
	}

	decryptor, err := ocrypto.FromPrivatePEM(clientPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("ocrypto.FromPrivatePEM failed: %w", err)
	}
	asymDecryption, ok := decryptor.(ocrypto.AsymDecryption)
	if !ok {
		return nil, fmt.Errorf("session key is not an RSA private key: %T", decryptor)
	}

	return k.processResponse(response, asymDecryption)
}

func (k *KASClient) handleKEMKeyResponse(response *kas.RewrapResponse) (map[string][]kaoResult, error) {
	clientPrivateKey, err := k.sessionKey.PrivateKeyInPemFormat()
	if err != nil {
		return nil, fmt.Errorf("ocrypto.PrivateKeyInPemFormat failed: %w", err)
	}

	decryptor, err := ocrypto.FromPrivatePEM(clientPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("ocrypto.FromPrivatePEM failed: %w", err)
	}

	if _, isRSA := decryptor.(ocrypto.AsymDecryption); isRSA {
		return nil, fmt.Errorf("session key is not an ML-KEM private key: %T", decryptor)
	}

	return k.processResponse(response, decryptor)
}

// processResponse unwraps each permitted KAO's key with decryptor, which is
// specific to the session key type (RSA, EC-derived AES-GCM, or ML-KEM).
func (k *KASClient) processResponse(response *kas.RewrapResponse, decryptor ocrypto.PrivateKeyDecryptor) (map[string][]kaoResult, error) {
	policyResults := make(map[string][]kaoResult)
	for _, results := range response.GetResponses() {
		var kaoKeys []kaoResult
		for _, kao := range results.GetResults() {
			requiredObligationsForKAO := k.retrieveObligationsFromMetadata(kao.GetMetadata())
			if kao.GetStatus() == statusPermit {
				key, err := decryptor.Decrypt(kao.GetKasWrappedKey())
				if err != nil {
					kaoKeys = append(kaoKeys, kaoResult{KeyAccessObjectID: kao.GetKeyAccessObjectId(), Error: err, RequiredObligations: requiredObligationsForKAO})
				} else {
					kaoKeys = append(kaoKeys, kaoResult{KeyAccessObjectID: kao.GetKeyAccessObjectId(), SymmetricKey: key, RequiredObligations: requiredObligationsForKAO})
				}
			} else {
				kaoKeys = append(kaoKeys, kaoResult{KeyAccessObjectID: kao.GetKeyAccessObjectId(), Error: errors.New(kao.GetError()), RequiredObligations: requiredObligationsForKAO})
			}
		}
		policyResults[results.GetPolicyId()] = kaoKeys
	}
	return policyResults, nil
}

// parseBaseURL returns the scheme://host[:port] of a KAS URL, discarding any
// path. This is the default way a KAS is dialed.
func parseBaseURL(rawURL string) (string, error) {
	return kasBaseURL(rawURL, false)
}

// kasBaseURL returns the base URL used to dial the KAS at rawURL. When
// preservePath is false only scheme://host[:port] is kept. When it is true the
// normalized path prefix (see kasPathPrefix) is appended.
func kasBaseURL(rawURL string, preservePath bool) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Hostname() == "" {
		return "", fmt.Errorf("invalid kas url %q: missing scheme or host", rawURL)
	}

	// u.Host keeps IPv6 brackets, the port and the zone ID; String re-escapes
	// the zone ID and drops any userinfo.
	base := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	if !preservePath {
		return base, nil
	}

	prefix, err := kasPathPrefix(u)
	if err != nil {
		return "", fmt.Errorf("invalid kas url %q: %w", rawURL, err)
	}
	return base + prefix, nil
}

// kasPathPrefix returns the escaped path of a KAS URL with trailing slashes and
// a trailing "/kas" segment (the legacy KAS suffix) removed, so ConnectRPC
// procedure paths join cleanly onto it. It returns "" for a root URL.
//
// Paths an intermediary could reinterpret are rejected: "." and ".." segments,
// empty segments, backslashes, and percent-encoded "/", "\" or ".".
func kasPathPrefix(u *url.URL) (string, error) {
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path == "" {
		return "", nil
	}
	if strings.Contains(path, `\`) {
		return "", errors.New("kas url path must not contain backslashes")
	}
	lower := strings.ToLower(path)
	for _, encoded := range []string{"%2f", "%5c", "%2e"} {
		if strings.Contains(lower, encoded) {
			return "", fmt.Errorf("kas url path must not contain encoded %q", encoded)
		}
	}
	segments := strings.Split(path, "/")
	if segments[0] != "" {
		return "", errors.New("kas url path must be absolute")
	}
	for _, seg := range segments[1:] {
		switch seg {
		case "":
			return "", errors.New("kas url path must not contain empty segments")
		case ".", "..":
			return "", errors.New("kas url path must not contain dot segments")
		}
	}
	if segments[len(segments)-1] == "kas" {
		path = strings.TrimSuffix(path, "/kas")
	}
	return path, nil
}

func (k *KASClient) getRewrapRequest(reqs []*kas.UnsignedRewrapRequest_WithPolicyRequest, pubKey string) (*kas.RewrapRequest, error) {
	if len(reqs) == 0 {
		return nil, errors.New("no requests provided")
	}
	requestBody := &kas.UnsignedRewrapRequest{
		ClientPublicKey: pubKey,
		Requests:        reqs,
	}
	if len(reqs) == 1 && len(reqs[0].GetKeyAccessObjects()) == 1 && k.supportSingleRewrapEndpoint {
		requestBody.KeyAccess = reqs[0].GetKeyAccessObjects()[0].GetKeyAccessObject() //nolint:staticcheck // SA1019: use of deprecated method
		requestBody.Policy = reqs[0].GetPolicy().GetBody()                            //nolint:staticcheck // SA1019: use of deprecated method
		requestBody.Algorithm = reqs[0].GetAlgorithm()                                //nolint:staticcheck // SA1019: use of deprecated method
	}

	requestBodyJSON, err := protojson.Marshal(requestBody)
	if err != nil {
		return nil, fmt.Errorf("error marshaling request body: %w", err)
	}

	now := time.Now()
	tok, err := jwt.NewBuilder().
		Claim("requestBody", string(requestBodyJSON)).
		IssuedAt(now).
		Expiration(now.Add(secondsPerMinute * time.Second)).
		Build()
	if err != nil {
		return nil, fmt.Errorf("failed to create jwt: %w", err)
	}

	signedToken, err := k.accessTokenSource.MakeToken(func(key jwk.Key) ([]byte, error) {
		signed, err := jwt.Sign(tok, jwt.WithKey(key.Algorithm(), key))
		if err != nil {
			return nil, fmt.Errorf("error signing DPoP token: %w", err)
		}

		return signed, nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign the token: %w", err)
	}

	rewrapRequest := kas.RewrapRequest{
		SignedRequestToken: string(signedToken),
	}
	return &rewrapRequest, nil
}

type kasKeyRequest struct {
	url, algorithm, kid string
}

type timeStampedKASInfo struct {
	KASInfo
	time.Time
}

// How long a cached KAS key stays usable before get() evicts it.
const kasKeyCacheTTL = 5 * time.Minute

// Caches the most recent key info for a given KAS URL and algorithm.
//
// A single cache is shared by every operation on an SDK instance (see the
// embedded field on SDK), so all access must hold cacheMu. Lookups dominate, hence
// RWMutex: an exclusive lock here serializes every concurrent TDF operation on
// one mutex and gets slower as cores are added.
type kasKeyCache struct {
	cacheMu sync.RWMutex
	c       map[kasKeyRequest]timeStampedKASInfo
}

func newKasKeyCache() *kasKeyCache {
	return &kasKeyCache{c: make(map[kasKeyRequest]timeStampedKASInfo)}
}

func (c *kasKeyCache) clear() {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	c.c = make(map[kasKeyRequest]timeStampedKASInfo)
}

func (c *kasKeyCache) get(url, algorithm, kid string) *KASInfo {
	cacheKey := kasKeyRequest{url, algorithm, kid}
	now := time.Now()

	c.cacheMu.RLock()
	cv, ok := c.c[cacheKey]
	if !ok && kid == "" {
		for k, v := range c.c {
			if k.url == url && k.algorithm == algorithm {
				cv = v
				ok = true
				break
			}
		}
	}
	c.cacheMu.RUnlock()

	if !ok {
		return nil
	}
	ago := now.Add(-kasKeyCacheTTL)
	if ago.After(cv.Time) {
		c.evictIfUnchanged(cacheKey, cv.Time)
		return nil
	}
	// cv is a copy, so this pointer is not shared with any other caller.
	return &cv.KASInfo
}

// evictIfUnchanged drops an expired entry, unless another goroutine refreshed
// it after the read lock was released. Go has no lock upgrade, so the entry has
// to be re-read under the write lock rather than assumed still stale.
func (c *kasKeyCache) evictIfUnchanged(cacheKey kasKeyRequest, staleAt time.Time) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if current, ok := c.c[cacheKey]; ok && current.Equal(staleAt) {
		delete(c.c, cacheKey)
	}
}

func (c *kasKeyCache) store(ki KASInfo) {
	cacheKey := kasKeyRequest{ki.URL, ki.Algorithm, ki.KID}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	c.c[cacheKey] = timeStampedKASInfo{ki, time.Now()}
}

type KASKeyFetcher interface {
	getPublicKey(ctx context.Context, kasurl, algorithm, kidToFind string) (*KASInfo, error)
}

func (s SDK) getPublicKey(ctx context.Context, kasurl, algorithm, kidToFind string) (*KASInfo, error) {
	if s.kasKeyCache != nil {
		if cachedValue := s.get(kasurl, algorithm, kidToFind); nil != cachedValue {
			return cachedValue, nil
		}
	}
	parsedURL, err := kasBaseURL(kasurl, s.kasPathPrefixPreservation)
	if err != nil {
		return nil, fmt.Errorf("cannot parse kas url(%s): %w", kasurl, err)
	}

	serviceClient := kasconnect.NewAccessServiceClient(s.conn.Client, parsedURL, s.conn.Options...)

	req := kas.PublicKeyRequest{
		Algorithm: algorithm,
	}
	if s.tdfFeatures.noKID {
		req.V = "1"
	}
	//nolint:staticcheck // PublicKey remains supported during the deprecation period.
	resp, err := serviceClient.PublicKey(ctx, connect.NewRequest(&req))
	if err != nil {
		return nil, fmt.Errorf("error making request to KAS: %w", err)
	}

	kid := resp.Msg.GetKid()
	if s.tdfFeatures.noKID {
		kid = ""
	}

	ki := KASInfo{
		URL:       kasurl,
		Algorithm: algorithm,
		KID:       kid,
		PublicKey: resp.Msg.GetPublicKey(),
	}
	if s.kasKeyCache != nil {
		s.store(ki)
	}
	return &ki, nil
}
