package sdk

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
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

var clientPublicKeyRejectionPattern = regexp.MustCompile(`(?i)client\s*public\s*key`)

// fallbackSessionKeyCache lazily generates and caches a single rsa:4096 session
// key pair per SDK instance so repeated fallbacks against older KAS servers do
// not pay RSA-4096 key generation cost on every decrypt.
type fallbackSessionKeyCache struct {
	mu  sync.Mutex
	key ocrypto.KeyPair
}

func newFallbackSessionKeyCache() *fallbackSessionKeyCache {
	return &fallbackSessionKeyCache{}
}

func (c *fallbackSessionKeyCache) get() (ocrypto.KeyPair, error) {
	if c == nil {
		return ocrypto.NewKeyPair(ocrypto.RSA4096Key)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key != nil {
		return c.key, nil
	}
	kp, err := ocrypto.NewKeyPair(ocrypto.RSA4096Key)
	if err != nil {
		return nil, err
	}
	c.key = kp
	return kp, nil
}

// isClientPublicKeyRejection reports whether err is a KAS InvalidArgument error
// indicating rejection of the client's session public key (e.g. an older or
// ML-KEM-disabled KAS rejecting an ML-KEM SPKI).
func isClientPublicKeyRejection(err error) bool {
	if err == nil {
		return false
	}
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		return false
	}
	return clientPublicKeyRejectionPattern.MatchString(err.Error())
}

type KASClient struct {
	accessTokenSource auth.AccessTokenSource
	httpClient        *http.Client
	connectOptions    []connect.ClientOption
	sessionKey        ocrypto.KeyPair
	allowRSAFallback  bool
	fallbackKeyCache  *fallbackSessionKeyCache

	// Set this to enable legacy, non-batch rewrap requests
	supportSingleRewrapEndpoint bool
	fulfillableObligations      []string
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

func newKASClient(
	httpClient *http.Client,
	options []connect.ClientOption,
	accessTokenSource auth.AccessTokenSource,
	sessionKey ocrypto.KeyPair,
	fulfillableObligations []string,
	allowRSAFallback bool,
	fallbackKeyCache *fallbackSessionKeyCache,
) *KASClient {
	return &KASClient{
		accessTokenSource:           accessTokenSource,
		httpClient:                  httpClient,
		connectOptions:              options,
		sessionKey:                  sessionKey,
		allowRSAFallback:            allowRSAFallback,
		fallbackKeyCache:            fallbackKeyCache,
		supportSingleRewrapEndpoint: true,
		fulfillableObligations:      fulfillableObligations,
	}
}

func (k *KASClient) sendRewrapRequest(ctx context.Context, requests []*kas.UnsignedRewrapRequest_WithPolicyRequest, pubKey string) (*kas.RewrapResponse, bool, error) {
	rewrapRequest, err := k.getRewrapRequest(requests, pubKey)
	if err != nil {
		return nil, false, err
	}
	kasURL := requests[0].GetKeyAccessObjects()[0].GetKeyAccessObject().GetKasUrl()
	parsedURL, err := parseBaseURL(kasURL)
	if err != nil {
		return nil, false, fmt.Errorf("cannot parse kas url(%s): %w", kasURL, err)
	}

	serviceClient := kasconnect.NewAccessServiceClient(k.httpClient, parsedURL, k.connectOptions...)

	rewrapReq, err := k.newConnectRewrapRequest(rewrapRequest)
	if err != nil {
		return nil, false, fmt.Errorf("error creating rewrap request: %w", err)
	}
	response, err := serviceClient.Rewrap(ctx, rewrapReq)
	if err != nil {
		return nil, true, err
	}

	upgradeRewrapResponseV1(response.Msg, requests)

	return response.Msg, false, nil
}

// there is no connection caching as of now
func (k *KASClient) makeRewrapRequest(ctx context.Context, requests []*kas.UnsignedRewrapRequest_WithPolicyRequest, activeKey ocrypto.KeyPair) (*kas.RewrapResponse, ocrypto.KeyPair, error) {
	pubKey, err := activeKey.PublicKeyInPemFormat()
	if err != nil {
		return nil, nil, fmt.Errorf("ocrypto.PublicKeyInPermFormat failed: %w", err)
	}

	response, isRPCErr, err := k.sendRewrapRequest(ctx, requests, pubKey)
	if err == nil {
		return response, activeKey, nil
	}

	// Inspect the raw connect.Error BEFORE upgradeRewrapErrorV1 runs, because
	// upgradeRewrapErrorV1 converts single-policy RPC errors into a synthetic
	// RewrapResponse with a plain error string.
	if isRPCErr && k.allowRSAFallback && ocrypto.IsMLKEMKeyType(activeKey.GetKeyType()) && isClientPublicKeyRejection(err) {
		kasURL := requests[0].GetKeyAccessObjects()[0].GetKeyAccessObject().GetKasUrl()
		getLogger().InfoContext(
			ctx,
			"KAS rejected default ML-KEM session key; retrying rewrap once with rsa:4096",
			slog.String("kas_url", kasURL),
			slog.String("initial_mechanism", string(activeKey.GetKeyType())),
			slog.String("fallback_mechanism", string(ocrypto.RSA4096Key)),
		)

		fallbackKey, keyErr := k.fallbackKeyCache.get()
		if keyErr != nil {
			return nil, nil, fmt.Errorf("failed to create fallback %v session key pair: %w", ocrypto.RSA4096Key, keyErr)
		}
		fallbackPubKey, keyErr := fallbackKey.PublicKeyInPemFormat()
		if keyErr != nil {
			return nil, nil, fmt.Errorf("ocrypto.PublicKeyInPemFormat failed for fallback key: %w", keyErr)
		}

		activeKey = fallbackKey
		response, isRPCErr, err = k.sendRewrapRequest(ctx, requests, fallbackPubKey)
		if err == nil {
			return response, activeKey, nil
		}
	}

	if isRPCErr {
		resp, upgradeErr := upgradeRewrapErrorV1(err, requests)
		return resp, activeKey, upgradeErr
	}

	return nil, nil, err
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
	response, activeKey, err := k.makeRewrapRequest(ctx, requests, k.sessionKey)
	if err != nil {
		return nil, fmt.Errorf("error making rewrap request to kas: %w", err)
	}

	return k.handleKeyResponseWithKey(response, activeKey)
}

// handleKeyResponse unwraps a rewrap response with the handler matching the
// session key type.
func (k *KASClient) handleKeyResponse(response *kas.RewrapResponse) (map[string][]kaoResult, error) {
	return k.handleKeyResponseWithKey(response, k.sessionKey)
}

func (k *KASClient) handleKeyResponseWithKey(response *kas.RewrapResponse, sessionKey ocrypto.KeyPair) (map[string][]kaoResult, error) {
	switch {
	case ocrypto.IsECKeyType(sessionKey.GetKeyType()):
		return k.handleECKeyResponseWithKey(response, sessionKey)
	case ocrypto.IsMLKEMKeyType(sessionKey.GetKeyType()):
		return k.handleKEMKeyResponseWithKey(response, sessionKey)
	default:
		return k.handleRSAKeyResponseWithKey(response, sessionKey)
	}
}

func (k *KASClient) handleECKeyResponseWithKey(response *kas.RewrapResponse, sessionKeyPair ocrypto.KeyPair) (map[string][]kaoResult, error) {
	kasEphemeralPublicKey := response.GetSessionPublicKey()
	clientPrivateKey, err := sessionKeyPair.PrivateKeyInPemFormat()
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

func (k *KASClient) handleRSAKeyResponseWithKey(response *kas.RewrapResponse, sessionKey ocrypto.KeyPair) (map[string][]kaoResult, error) {
	clientPrivateKey, err := sessionKey.PrivateKeyInPemFormat()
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
	return k.handleKEMKeyResponseWithKey(response, k.sessionKey)
}

func (k *KASClient) handleKEMKeyResponseWithKey(response *kas.RewrapResponse, sessionKey ocrypto.KeyPair) (map[string][]kaoResult, error) {
	clientPrivateKey, err := sessionKey.PrivateKeyInPemFormat()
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

func parseBaseURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}

	host := u.Hostname()
	port := u.Port()

	// Add port only if it's present
	addr := host
	if port != "" {
		addr = net.JoinHostPort(host, port)
	}

	return fmt.Sprintf("%s://%s", u.Scheme, addr), nil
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
	parsedURL, err := parseBaseURL(kasurl)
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
