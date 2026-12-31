package sdk

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/sdk/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type FakeAccessTokenSource struct {
	dpopKey        jwk.Key
	asymDecryption ocrypto.AsymDecryption
	asymEncryption ocrypto.PublicKeyEncryptor
	accessToken    string
}

func (fake FakeAccessTokenSource) AccessToken(context.Context, *http.Client) (auth.AccessToken, error) {
	return auth.AccessToken(fake.accessToken), nil
}

func (fake FakeAccessTokenSource) MakeToken(tokenMaker func(jwk.Key) ([]byte, error)) ([]byte, error) {
	return tokenMaker(fake.dpopKey)
}

func getTokenSource(t *testing.T) FakeAccessTokenSource {
	dpopKey, _ := ocrypto.NewRSAKeyPair(2048)
	dpopPEM, _ := dpopKey.PrivateKeyInPemFormat()
	dpopDecryptor, err := ocrypto.FromPrivatePEM(dpopPEM)
	require.NoError(t, err)
	decryption, ok := dpopDecryptor.(ocrypto.AsymDecryption)
	require.True(t, ok, "expected RSA decryptor, got %T", dpopDecryptor)
	dpopPEMPublic, _ := dpopKey.PublicKeyInPemFormat()
	encryption, _ := ocrypto.FromPublicPEM(dpopPEMPublic)
	dpopJWK, err := jwk.ParseKey([]byte(dpopPEM), jwk.WithPEM(true))
	if err != nil {
		t.Fatalf("error creating JWK: %v", err)
	}
	err = dpopJWK.Set("alg", jwa.RS256.String())
	if err != nil {
		t.Fatalf("error setting DPoP key algorithm: %v", err)
	}

	return FakeAccessTokenSource{
		dpopKey:        dpopJWK,
		asymDecryption: decryption,
		asymEncryption: encryption,
		accessToken:    "thisistheaccesstoken",
	}
}

func TestCreatingRequest(t *testing.T) {
	var options []connect.ClientOption
	tokenSource := getTokenSource(t)
	kasKey, err := ocrypto.NewRSAKeyPair(tdf3KeySize)
	require.NoError(t, err, "error creating RSA Key")

	client := newKASClient(nil, options, tokenSource, &kasKey, []string{}, false, nil)
	require.NoError(t, err)

	keyAccess := []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		{
			KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
				{
					KeyAccessObject: &kaspb.KeyAccess{
						KeyType:    "type1",
						KasUrl:     "https://kas.example.org",
						Protocol:   "protocol one",
						WrappedKey: []byte("wrapped"),
						PolicyBinding: &kaspb.PolicyBinding{
							Hash:      "somehash",
							Algorithm: "HS256",
						},
						EncryptedMetadata: "encrypted",
					},
				},
			},
		},
	}
	kp, err := ocrypto.NewRSAKeyPair(1024)
	require.NoError(t, err, "failed to make pub key")
	pubkey, err := kp.PublicKeyInPemFormat()
	require.NoError(t, err, "failed to make pub key")

	req, err := client.getRewrapRequest(keyAccess, pubkey)
	require.NoError(t, err, "failed to create a rewrap request")
	if req.GetSignedRequestToken() == "" {
		t.Fatalf("didn't produce a signed request token")
	}

	pubKey, _ := tokenSource.dpopKey.PublicKey()

	tok, err := jwt.ParseString(req.GetSignedRequestToken(), jwt.WithKey(tokenSource.dpopKey.Algorithm(), pubKey))
	require.NoError(t, err, "couldn't parse signed token")

	rb, ok := tok.Get("requestBody")
	require.True(t, ok, "didn't contain a request body")
	requestBodyJSON, _ := rb.(string)
	var requestBody kaspb.UnsignedRewrapRequest

	require.NoError(t, protojson.Unmarshal([]byte(requestBodyJSON), &requestBody), "error unmarshaling request body")

	_, err = ocrypto.FromPublicPEM(requestBody.GetClientPublicKey())
	require.NoError(t, err, "FromPublicPEM failed, incorrect public key include")

	require.Len(t, requestBody.GetRequests(), 1)
	require.Len(t, requestBody.GetRequests()[0].GetKeyAccessObjects(), 1)
	kao := requestBody.GetRequests()[0].GetKeyAccessObjects()[0]
	policyBinding := kao.GetKeyAccessObject().GetPolicyBinding()

	assert.Equal(t, "https://kas.example.org", kao.GetKeyAccessObject().GetKasUrl(), "incorrect kasURL")
	assert.Equal(t, "protocol one", kao.GetKeyAccessObject().GetProtocol(), "incorrect protocol")
	assert.Equal(t, []byte("wrapped"), kao.GetKeyAccessObject().GetWrappedKey(), "incorrect wrapped key")
	assert.Equal(t, "HS256", policyBinding.GetAlgorithm(), "incorrect policy binding")
	assert.Equal(t, "somehash", policyBinding.GetHash(), "incorrect policy binding")
	assert.Equal(t, "encrypted", kao.GetKeyAccessObject().GetEncryptedMetadata(), "incorrect encrypted metadata")
}

func Test_StoreKASKeys(t *testing.T) {
	s, err := New(
		"http://localhost:8080",
		WithPlatformConfiguration(PlatformConfiguration{
			"idp": map[string]interface{}{
				"issuer":                 "https://example.org",
				"authorization_endpoint": "https://example.org/auth",
				"token_endpoint":         "https://example.org/token",
			},
		}),
	)
	require.NoError(t, err)

	assert.Nil(t, s.get("https://localhost:8080", "ec:secp256r1", "e1"))
	assert.Nil(t, s.get("https://localhost:8080", "rsa:2048", "r1"))

	require.NoError(t, s.StoreKASKeys("https://localhost:8080", &policy.KasPublicKeySet{
		Keys: []*policy.KasPublicKey{
			{Pem: "sample", Kid: "e1", Alg: policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_EC_SECP256R1},
			{Pem: "sample", Kid: "r1", Alg: policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_RSA_2048},
		},
	}))
	assert.Nil(t, s.get("https://nowhere", "alg:unknown", ""))
	assert.Nil(t, s.get("https://localhost:8080", "alg:unknown", ""))
	ecKey := s.get("https://localhost:8080", "ec:secp256r1", "e1")
	rsaKey := s.get("https://localhost:8080", "rsa:2048", "r1")
	require.NotNil(t, ecKey)
	require.Equal(t, "e1", ecKey.KID)
	require.NotNil(t, rsaKey)
	require.Equal(t, "r1", rsaKey.KID)

	k1, err := s.getPublicKey(t.Context(), "https://localhost:8080", "ec:secp256r1", "e1")
	require.NoError(t, err)
	assert.Equal(t, &KASInfo{
		URL:       "https://localhost:8080",
		PublicKey: "sample",
		KID:       "e1",
		Algorithm: "ec:secp256r1",
		Default:   false,
	}, k1)

	s.kasKeyCache = nil
	k2, err := s.getPublicKey(t.Context(), "https://localhost:54321", "ec:secp256r1", "")
	assert.Nil(t, k2)
	require.ErrorContains(t, err, "error making request")
}

type TestUpgradeRewrapRequestV1Suite struct {
	suite.Suite
}

func (suite *TestUpgradeRewrapRequestV1Suite) TestUpgradeRewrapRequestV1_Happy() {
	response := &kaspb.RewrapResponse{
		//nolint:staticcheck // upgradeRewrapRequestV1 exists to translate this deprecated field, so the test must set it
		EntityWrappedKey: []byte("wrappedKey"),
	}
	requests := []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		{
			KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
				{
					KeyAccessObjectId: "kaoID",
				},
			},
			Policy: &kaspb.UnsignedRewrapRequest_WithPolicy{
				Id: "policyID",
			},
		},
	}

	upgradeRewrapResponseV1(response, requests)

	suite.Require().Len(response.GetResponses(), 1)
	policyResult := response.GetResponses()[0]
	suite.Equal("policyID", policyResult.GetPolicyId())

	suite.Require().Len(policyResult.GetResults(), 1)
	kaoResult := policyResult.GetResults()[0]

	suite.Equal("kaoID", kaoResult.GetKeyAccessObjectId())
	suite.NotNil(kaoResult.GetKasWrappedKey())
	suite.Empty(kaoResult.GetError())
}

func (suite *TestUpgradeRewrapRequestV1Suite) TestUpgradeRewrapRequestV1_Empty() {
	response := &kaspb.RewrapResponse{}
	requests := []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{}

	upgradeRewrapResponseV1(response, requests)

	suite.EqualExportedValues(&kaspb.RewrapResponse{}, response)
}

func TestUpgradeRewrapRequestV1(t *testing.T) {
	suite.Run(t, new(TestUpgradeRewrapRequestV1Suite))
}

func TestParseBaseUrl(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expected    string
		expectError bool
	}{
		{
			name:        "Valid URL with scheme and port",
			input:       "https://example.com:8080/path",
			expected:    "https://example.com:8080",
			expectError: false,
		},
		{
			name:        "Valid URL with scheme and no port",
			input:       "https://example.com/path",
			expected:    "https://example.com",
			expectError: false,
		},
		{
			name:        "Valid URL with default port",
			input:       "http://example.com",
			expected:    "http://example.com",
			expectError: false,
		},
		{
			name:        "Invalid URL with invalid characters",
			input:       "https://exa mple.com",
			expected:    "",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := parseBaseURL(tt.input)
			if tt.expectError {
				require.Error(t, err, "Expected an error for test case: %s", tt.name)
			} else {
				require.NoError(t, err, "Did not expect an error for test case: %s", tt.name)
				assert.Equal(t, tt.expected, result, "Unexpected result for test case: %s", tt.name)
			}
		})
	}
}

func TestKasKeyCache_NoKID(t *testing.T) {
	// Create a new KAS key cache
	cache := newKasKeyCache()
	require.NotNil(t, cache, "Failed to create KAS key cache")

	// Define test data
	const (
		testURL       = "https://kas.example.org"
		testAlgorithm = "ec:secp256r1"
		testPubKey    = "test-public-key"
	)

	// Test 1: Store a key with a specific KID
	keyInfoWithKID := KASInfo{
		URL:       testURL,
		Algorithm: testAlgorithm,
		KID:       "specific-kid",
		PublicKey: testPubKey,
	}
	cache.store(keyInfoWithKID)

	// Check if we can retrieve the key when querying with the specific KID
	retrievedKey := cache.get(testURL, testAlgorithm, "specific-kid")
	require.NotNil(t, retrievedKey, "Failed to retrieve key with specific KID")
	assert.Equal(t, testPubKey, retrievedKey.PublicKey, "Retrieved key has incorrect public key")
	assert.Equal(t, "specific-kid", retrievedKey.KID, "Retrieved key has incorrect KID")

	// Check that with empty KID we can find a match through iteration
	retrievedWithEmptyKID := cache.get(testURL, testAlgorithm, "")
	require.NotNil(t, retrievedWithEmptyKID, "Failed to retrieve key with empty KID (should find through iteration)")
	assert.Equal(t, testPubKey, retrievedWithEmptyKID.PublicKey, "Retrieved key has incorrect public key")
	assert.Equal(t, keyInfoWithKID.KID, retrievedWithEmptyKID.KID, "Retrieved key should have the original KID")

	// Test 2: Store a key with a different KID but same URL and algorithm
	keyInfoWithDifferentKID := KASInfo{
		URL:       testURL,
		Algorithm: testAlgorithm,
		KID:       "different-kid",
		PublicKey: "another-public-key",
	}
	// First try to get the key with same URL and algo as pre-existing key to ensure it doesn't iterate over the map.
	specificKIDKey := cache.get(testURL, testAlgorithm, keyInfoWithDifferentKID.KID)
	require.Nil(t, specificKIDKey, "Should not retrieve key with different KID using specific KID lookup")

	cache.store(keyInfoWithDifferentKID)

	// Both keys should be retrievable with their specific KIDs
	specificKIDKey = cache.get(testURL, testAlgorithm, "specific-kid")
	differentKIDKey := cache.get(testURL, testAlgorithm, "different-kid")

	require.NotNil(t, specificKIDKey, "Failed to retrieve original key with specific KID")
	require.NotNil(t, differentKIDKey, "Failed to retrieve key with different KID")

	assert.Equal(t, testPubKey, specificKIDKey.PublicKey, "Retrieved key with specific KID has incorrect public key")
	assert.Equal(t, keyInfoWithDifferentKID.PublicKey, differentKIDKey.PublicKey, "Retrieved key with different KID has incorrect public key")

	// Empty KID lookup should find a key through iteration
	// Note: The implementation may return any key that matches URL and algorithm
	emptyKIDLookup := cache.get(testURL, testAlgorithm, "")
	require.NotNil(t, emptyKIDLookup, "Failed to retrieve key with empty KID")
	// We don't assert which key is returned as that depends on map iteration order

	// Test 3: Store a key with empty KID
	keyInfoWithEmptyKID := KASInfo{
		URL:       testURL,
		Algorithm: testAlgorithm,
		KID:       "", // Empty KID
		PublicKey: "empty-kid-public-key",
	}
	cache.store(keyInfoWithEmptyKID)

	// Empty KID lookup should return this key
	emptyKIDKey := cache.get(testURL, testAlgorithm, "")
	require.NotNil(t, emptyKIDKey, "Failed to retrieve key with empty KID")
	assert.Equal(t, "empty-kid-public-key", emptyKIDKey.PublicKey, "Retrieved key has incorrect public key")
	assert.Empty(t, emptyKIDKey.KID, "Retrieved key should have empty KID")
}

func TestKasKeyCache_Expiration(t *testing.T) {
	// Create a new KAS key cache
	cache := newKasKeyCache()
	require.NotNil(t, cache, "Failed to create KAS key cache")

	// Store a key with a specific KID
	keyInfo := KASInfo{
		URL:       "https://kas.example.org",
		Algorithm: "ec:secp256r1",
		KID:       "test-kid",
		PublicKey: "test-public-key",
	}
	cache.store(keyInfo)

	// Verify the entry is in cache
	retrievedKeyWithKID := cache.get(keyInfo.URL, keyInfo.Algorithm, keyInfo.KID)
	require.NotNil(t, retrievedKeyWithKID, "Key with specific KID should be in cache")

	// Verify we can retrieve the key with empty KID through iteration
	retrievedKeyNoKID := cache.get(keyInfo.URL, keyInfo.Algorithm, "")
	require.NotNil(t, retrievedKeyNoKID, "Key with empty KID lookup should be found through iteration")
	assert.Equal(t, keyInfo.KID, retrievedKeyNoKID.KID, "Empty KID lookup should return the key with the specific KID")

	// Manually modify the time to simulate expiration (beyond 5 minutes)
	cacheKey := kasKeyRequest{keyInfo.URL, keyInfo.Algorithm, keyInfo.KID}

	// Update entry to be expired
	cachedValue := cache.c[cacheKey]
	cachedValue.Time = time.Now().Add(-6 * time.Minute)
	cache.c[cacheKey] = cachedValue

	// Try to retrieve the expired key with specific KID
	retrievedKeyWithKID = cache.get(keyInfo.URL, keyInfo.Algorithm, keyInfo.KID)
	assert.Nil(t, retrievedKeyWithKID, "Expired key with specific KID should not be returned")

	// Try to retrieve with empty KID (should also find nothing since the key is expired)
	retrievedKeyNoKID = cache.get(keyInfo.URL, keyInfo.Algorithm, "")
	assert.Nil(t, retrievedKeyNoKID, "Expired key should not be found with empty KID lookup")

	// Verify the entry was actually removed from the cache
	_, exists := cache.c[cacheKey]
	assert.False(t, exists, "Expired key should be removed from cache")
}

// The cache hangs off the SDK struct, so every operation on a single SDK
// instance shares it. Concurrent use must not race: an unsynchronized map is a
// fatal runtime error ("concurrent map writes"), which no caller can recover
// from. Note that concurrent reads are not safe either, because get() deletes
// expired entries.
func TestKasKeyCache_ConcurrentAccess(t *testing.T) {
	cache := newKasKeyCache()
	require.NotNil(t, cache, "Failed to create KAS key cache")

	const (
		workers    = 8
		iterations = 200
	)

	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := range iterations {
				cache.store(KASInfo{
					URL:       fmt.Sprintf("https://kas%d.example.org", j%4),
					Algorithm: "ec:secp256r1",
					KID:       fmt.Sprintf("kid-%d", worker),
					PublicKey: "test-public-key",
				})
				cache.get(fmt.Sprintf("https://kas%d.example.org", j%4), "ec:secp256r1", "")
			}
		}(i)
	}
	wg.Wait()
}

// clear() swaps the map wholesale rather than mutating it, so it races against
// concurrent get/store as a plain field write. The Go runtime's "concurrent map
// writes" check does not catch a pointer swap -- only the race detector does.
func TestKasKeyCache_ConcurrentClear(t *testing.T) {
	cache := newKasKeyCache()
	require.NotNil(t, cache, "Failed to create KAS key cache")

	const (
		workers    = 8
		iterations = 200
	)

	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := range iterations {
				// One worker invalidates while the others keep using the cache.
				if worker == 0 {
					cache.clear()
					continue
				}
				cache.store(KASInfo{
					URL:       "https://kas.example.org",
					Algorithm: "ec:secp256r1",
					KID:       fmt.Sprintf("kid-%d", j%4),
					PublicKey: "test-public-key",
				})
				cache.get("https://kas.example.org", "ec:secp256r1", fmt.Sprintf("kid-%d", j%4))
			}
		}(i)
	}
	wg.Wait()
}

// get() evicts expired entries, so readers mutate the map too. Concurrent
// readers alone -- no store() in sight -- must still be safe.
func TestKasKeyCache_ConcurrentExpiryEviction(t *testing.T) {
	cache := newKasKeyCache()
	require.NotNil(t, cache, "Failed to create KAS key cache")

	const (
		workers = 8
		entries = 64
	)

	// Seed entries that are already past the TTL, so every get() below takes
	// the eviction branch.
	keys := make([]kasKeyRequest, 0, entries)
	for i := range entries {
		ki := KASInfo{
			URL:       fmt.Sprintf("https://kas%d.example.org", i),
			Algorithm: "ec:secp256r1",
			KID:       "expired-kid",
			PublicKey: "test-public-key",
		}
		cache.store(ki)
		cacheKey := kasKeyRequest{ki.URL, ki.Algorithm, ki.KID}
		expired := cache.c[cacheKey]
		expired.Time = time.Now().Add(-kasKeyCacheTTL - time.Minute)
		cache.c[cacheKey] = expired
		keys = append(keys, cacheKey)
	}

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, k := range keys {
				assert.Nil(t, cache.get(k.url, k.algorithm, k.kid), "Expired key should not be returned")
			}
		}()
	}
	wg.Wait()

	assert.Empty(t, cache.c, "Expired entries should have been evicted")
}

func Test_newConnectRewrapRequest(t *testing.T) {
	c := newKASClient(nil, nil, nil, nil, []string{"https://example.com/attr/attr1/value/val1"}, false, nil)
	req, err := c.newConnectRewrapRequest(&kaspb.RewrapRequest{})
	require.NoError(t, err)
	actualHeader := req.Header().Get(additionalRewrapContextHeader)
	require.NotEmpty(t, actualHeader)
	decoded, err := base64.StdEncoding.DecodeString(actualHeader)
	require.NoError(t, err)
	var rewrapContext additionalRewrapContext
	err = json.Unmarshal(decoded, &rewrapContext)
	require.NoError(t, err)
	require.Len(t, rewrapContext.Obligations.FulfillableFQNs, 1)
	require.Equal(t, "https://example.com/attr/attr1/value/val1", rewrapContext.Obligations.FulfillableFQNs[0])
}

func Test_retrieveObligationsFromMetadata(t *testing.T) {
	c := newKASClient(nil, nil, nil, nil, nil, false, nil)
	metadata := createMetadataWithObligations([]string{
		"https://example.com/attr/attr1/value/val1",
		"https://example.com/attr/attr2/value/val2",
	})

	fqns := c.retrieveObligationsFromMetadata(metadata)
	require.Len(t, fqns, 2)
	require.Equal(t, "https://example.com/attr/attr1/value/val1", fqns[0])
	require.Equal(t, "https://example.com/attr/attr2/value/val2", fqns[1])
}

func Test_retrieveObligationsFromMetadata_NoObligations(t *testing.T) {
	c := newKASClient(nil, nil, nil, nil, nil, false, nil)
	fqns := c.retrieveObligationsFromMetadata(createMetadataWithObligations(nil))
	require.Empty(t, fqns)
}

func Test_retrieveObligationsFromMetadata_NotListValue(t *testing.T) {
	c := newKASClient(nil, nil, nil, nil, nil, false, nil)
	metadata := make(map[string]*structpb.Value)
	metadata[triggeredObligationsHeader] = &structpb.Value{
		Kind: &structpb.Value_BoolValue{
			BoolValue: true,
		},
	}
	fqns := c.retrieveObligationsFromMetadata(metadata)
	require.Empty(t, fqns)
}

func Test_retrieveObligationsFromMetadata_EmptyList(t *testing.T) {
	c := newKASClient(nil, nil, nil, nil, nil, false, nil)
	metadata := make(map[string]*structpb.Value)
	metadata[triggeredObligationsHeader] = &structpb.Value{
		Kind: &structpb.Value_ListValue{
			ListValue: &structpb.ListValue{Values: []*structpb.Value{}},
		},
	}
	fqns := c.retrieveObligationsFromMetadata(metadata)
	require.Empty(t, fqns)
}

func Test_processAsymResponse(t *testing.T) {
	// RSA and ML-KEM session keys share the same response handling and differ
	// only in how the client-side decryptor is derived from the session key.
	for _, kt := range []ocrypto.KeyType{ocrypto.RSA2048Key, ocrypto.RSA3072Key, ocrypto.RSA4096Key, ocrypto.MLKEM768Key, ocrypto.MLKEM1024Key} {
		t.Run(string(kt), func(t *testing.T) {
			sessionKey, err := ocrypto.NewKeyPair(kt)
			require.NoError(t, err)
			c := newKASClient(nil, nil, nil, sessionKey, nil, false, nil)

			publicKeyPEM, err := sessionKey.PublicKeyInPemFormat()
			require.NoError(t, err)
			salt := sha256.Sum256([]byte("TDF"))
			mockEncryptor, err := ocrypto.FromPublicPEMWithSalt(publicKeyPEM, salt[:], nil)
			require.NoError(t, err)

			symmetricKey := []byte("supersecretkey")
			wrappedKey, err := mockEncryptor.Encrypt(symmetricKey)
			require.NoError(t, err)

			response := &kaspb.RewrapResponse{
				Responses: []*kaspb.PolicyRewrapResult{
					{
						PolicyId: "policy1",
						Results: []*kaspb.KeyAccessRewrapResult{
							{
								KeyAccessObjectId: "kao1",
								Status:            "fail",
								Result: &kaspb.KeyAccessRewrapResult_Error{
									Error: "Access denied",
								},
								Metadata: createMetadataWithObligations([]string{
									"https://example.com/attr/attr1/value/val1",
								}),
							},
							{
								KeyAccessObjectId: "kao2",
								Status:            "fail",
								Result: &kaspb.KeyAccessRewrapResult_Error{
									Error: "Access denied",
								},
								Metadata: createMetadataWithObligations([]string{
									"https://example.com/attr/attr1/value/val2",
								}),
							},
						},
					},
					{
						PolicyId: "policy2",
						Results: []*kaspb.KeyAccessRewrapResult{
							{
								KeyAccessObjectId: "kao1",
								Status:            "permit",
								Result: &kaspb.KeyAccessRewrapResult_KasWrappedKey{
									KasWrappedKey: wrappedKey,
								},
								Metadata: createMetadataWithObligations([]string{
									"https://example.com/attr/attr1/value/val3",
								}),
							},
							{
								// A corrupt wrapped key is a per-KAO error, not a failure of the whole response.
								KeyAccessObjectId: "kao2",
								Status:            "permit",
								Result: &kaspb.KeyAccessRewrapResult_KasWrappedKey{
									KasWrappedKey: []byte("not a wrapped key"),
								},
							},
						},
					},
				},
			}

			policyResults, err := c.handleKeyResponse(response)
			require.NoError(t, err)
			assert.Len(t, policyResults, 2)

			// Length checks guard the indexing below, so they stay fatal.
			result := policyResults["policy1"]
			require.Len(t, result, 2)
			assert.Nil(t, result[0].SymmetricKey)
			assert.Nil(t, result[1].SymmetricKey)
			assert.Equal(t, []string{"https://example.com/attr/attr1/value/val1"}, result[0].RequiredObligations)
			assert.Equal(t, []string{"https://example.com/attr/attr1/value/val2"}, result[1].RequiredObligations)

			result2 := policyResults["policy2"]
			require.Len(t, result2, 2)
			assert.Equal(t, symmetricKey, result2[0].SymmetricKey)
			assert.Equal(t, []string{"https://example.com/attr/attr1/value/val3"}, result2[0].RequiredObligations)
			require.Error(t, result2[1].Error)
			assert.Nil(t, result2[1].SymmetricKey)
		})
	}
}

func Test_handleKEMKeyResponse_RejectsRSASessionKey(t *testing.T) {
	sessionKey, err := ocrypto.NewKeyPair(ocrypto.RSA2048Key)
	require.NoError(t, err)
	c := newKASClient(nil, nil, nil, sessionKey, nil, false, nil)

	_, err = c.handleKEMKeyResponse(&kaspb.RewrapResponse{})
	assert.ErrorContains(t, err, "not an ML-KEM private key")
}

func Test_processECResponse(t *testing.T) {
	c := newKASClient(nil, nil, nil, nil, nil, false, nil)

	// 1. Set up keys for encryption
	kasPublicKey, err := ocrypto.NewECKeyPair(ocrypto.ECCModeSecp256r1)
	require.NoError(t, err)
	kasPublicKeyPEM, err := kasPublicKey.PublicKeyInPemFormat()
	require.NoError(t, err)

	clientPrivateKey, err := ocrypto.NewECKeyPair(ocrypto.ECCModeSecp256r1)
	require.NoError(t, err)
	clientPrivateKeyPEM, err := clientPrivateKey.PrivateKeyInPemFormat()
	require.NoError(t, err)

	// 2. Compute shared secret and derive session key (for encryption)
	ecdhKey, err := ocrypto.ComputeECDHKey([]byte(clientPrivateKeyPEM), []byte(kasPublicKeyPEM))
	require.NoError(t, err)

	digest := sha256.New()
	digest.Write([]byte("TDF"))
	salt := digest.Sum(nil)
	sessionKey, err := ocrypto.CalculateHKDF(salt, ecdhKey)
	require.NoError(t, err)

	// 3. Create AES-GCM cipher for encryption
	encryptor, err := ocrypto.NewAESGcm(sessionKey)
	require.NoError(t, err)

	symmetricKey2 := []byte("supersecretkey2")
	wrappedKey2, err := encryptor.Encrypt(symmetricKey2)
	require.NoError(t, err)

	// 5. Create mock response with multiple policies
	response := &kaspb.RewrapResponse{
		Responses: []*kaspb.PolicyRewrapResult{
			{
				PolicyId: "policy1",
				Results: []*kaspb.KeyAccessRewrapResult{
					{
						KeyAccessObjectId: "kao1",
						Status:            "fail",
						Result: &kaspb.KeyAccessRewrapResult_Error{
							Error: "Access denied",
						},
						Metadata: createMetadataWithObligations([]string{
							"https://example.com/attr/attr1/value/val1",
						}),
					},
					{
						KeyAccessObjectId: "kao2",
						Status:            "fail",
						Result: &kaspb.KeyAccessRewrapResult_Error{
							Error: "Access denied",
						},
						Metadata: createMetadataWithObligations([]string{
							"https://example.com/attr/attr1/value/val2",
						}),
					},
				},
			},
			{
				PolicyId: "policy2",
				Results: []*kaspb.KeyAccessRewrapResult{
					{
						KeyAccessObjectId: "kao1",
						Status:            "permit",
						Result: &kaspb.KeyAccessRewrapResult_KasWrappedKey{
							KasWrappedKey: wrappedKey2,
						},
						Metadata: createMetadataWithObligations([]string{
							"https://example.com/attr/attr2/value/val2",
						}),
					},
				},
			},
		},
	}

	// 6. Create AES-GCM cipher for decryption (using the same session key)
	decryptor, err := ocrypto.NewAESGcm(sessionKey)
	require.NoError(t, err)

	// 7. Process the response
	policyResults, err := c.processResponse(response, decryptor)
	require.NoError(t, err)
	require.Len(t, policyResults, 2)

	// 8. Assertions for policy1
	result1, ok := policyResults["policy1"]
	require.True(t, ok)
	require.Len(t, result1, 2)
	require.Nil(t, result1[0].SymmetricKey)
	require.Nil(t, result1[1].SymmetricKey)
	require.Len(t, result1[0].RequiredObligations, 1)
	require.Equal(t, "https://example.com/attr/attr1/value/val1", result1[0].RequiredObligations[0])
	require.Len(t, result1[1].RequiredObligations, 1)
	require.Equal(t, "https://example.com/attr/attr1/value/val2", result1[1].RequiredObligations[0])

	// 9. Assertions for policy2
	result2, ok := policyResults["policy2"]
	require.True(t, ok)
	require.Len(t, result2, 1)
	require.Equal(t, symmetricKey2, result2[0].SymmetricKey)
	require.Len(t, result2[0].RequiredObligations, 1)
	require.Equal(t, "https://example.com/attr/attr2/value/val2", result2[0].RequiredObligations[0])
}

func createMetadataWithObligations(obligations []string) map[string]*structpb.Value {
	metadata := make(map[string]*structpb.Value)
	if len(obligations) == 0 {
		return metadata
	}

	listValue := &structpb.ListValue{}
	for _, fqn := range obligations {
		listValue.Values = append(listValue.Values, structpb.NewStringValue(fqn))
	}

	metadata[triggeredObligationsHeader] = structpb.NewListValue(listValue)
	return metadata
}

func Test_isClientPublicKeyRejection(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "invalid argument clientPublicKey parse failure",
			err:  connect.NewError(connect.CodeInvalidArgument, errors.New("rpc error: code = InvalidArgument desc = clientPublicKey parse failure")),
			want: true,
		},
		{
			name: "invalid argument clientPublicKey unsupported type",
			err:  connect.NewError(connect.CodeInvalidArgument, errors.New("rpc error: code = InvalidArgument desc = clientPublicKey unsupported type")),
			want: true,
		},
		{
			name: "invalid argument spaced client public key",
			err:  connect.NewError(connect.CodeInvalidArgument, errors.New("unsupported Client Public Key algorithm")),
			want: true,
		},
		{
			name: "invalid argument tamper bad request",
			err:  connect.NewError(connect.CodeInvalidArgument, errors.New("rpc error: code = InvalidArgument desc = bad request")),
			want: false,
		},
		{
			name: "unauthenticated 401",
			err:  connect.NewError(connect.CodeUnauthenticated, errors.New("clientPublicKey unauthenticated")),
			want: false,
		},
		{
			name: "permission denied 403",
			err:  connect.NewError(connect.CodePermissionDenied, errors.New("clientPublicKey denied")),
			want: false,
		},
		{
			name: "internal error 500",
			err:  connect.NewError(connect.CodeInternal, errors.New("clientPublicKey internal")),
			want: false,
		},
		{
			name: "non-connect network error",
			err:  errors.New("dial tcp: connection refused clientPublicKey"),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isClientPublicKeyRejection(tt.err))
		})
	}
}

func TestFallbackSessionKeyCache_ConcurrentAccess(t *testing.T) {
	cache := newFallbackSessionKeyCache()

	const workers = 8
	results := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			kp, err := cache.get()
			if err != nil {
				errs[idx] = err
				return
			}
			assert.Equal(t, ocrypto.RSA4096Key, kp.GetKeyType())
			pub, err := kp.PublicKeyInPemFormat()
			if err != nil {
				errs[idx] = err
				return
			}
			results[idx] = pub
		}(i)
	}
	wg.Wait()

	for i := range workers {
		require.NoError(t, errs[i])
	}
	for i := 1; i < workers; i++ {
		assert.Equal(t, results[0], results[i], "all callers must share the cached rsa:4096 fallback key")
	}
}

type mockRewrapHandler struct {
	kasconnect.UnimplementedAccessServiceHandler
	mu           sync.Mutex
	seenKeyTypes []ocrypto.KeyType
	seenPubKeys  []string
	onRewrap     func(clientPubKeyPEM string, keyType ocrypto.KeyType, reqs []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (*kaspb.RewrapResponse, error)
}

func (h *mockRewrapHandler) Rewrap(_ context.Context, req *connect.Request[kaspb.RewrapRequest]) (*connect.Response[kaspb.RewrapResponse], error) {
	tok, err := jwt.ParseString(req.Msg.GetSignedRequestToken(), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("parse jwt: %w", err))
	}
	rb, ok := tok.Get("requestBody")
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("missing requestBody"))
	}
	rbStr, ok := rb.(string)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("requestBody not string"))
	}
	var body kaspb.UnsignedRewrapRequest
	if err := protojson.Unmarshal([]byte(rbStr), &body); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unmarshal requestBody: %w", err))
	}
	pubPEM := body.GetClientPublicKey()
	enc, err := ocrypto.FromPublicPEM(pubPEM)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("clientPublicKey parse failure: %w", err))
	}

	h.mu.Lock()
	h.seenKeyTypes = append(h.seenKeyTypes, enc.KeyType())
	h.seenPubKeys = append(h.seenPubKeys, pubPEM)
	h.mu.Unlock()

	resp, err := h.onRewrap(pubPEM, enc.KeyType(), body.GetRequests())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func wrapDEKForRewrapResponse(t *testing.T, clientPubKeyPEM string, dek []byte, reqs []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) *kaspb.RewrapResponse {
	t.Helper()
	enc, err := ocrypto.FromPublicPEM(clientPubKeyPEM)
	require.NoError(t, err)
	wrapped, err := enc.Encrypt(dek)
	require.NoError(t, err)

	var sessionPubKey string
	if ecEnc, ok := enc.(ocrypto.ECEncryptor); ok {
		sessionPubKey, err = ecEnc.PublicKeyInPemFormat()
		require.NoError(t, err)
	}

	responses := make([]*kaspb.PolicyRewrapResult, 0, len(reqs))
	for _, r := range reqs {
		var kaoResults []*kaspb.KeyAccessRewrapResult
		for _, kao := range r.GetKeyAccessObjects() {
			kaoResults = append(kaoResults, &kaspb.KeyAccessRewrapResult{
				KeyAccessObjectId: kao.GetKeyAccessObjectId(),
				Status:            statusPermit,
				Result:            &kaspb.KeyAccessRewrapResult_KasWrappedKey{KasWrappedKey: wrapped},
			})
		}
		responses = append(responses, &kaspb.PolicyRewrapResult{
			PolicyId: r.GetPolicy().GetId(),
			Results:  kaoResults,
		})
	}
	return &kaspb.RewrapResponse{
		SessionPublicKey: sessionPubKey,
		Responses:        responses,
	}
}

func makeTestRewrapPolicyRequests(kasURL string, count int) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
	reqs := make([]*kaspb.UnsignedRewrapRequest_WithPolicyRequest, 0, count)
	for i := range count {
		reqs = append(reqs, &kaspb.UnsignedRewrapRequest_WithPolicyRequest{
			Policy: &kaspb.UnsignedRewrapRequest_WithPolicy{
				Id:   fmt.Sprintf("policy-%d", i),
				Body: "e30=",
			},
			KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
				{
					KeyAccessObjectId: fmt.Sprintf("kao-%d", i),
					KeyAccessObject: &kaspb.KeyAccess{
						KeyType:    "wrapped",
						KasUrl:     kasURL,
						Protocol:   "kas",
						WrappedKey: []byte("wrapped"),
					},
				},
			},
		})
	}
	return reqs
}

func TestKASClient_UnwrapFallback(t *testing.T) {
	tokenSource := getTokenSource(t)
	expectedDEK := []byte("0123456789abcdef0123456789abcdef")

	t.Run("default mlkem:1024 falls back once to rsa:4096 on clientPublicKey parse failure and caches key", func(t *testing.T) {
		handler := &mockRewrapHandler{}
		handler.onRewrap = func(pubPEM string, kt ocrypto.KeyType, reqs []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (*kaspb.RewrapResponse, error) {
			if ocrypto.IsMLKEMKeyType(kt) {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("clientPublicKey parse failure"))
			}
			return wrapDEKForRewrapResponse(t, pubPEM, expectedDEK, reqs), nil
		}

		mux := http.NewServeMux()
		path, h := kasconnect.NewAccessServiceHandler(handler)
		mux.Handle(path, h)
		srv := httptest.NewServer(mux)
		defer srv.Close()

		mlkemKey, err := ocrypto.NewKeyPair(ocrypto.MLKEM1024Key)
		require.NoError(t, err)
		fallbackCache := newFallbackSessionKeyCache()

		client := newKASClient(srv.Client(), nil, tokenSource, mlkemKey, nil, true, fallbackCache)
		reqs := makeTestRewrapPolicyRequests(srv.URL, 1)

		res1, err := client.unwrap(t.Context(), reqs...)
		require.NoError(t, err)
		require.Len(t, res1["policy-0"], 1)
		require.NoError(t, res1["policy-0"][0].Error)
		assert.Equal(t, expectedDEK, res1["policy-0"][0].SymmetricKey)

		// Second call reuses the cached rsa:4096 fallback key and still attempts mlkem:1024 first.
		res2, err := client.unwrap(t.Context(), reqs...)
		require.NoError(t, err)
		require.NoError(t, res2["policy-0"][0].Error)
		assert.Equal(t, expectedDEK, res2["policy-0"][0].SymmetricKey)

		assert.Equal(t, []ocrypto.KeyType{
			ocrypto.MLKEM1024Key, ocrypto.RSA4096Key,
			ocrypto.MLKEM1024Key, ocrypto.RSA4096Key,
		}, handler.seenKeyTypes)
		assert.Equal(t, handler.seenPubKeys[1], handler.seenPubKeys[3], "fallback rsa:4096 key should be reused from cache")
	})

	t.Run("default mlkem:1024 falls back on clientPublicKey unsupported type for multi-policy bulk request", func(t *testing.T) {
		handler := &mockRewrapHandler{}
		handler.onRewrap = func(pubPEM string, kt ocrypto.KeyType, reqs []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (*kaspb.RewrapResponse, error) {
			if ocrypto.IsMLKEMKeyType(kt) {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("clientPublicKey unsupported type"))
			}
			return wrapDEKForRewrapResponse(t, pubPEM, expectedDEK, reqs), nil
		}

		mux := http.NewServeMux()
		path, h := kasconnect.NewAccessServiceHandler(handler)
		mux.Handle(path, h)
		srv := httptest.NewServer(mux)
		defer srv.Close()

		mlkemKey, err := ocrypto.NewKeyPair(ocrypto.MLKEM1024Key)
		require.NoError(t, err)
		client := newKASClient(srv.Client(), nil, tokenSource, mlkemKey, nil, true, newFallbackSessionKeyCache())
		reqs := makeTestRewrapPolicyRequests(srv.URL, 2)

		res, err := client.unwrap(t.Context(), reqs...)
		require.NoError(t, err)
		require.Len(t, res, 2)
		assert.Equal(t, expectedDEK, res["policy-0"][0].SymmetricKey)
		assert.Equal(t, expectedDEK, res["policy-1"][0].SymmetricKey)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key, ocrypto.RSA4096Key}, handler.seenKeyTypes)
	})

	t.Run("default mlkem:1024 stops after single fallback retry if rsa:4096 also fails", func(t *testing.T) {
		handler := &mockRewrapHandler{}
		handler.onRewrap = func(_ string, _ ocrypto.KeyType, _ []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (*kaspb.RewrapResponse, error) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("clientPublicKey unsupported type"))
		}

		mux := http.NewServeMux()
		path, h := kasconnect.NewAccessServiceHandler(handler)
		mux.Handle(path, h)
		srv := httptest.NewServer(mux)
		defer srv.Close()

		mlkemKey, err := ocrypto.NewKeyPair(ocrypto.MLKEM1024Key)
		require.NoError(t, err)
		client := newKASClient(srv.Client(), nil, tokenSource, mlkemKey, nil, true, newFallbackSessionKeyCache())
		reqs := makeTestRewrapPolicyRequests(srv.URL, 1)

		res, err := client.unwrap(t.Context(), reqs...)
		require.NoError(t, err)
		require.Error(t, res["policy-0"][0].Error)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key, ocrypto.RSA4096Key}, handler.seenKeyTypes)
	})

	t.Run("explicit mlkem:1024 never falls back on clientPublicKey rejection", func(t *testing.T) {
		handler := &mockRewrapHandler{}
		handler.onRewrap = func(_ string, _ ocrypto.KeyType, _ []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (*kaspb.RewrapResponse, error) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("clientPublicKey unsupported type"))
		}

		mux := http.NewServeMux()
		path, h := kasconnect.NewAccessServiceHandler(handler)
		mux.Handle(path, h)
		srv := httptest.NewServer(mux)
		defer srv.Close()

		mlkemKey, err := ocrypto.NewKeyPair(ocrypto.MLKEM1024Key)
		require.NoError(t, err)
		// allowRSAFallback = false (explicit selection)
		client := newKASClient(srv.Client(), nil, tokenSource, mlkemKey, nil, false, newFallbackSessionKeyCache())
		reqs := makeTestRewrapPolicyRequests(srv.URL, 1)

		res, err := client.unwrap(t.Context(), reqs...)
		require.NoError(t, err)
		require.ErrorContains(t, res["policy-0"][0].Error, "clientPublicKey unsupported type")
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, handler.seenKeyTypes)
	})

	nonFallbackErrors := []struct {
		name string
		err  error
	}{
		{
			name: "tamper 400 desc=bad request",
			err:  connect.NewError(connect.CodeInvalidArgument, errors.New("rpc error: code = InvalidArgument desc = bad request")),
		},
		{
			name: "401 unauthenticated",
			err:  connect.NewError(connect.CodeUnauthenticated, errors.New("invalid token")),
		},
		{
			name: "403 permission denied",
			err:  connect.NewError(connect.CodePermissionDenied, errors.New("forbidden")),
		},
		{
			name: "500 internal error",
			err:  connect.NewError(connect.CodeInternal, errors.New("kas internal failure")),
		},
	}

	for _, tc := range nonFallbackErrors {
		t.Run("no fallback on "+tc.name, func(t *testing.T) {
			handler := &mockRewrapHandler{}
			handler.onRewrap = func(_ string, _ ocrypto.KeyType, _ []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (*kaspb.RewrapResponse, error) {
				return nil, tc.err
			}

			mux := http.NewServeMux()
			path, h := kasconnect.NewAccessServiceHandler(handler)
			mux.Handle(path, h)
			srv := httptest.NewServer(mux)
			defer srv.Close()

			mlkemKey, err := ocrypto.NewKeyPair(ocrypto.MLKEM1024Key)
			require.NoError(t, err)
			client := newKASClient(srv.Client(), nil, tokenSource, mlkemKey, nil, true, newFallbackSessionKeyCache())
			reqs := makeTestRewrapPolicyRequests(srv.URL, 1)

			res, err := client.unwrap(t.Context(), reqs...)
			require.NoError(t, err)
			require.Error(t, res["policy-0"][0].Error)
			assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, handler.seenKeyTypes)
		})
	}

	t.Run("no fallback on network error", func(t *testing.T) {
		srv := httptest.NewServer(http.NewServeMux())
		closedURL := srv.URL
		srv.Close()

		mlkemKey, err := ocrypto.NewKeyPair(ocrypto.MLKEM1024Key)
		require.NoError(t, err)
		fallbackCache := newFallbackSessionKeyCache()
		client := newKASClient(srv.Client(), nil, tokenSource, mlkemKey, nil, true, fallbackCache)
		reqs := makeTestRewrapPolicyRequests(closedURL, 1)

		res, err := client.unwrap(t.Context(), reqs...)
		require.NoError(t, err)
		require.Error(t, res["policy-0"][0].Error)
		assert.Nil(t, fallbackCache.key, "fallback rsa:4096 key must not be generated on network errors")
	})
}
