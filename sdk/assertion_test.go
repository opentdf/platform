package sdk

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/gowebpki/jcs"
	"github.com/lestrrat-go/jwx/v2/cert"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTDFWithAssertion(t *testing.T) {
	assertionConfig := AssertionConfig{
		ID:             "424ff3a3-50ca-4f01-a2ae-ef851cd3cac0",
		Type:           "handling",
		Scope:          "tdo",
		AppliesToState: "encrypted",
		Statement: Statement{
			Format: "json+stanag5636",
			Schema: "urn:nato:stanag:5636:A:1:elements:json",
			Value:  "{\"ocl\":{\"pol\":\"62c76c68-d73d-4628-8ccc-4c1e18118c22\",\"cls\":\"SECRET\",\"catl\":[{\"type\":\"P\",\"name\":\"Releasable To\",\"vals\":[\"usa\"]}],\"dcr\":\"2024-10-21T20:47:36Z\"},\"context\":{\"@base\":\"urn:nato:stanag:5636:A:1:elements:json\"}}",
		},
	}

	assertion := Assertion{}

	assertion.ID = assertionConfig.ID
	assertion.Type = assertionConfig.Type
	assertion.Scope = assertionConfig.Scope
	assertion.Statement = assertionConfig.Statement
	assertion.AppliesToState = assertionConfig.AppliesToState

	hashOfAssertion, err := assertion.GetHash()
	require.NoError(t, err)

	assert.Equal(t, "4a447a13c5a32730d20bdf7feecb9ffe16649bc731914b574d80035a3927f860", string(hashOfAssertion))
}

func TestTDFWithAssertionJsonObject(t *testing.T) {
	// Define the assertion config with a JSON object in the statement value
	value := `{
		"ocl": {
			"pol": "2ccf11cb-6c9a-4e49-9746-a7f0a295945d",
			"cls": "SECRET",
			"catl": [
				{
					"type": "P",
					"name": "Releasable To",
					"vals": ["usa"]
				}
			],
			"dcr": "2024-12-17T13:00:52Z"
		},
		"context": {
			"@base": "urn:nato:stanag:5636:A:1:elements:json"
		}
	}`
	assertionConfig := AssertionConfig{
		ID:             "ab43266781e64b51a4c52ffc44d6152c",
		Type:           "handling",
		Scope:          "payload",
		AppliesToState: "", // Use "" or a pointer to a string if necessary
		Statement: Statement{
			Format: "json-structured",
			Value:  value,
		},
	}

	// Set up the assertion
	assertion := Assertion{
		ID:             assertionConfig.ID,
		Type:           assertionConfig.Type,
		Scope:          assertionConfig.Scope,
		AppliesToState: assertionConfig.AppliesToState,
		Statement:      assertionConfig.Statement,
	}

	var obj map[string]interface{}
	err := json.Unmarshal([]byte(assertionConfig.Statement.Value), &obj)
	require.NoError(t, err, "Unmarshaling the Value into a map should succeed")

	ocl, ok := obj["ocl"].(map[string]interface{})
	require.True(t, ok, "Parsed Value should contain 'ocl' as an object")
	require.Equal(t, "SECRET", ocl["cls"], "'cls' field should match")
	require.Equal(t, "2ccf11cb-6c9a-4e49-9746-a7f0a295945d", ocl["pol"], "'pol' field should match")

	context, ok := obj["context"].(map[string]interface{})
	require.True(t, ok, "Parsed Value should contain 'context' as an object")
	require.Equal(t, "urn:nato:stanag:5636:A:1:elements:json", context["@base"], "'@base' field should match")

	// Calculate the hash of the assertion
	hashOfAssertion, err := assertion.GetHash()
	require.NoError(t, err)

	expectedHash := "722dd40a90a0f7ec718fb156207a647e64daa43c0ae1f033033473a172c72aee"
	assert.Equal(t, expectedHash, string(hashOfAssertion))
}

func TestDeserializingAssertionWithJSONInStatementValue(t *testing.T) {
	// the assertion has a JSON object in the statement value
	assertionVal := ` {
      "id": "bacbe31eab384df39d35a5fbe83778de",
      "type": "handling",
      "scope": "tdo",
      "appliesToState": null,
      "statement": {
        "format": "json-structured",
        "value": {
          "ocl": {
            "pol": "2ccf11cb-6c9a-4e49-9746-a7f0a295945d",
            "cls": "SECRET",
            "catl": [
              {
                "type": "P",
                "name": "Releasable To",
                "vals": [
                  "usa"
                ]
              }
            ],
            "dcr": "2024-12-17T13:00:52Z"
          },
          "context": {
            "@base": "urn:nato:stanag:5636:A:1:elements:json"
          }
        }
      },
      "binding": {
        "method": "jws",
        "signature": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJDb25maWRlbnRpYWxpdHlJbmZvcm1hdGlvbiI6InsgXCJvY2xcIjogeyBcInBvbFwiOiBcIjJjY2YxMWNiLTZjOWEtNGU0OS05NzQ2LWE3ZjBhMjk1OTQ1ZFwiLCBcImNsc1wiOiBcIlNFQ1JFVFwiLCBcImNhdGxcIjogWyB7IFwidHlwZVwiOiBcIlBcIiwgXCJuYW1lXCI6IFwiUmVsZWFzYWJsZSBUb1wiLCBcInZhbHNcIjogWyBcInVzYVwiIF0gfSBdLCBcImRjclwiOiBcIjIwMjQtMTItMTdUMTM6MDA6NTJaXCIgfSwgXCJjb250ZXh0XCI6IHsgXCJAYmFzZVwiOiBcInVybjpuYXRvOnN0YW5hZzo1NjM2OkE6MTplbGVtZW50czpqc29uXCIgfSB9In0.LlOzRLKKXMAqXDNsx9Ha5915CGcAkNLuBfI7jJmx6CnfQrLXhlRHWW3_aLv5DPsKQC6vh9gDQBH19o7q7EcukvK4IabA4l0oP8ePgHORaajyj7ONjoeudv_zQ9XN7xU447S3QznzOoasuWAFoN4682Fhf99Kjl6rhDCzmZhTwQw9drP7s41nNA5SwgEhoZj-X9KkNW5GbWjA95eb8uVRRWk8dOnVje6j8mlJuOtKdhMxQ8N5n0vBYYhiss9c4XervBjWAxwAMdbRaQN0iPZtMzIkxKLYxBZDvTnYSAqzpvfGPzkSI-Ze_hUZs2hp-ADNnYUJBf_LzFmKyqHjPSFQ7A"
      }
    }`

	var assertion Assertion
	err := json.Unmarshal([]byte(assertionVal), &assertion)
	require.NoError(t, err, "Error deserializing the assertion with a JSON object in the statement value")

	expectedAssertionValue, _ := jcs.Transform([]byte(`{
          "ocl": {
            "pol": "2ccf11cb-6c9a-4e49-9746-a7f0a295945d",
            "cls": "SECRET",
            "catl": [
              {
                "type": "P",
                "name": "Releasable To",
                "vals": [
                  "usa"
                ]
              }
            ],
            "dcr": "2024-12-17T13:00:52Z"
          },
          "context": {
            "@base": "urn:nato:stanag:5636:A:1:elements:json"
          }
        }`))
	actualAssertionValue, err := jcs.Transform([]byte(assertion.Statement.Value))
	require.NoError(t, err, "Error transforming the assertion statement value")
	assert.Equal(t, expectedAssertionValue, actualAssertionValue)
}

func TestDeserializingAssertionWithStringInStatementValue(t *testing.T) {
	// the assertion has a JSON object in the statement value
	assertionVal := ` {
      "id": "bacbe31eab384df39d35a5fbe83778de",
      "type": "handling",
      "scope": "tdo",
      "appliesToState": null,
      "statement": {
        "format": "json-structured",
        "value": "this is a value"
      },
      "binding": {
        "method": "jws",
        "signature": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJDb25maWRlbnRpYWxpdHlJbmZvcm1hdGlvbiI6InsgXCJvY2xcIjogeyBcInBvbFwiOiBcIjJjY2YxMWNiLTZjOWEtNGU0OS05NzQ2LWE3ZjBhMjk1OTQ1ZFwiLCBcImNsc1wiOiBcIlNFQ1JFVFwiLCBcImNhdGxcIjogWyB7IFwidHlwZVwiOiBcIlBcIiwgXCJuYW1lXCI6IFwiUmVsZWFzYWJsZSBUb1wiLCBcInZhbHNcIjogWyBcInVzYVwiIF0gfSBdLCBcImRjclwiOiBcIjIwMjQtMTItMTdUMTM6MDA6NTJaXCIgfSwgXCJjb250ZXh0XCI6IHsgXCJAYmFzZVwiOiBcInVybjpuYXRvOnN0YW5hZzo1NjM2OkE6MTplbGVtZW50czpqc29uXCIgfSB9In0.LlOzRLKKXMAqXDNsx9Ha5915CGcAkNLuBfI7jJmx6CnfQrLXhlRHWW3_aLv5DPsKQC6vh9gDQBH19o7q7EcukvK4IabA4l0oP8ePgHORaajyj7ONjoeudv_zQ9XN7xU447S3QznzOoasuWAFoN4682Fhf99Kjl6rhDCzmZhTwQw9drP7s41nNA5SwgEhoZj-X9KkNW5GbWjA95eb8uVRRWk8dOnVje6j8mlJuOtKdhMxQ8N5n0vBYYhiss9c4XervBjWAxwAMdbRaQN0iPZtMzIkxKLYxBZDvTnYSAqzpvfGPzkSI-Ze_hUZs2hp-ADNnYUJBf_LzFmKyqHjPSFQ7A"
      }
    }`

	var assertion Assertion
	err := json.Unmarshal([]byte(assertionVal), &assertion)
	require.NoError(t, err, "Error deserializing the assertion with a JSON object in the statement value")

	assert.Equal(t, "this is a value", assertion.Statement.Value)
}

func TestAssertionSignWithCryptoSigner(t *testing.T) {
	// Generate RSA key pair - *rsa.PrivateKey implements crypto.Signer
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Explicitly use crypto.Signer interface to demonstrate hardware key support
	var signer crypto.Signer = privateKey

	assertion := Assertion{
		ID:             "test-assertion",
		Type:           BaseAssertion,
		Scope:          PayloadScope,
		AppliesToState: Unencrypted,
		Statement: Statement{
			Format: "text",
			Schema: "test",
			Value:  "test value",
		},
	}

	// Sign using crypto.Signer interface (simulates HSM/KMS usage)
	signerKey := AssertionKey{
		Alg: AssertionKeyAlgRS256,
		Key: signer,
	}

	err = assertion.Sign("testhash", "testsig", signerKey)
	require.NoError(t, err)
	assert.NotEmpty(t, assertion.Binding.Signature)
	assert.Equal(t, "jws", assertion.Binding.Method)

	// Verify using the same crypto.Signer (will use Public() from signer)
	hash, sig, err := assertion.Verify(signerKey)
	require.NoError(t, err)
	assert.Equal(t, "testhash", hash)
	assert.Equal(t, "testsig", sig)
}

// signBinding returns an assertion whose binding is a JWS over the given
// claims, signed by signer under alg, with headers in its protected header.
func signBinding(t *testing.T, alg jwa.SignatureAlgorithm, signer any, headers jws.Headers) Assertion {
	t.Helper()
	tok := jwt.New()
	require.NoError(t, tok.Set(kAssertionHash, "testhash"))
	require.NoError(t, tok.Set(kAssertionSignature, "testsig"))
	signedTok, err := jwt.Sign(tok, jwt.WithKey(alg, signer, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return Assertion{
		ID:      "test-assertion",
		Binding: Binding{Method: JWS.String(), Signature: string(signedTok)},
	}
}

// jwkHeader returns protected headers carrying the public key of k as a jwk.
func jwkHeader(t *testing.T, k *rsa.PrivateKey) jws.Headers {
	t.Helper()
	publicKey, err := jwk.FromRaw(k.Public())
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.JWKKey, publicKey))
	return headers
}

// x5cHeader returns protected headers carrying a self-signed certificate for
// k as an x5c.
func x5cHeader(t *testing.T, k *rsa.PrivateKey) jws.Headers {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "assertion signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, k.Public(), k)
	require.NoError(t, err)
	var chain cert.Chain
	require.NoError(t, chain.AddString(base64.StdEncoding.EncodeToString(der)))
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.X509CertChainKey, &chain))
	return headers
}

// TestVerifyUsesOnlyTheGivenKey checks that Verify checks the binding with
// the key it is given and that key's algorithm, whatever the JWS header holds.
func TestVerifyUsesOnlyTheGivenKey(t *testing.T) {
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	signerKey := AssertionKey{Alg: AssertionKeyAlgRS256, Key: &signer.PublicKey}
	payloadKey := AssertionKey{Alg: AssertionKeyAlgHS256, Key: []byte("payload key for the test")}

	t.Run("jwk of the given key verifies", func(t *testing.T) {
		assertion := signBinding(t, jwa.RS256, signer, jwkHeader(t, signer))
		hash, sig, err := assertion.Verify(signerKey)
		require.NoError(t, err)
		assert.Equal(t, "testhash", hash)
		assert.Equal(t, "testsig", sig)
	})

	t.Run("x5c of the given key verifies", func(t *testing.T) {
		assertion := signBinding(t, jwa.RS256, signer, x5cHeader(t, signer))
		_, _, err := assertion.Verify(signerKey)
		require.NoError(t, err)
	})

	for _, tc := range []struct {
		name    string
		headers func(*testing.T, *rsa.PrivateKey) jws.Headers
		key     AssertionKey
	}{
		{"jwk does not replace the given RSA key", jwkHeader, signerKey},
		{"x5c does not replace the given RSA key", x5cHeader, signerKey},
		{"jwk is not used with the payload key", jwkHeader, payloadKey},
		{"x5c is not used with the payload key", x5cHeader, payloadKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertion := signBinding(t, jwa.RS256, other, tc.headers(t, other))
			_, _, err := assertion.Verify(tc.key)
			require.ErrorIs(t, err, errAssertionVerifyKeyFailure)
		})
	}

	t.Run("header alg must match the key's alg", func(t *testing.T) {
		// An RS256 signature by the given key under a header naming RS512.
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS512"}`))
		claims := base64.RawURLEncoding.EncodeToString([]byte(`{"assertionHash":"testhash","assertionSig":"testsig"}`))
		digest := sha256.Sum256([]byte(header + "." + claims))
		sig, err := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, digest[:])
		require.NoError(t, err)
		assertion := Assertion{Binding: Binding{
			Method:    JWS.String(),
			Signature: header + "." + claims + "." + base64.RawURLEncoding.EncodeToString(sig),
		}}
		_, _, err = assertion.Verify(signerKey)
		require.ErrorIs(t, err, errAssertionVerifyKeyFailure)
	})

	t.Run("HS256 binding fails with an RSA key", func(t *testing.T) {
		assertion := signBinding(t, jwa.HS256, []byte("payload key for the test"), jws.NewHeaders())
		_, _, err := assertion.Verify(signerKey)
		require.ErrorIs(t, err, errAssertionVerifyKeyFailure)
		_, _, err = assertion.Verify(payloadKey)
		require.NoError(t, err)
	})
}

// The tests below capture a cross-implementation (interop) defect around the
// optional assertion field `appliesToState`.
//
// Assertion.GetHash hashes a re-serialization of the Go struct rather than the
// assertion bytes as they were received. Because Assertion.AppliesToState is
// tagged `omitempty`, a producer that writes the field as `null` or `""` has it
// silently dropped by the Go SDK before the hash is recomputed. The recomputed
// hash then differs from the hash the producer signed, and reading the TDF
// fails with "assertion hash missmatch".
//
// The same root cause affects any assertion encoding the struct cannot
// round-trip byte-for-byte (unknown vendor fields, empty/null statement fields,
// object-valued statements), but these tests are scoped to the reported
// appliesToState case.

// hashAsProducer computes the assertion hash the way a non-Go producer does:
// over the assertion JSON as written, rather than over a Go struct that has
// been unmarshaled and re-marshaled. This mirrors the steps in
// Assertion.GetHash (drop `binding`, JCS-canonicalize, SHA-256 as hex).
func hashAsProducer(t *testing.T, rawAssertion string) string {
	t.Helper()

	var obj map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(rawAssertion), &obj))
	delete(obj, "binding")

	canonical, err := json.Marshal(obj)
	require.NoError(t, err)

	transformed, err := jcs.Transform(canonical)
	require.NoError(t, err)

	return string(ocrypto.SHA256AsHex(transformed))
}

// manifestWithAssertion wraps a single assertion in the smallest manifest the
// bundled JSON schemas will otherwise accept.
func manifestWithAssertion(rawAssertion string) string {
	return `{
		"payload": {"type": "reference", "url": "0.payload", "protocol": "zip", "isEncrypted": true},
		"encryptionInformation": {
			"type": "split",
			"keyAccess": [],
			"method": {"algorithm": "AES-256-GCM", "isStreamable": true},
			"integrityInformation": {
				"rootSignature": {"alg": "HS256", "sig": "c2ln"},
				"segmentSizeDefault": 2097152,
				"segments": [],
				"encryptedSegmentSizeDefault": 2097180
			},
			"policy": "e30="
		},
		"assertions": [` + rawAssertion + `]
	}`
}

// appliesToStateEncodings enumerates the ways a producer may represent an
// assertion whose appliesToState is unset, alongside a populated control case.
var appliesToStateEncodings = []struct {
	name string
	raw  string
}{
	{
		name: "populated",
		raw:  `{"id":"a1","type":"handling","scope":"tdo","appliesToState":"unencrypted","statement":{"format":"json","schema":"urn:example","value":"v"}}`,
	},
	{
		name: "omitted",
		raw:  `{"id":"a1","type":"handling","scope":"tdo","statement":{"format":"json","schema":"urn:example","value":"v"}}`,
	},
	{
		name: "explicit null",
		raw:  `{"id":"a1","type":"handling","scope":"tdo","appliesToState":null,"statement":{"format":"json","schema":"urn:example","value":"v"}}`,
	},
	{
		name: "empty string",
		raw:  `{"id":"a1","type":"handling","scope":"tdo","appliesToState":"","statement":{"format":"json","schema":"urn:example","value":"v"}}`,
	},
}

// TestAssertionHashMatchesProducerEncoding asserts that the hash the Go SDK
// recomputes on read equals the hash the producer signed, for every legal
// encoding of an unset appliesToState.
//
// Currently fails for "explicit null" and "empty string": omitempty drops the
// field before rehashing, so the SDK hashes different bytes than were signed.
func TestAssertionHashMatchesProducerEncoding(t *testing.T) {
	for _, encoding := range appliesToStateEncodings {
		t.Run(encoding.name, func(t *testing.T) {
			var assertion Assertion
			require.NoError(t, json.Unmarshal([]byte(encoding.raw), &assertion))

			recomputed, err := assertion.GetHash()
			require.NoError(t, err)

			assert.Equal(t, hashAsProducer(t, encoding.raw), string(recomputed),
				"hash recomputed from the Go struct must match the hash signed over the received bytes")
		})
	}
}

// TestSchemaAcceptedAssertionsVerify asserts the two validation layers agree:
// any assertion the bundled schema accepts must also produce a hash that
// verifies. Today they contradict each other, and no encoding of an unset
// appliesToState satisfies both:
//
//	encoding | lax schema | strict schema | hash
//	omitted  | rejected   | rejected      | verifies
//	null     | accepted   | rejected      | fails
//	""       | accepted   | accepted      | fails
func TestSchemaAcceptedAssertionsVerify(t *testing.T) {
	for _, intensity := range []struct {
		name  string
		value SchemaValidationIntensity
	}{
		{name: "lax", value: Lax},
		{name: "strict", value: Strict},
	} {
		for _, encoding := range appliesToStateEncodings {
			t.Run(intensity.name+"/"+encoding.name, func(t *testing.T) {
				_, schemaErr := isValidManifest(manifestWithAssertion(encoding.raw), intensity.value)
				if schemaErr != nil {
					t.Skipf("rejected by the %s schema, so it never reaches hash verification: %v", intensity.name, schemaErr)
				}

				var assertion Assertion
				require.NoError(t, json.Unmarshal([]byte(encoding.raw), &assertion))

				recomputed, err := assertion.GetHash()
				require.NoError(t, err)

				assert.Equal(t, hashAsProducer(t, encoding.raw), string(recomputed),
					"an assertion accepted by the %s schema must produce a verifiable hash", intensity.name)
			})
		}
	}
}
