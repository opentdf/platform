# OpenTDF Data Security SDK

A Go implementation of the OpenTDF protocol, and access library for services
included in the Data Security Platform.

**New to the OpenTDF SDK?** See the [OpenTDF SDK Quickstart Guide](https://opentdf.io/category/sdk) for a comprehensive introduction.

Note: if you are consuming the SDK as a submodule you may need to add replace directives as follows:

```go
replace (
  github.com/opentdf/platform/service => ./opentdf/service
	github.com/opentdf/platform/lib/fixtures => ./opentdf/lib/fixtures
	github.com/opentdf/platform/protocol/go => ./opentdf/protocol/go
	github.com/opentdf/platform/lib/ocrypto => ./opentdf/lib/ocrypto
	github.com/opentdf/platform/sdk => ./opentdf/sdk
	github.com/opentdf/platform/service => ./opentdf/service
)
```

## Quick Start of the Go SDK

This example demonstrates how to create and read TDF (Trusted Data Format) files using the OpenTDF SDK.

**Prerequisites:** Follow the [OpenTDF Quickstart](https://opentdf.io/quickstart) to get a local platform running, or if you already have a hosted version, replace the values with your OpenTDF platform details.

For more code examples, see:
- [Creating TDFs](https://opentdf.io/sdks/tdf)
- [Managing policy](https://opentdf.io/sdks/policy)

```go
package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/opentdf/platform/sdk"
)

func main() {
	// Initialize SDK with platform endpoint and authentication
	// Replace these values with your actual configuration:
	platformEndpoint := "http://localhost:8080"           // Your platform URL
	clientID := "opentdf"                                 // Your OAuth client ID
	clientSecret := "secret"                              // Your OAuth client secret
	keycloakURL := "http://localhost:8888/auth/realms/opentdf" // Your Keycloak realm URL

	s, err := sdk.New(
		platformEndpoint,
		sdk.WithClientCredentials(clientID, clientSecret, []string{"email", "profile"}),
		sdk.WithPlatformConfiguration(sdk.PlatformConfiguration{
			"platform_issuer": keycloakURL,
		}),
		sdk.WithInsecurePlaintextConn(), // Only for local development with HTTP
	)
	if err != nil {
		log.Fatalf("Failed to create SDK: %v", err)
	}
	defer s.Close()

	// Create a TDF
	// This attribute is created in the quickstart guide
	dataAttribute := "https://opentdf.io/attr/department/value/finance"

	plaintext := strings.NewReader("Hello, world!")
	var ciphertext bytes.Buffer
	_, err = s.CreateTDF(
		&ciphertext,
		plaintext,
		sdk.WithDataAttributes(dataAttribute),
	)
	if err != nil {
		log.Fatalf("Failed to create TDF: %v", err)
	}

	fmt.Printf("Ciphertext is %d bytes long\n", ciphertext.Len())

	// Decrypt the TDF and write the plaintext to a file.
	// DecryptTo contacts the Key Access Service (KAS) to verify that this
	// client has been granted access to the data attributes, then decrypts
	// the TDF and writes the plaintext directly to the given writer.
	// Note: The client must have entitlements configured on the platform first.
	f, err := os.Create("output.txt")
	if err != nil {
		log.Fatalf("Failed to create output file: %v", err)
	}
	defer f.Close()

	if err := s.DecryptTo(context.Background(), f, ciphertext.Bytes()); err != nil {
		log.Fatalf("Failed to decrypt TDF: %v", err)
	}

	fmt.Println("Successfully created and decrypted TDF")
}
```

`DecryptTo` is one of three decrypt convenience helpers, each a thin wrapper
over `LoadTDF` + `Reader.WriteTo` for the common decrypt-to-plaintext case —
pick whichever shape fits. Each takes a `ctx context.Context` that governs
its KAS rewrap request.

**`DecryptBytes`** — decrypt ciphertext bytes to plaintext bytes:

Before:

```go
reader, err := s.LoadTDF(bytes.NewReader(ciphertext))
if err != nil {
    return err
}
var buf bytes.Buffer
_, err = reader.WriteTo(&buf)
plaintext := buf.Bytes()
```

After:

```go
plaintext, err := s.DecryptBytes(ctx, ciphertext)
```

**`DecryptTo`** — decrypt ciphertext bytes to any `io.Writer`:

Before:

```go
reader, err := s.LoadTDF(bytes.NewReader(ciphertext))
if err != nil {
    return err
}
_, err = reader.WriteTo(os.Stdout)
```

After:

```go
err := s.DecryptTo(ctx, os.Stdout, ciphertext)
```

**`DecryptFile`** — decrypt a TDF file to an output file:

Before (elided — open input, `LoadTDF`, create output, `WriteTo`, close both, handle errors at each step):

```text
in, err := os.Open("secret.tdf")
// ... LoadTDF, os.Create("secret.txt"), WriteTo, close both, handle errors at each step
```

After:

```go
err := s.DecryptFile(ctx, "secret.tdf", "secret.txt")
```

Call `LoadTDF` directly instead when streaming very large payloads, or when
you need to read manifest data (attributes, assertions) between load and
write.

### Configuration Values

Replace these placeholder values with your actual configuration:

| Variable | Default (Quickstart) | Description |
|----------|---------------------|-------------|
| `platformEndpoint` | `http://localhost:8080` | Your OpenTDF platform URL |
| `clientID` | `opentdf` | OAuth client ID (from quickstart) |
| `clientSecret` | `secret` | OAuth client secret (from quickstart) |
| `keycloakURL` | `http://localhost:8888/auth/realms/opentdf` | Your Keycloak realm URL |
| `dataAttribute` | `https://opentdf.io/attr/department/value/finance` | Data attribute FQN (created in quickstart) |

**Before running:**
1. Follow the [OpenTDF Quickstart](https://opentdf.io/quickstart) to start the platform
2. Create an OAuth client in Keycloak and note the credentials
3. Grant your client entitlements to the `department` attribute (see [Managing policy](https://opentdf.io/sdks/policy))

**Expected Output:**
```
Ciphertext is 1234 bytes long
Successfully created and decrypted TDF
```

The `output.txt` file will contain the decrypted plaintext: `Hello, world!`

### Authentication Options

The SDK supports multiple authentication methods:

**Client Credentials (OAuth 2.0):**
```go
sdk.WithClientCredentials("client-id", "client-secret", []string{"scope1", "scope2"})
```

**Early Token Renewal:**

Use `sdk.WithTokenExpirationBuffer(90 * time.Second)` to renew SDK-managed tokens
on the next request when less than 90 seconds remain. Defaults to 10 seconds.
Zero disables early renewal; negative values are rejected.

**TLS/mTLS Authentication:**
```go
import "crypto/tls"

// Load your client certificate and key
cert, err := tls.LoadX509KeyPair("client.crt", "client.key")
if err != nil {
	log.Fatal(err)
}

tlsConfig := &tls.Config{
	Certificates: []tls.Certificate{cert},
	MinVersion:   tls.VersionTLS12,
}
sdk.WithTLSCredentials(tlsConfig, []string{"audience1", "audience2"})
```

**Custom OAuth2 Token Source:**
```go
import "golang.org/x/oauth2"

tokenSource := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "your-token"})
sdk.WithOAuthAccessTokenSource(tokenSource)
```

**Token Exchange:**
```go
sdk.WithTokenExchange("subject-token", []string{"audience1", "audience2"})
```

## Base key

The platform may publish a base KAS public key in its well-known configuration. Retrieve it via:

```go
baseKey, err := s.GetBaseKey(ctx)
```

## Development

To test, run 

```sh
go test ./... -short -race -cover
```

## Assertion policies

The SDK verifies assertions by default using configured assertion keys, falling
back to HS256 with the payload key when no key is selected. Payload key verification
does not establish a signer's identity. These defaults and the existing
`WithDisableAssertionVerification` and `WithAssertionVerificationKeys` options
remain supported.

Use `WithAssertionPolicy` for application-specific checks. The policy receives
untrusted copies of the complete assertion set and returns a rule for each entry,
in order. It can reject missing assertions, duplicate IDs, or untrusted signers.
Each rule explicitly chooses trusted-key verification, payload-key verification,
or skipping verification. A rule's optional `Validate` callback checks assertion
contents after the selected verification completes. Any error prevents plaintext
and decrypted metadata from being returned.

See the [compiled policy example](example_assertion_policy_test.go) for a required
classification assertion, an application keyring, content validation, and explicit
handling of optional assertions. A policy can also validate a certificate chain
against application trust roots and check the signer identity before returning
its public key. The SDK does not automatically trust embedded keys or certificates,
fetch certificates, or infer identity from a successful signature check.

Call `Reader.Init(ctx)` to run the policy with your context before using assertions
from `Manifest()`. Reading also initializes the reader, using a background context.
`AssertionResults()` reports pending, unchecked, verified, or rejected assertions
and whether content validation passed. Results are diagnostic; require successful
initialization before using them. Failed initialization can invoke callbacks again
on retry. Callbacks should avoid irreversible side effects and must not recursively
initialize or read the same reader.

A policy cannot be mixed with either legacy assertion option, including explicit
`false` or empty keys. Existing callers can migrate one integration at a time;
applications that deliberately skip all assertions must select that mode explicitly
for every assertion. Skipping assertions does not skip payload integrity checks.
