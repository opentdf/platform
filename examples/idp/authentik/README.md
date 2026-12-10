# OpenTDF Platform with authentik

> [!WARNING]
> This example is for local development and integration testing only. Do not reuse the static keys, passwords, or HTTP endpoints in production.

This worked example runs OpenTDF Platform against [authentik](https://goauthentik.io/) instead of Keycloak, using the provider-independent **Claims Entity Resolution Service** (`services.entityresolution.mode: claims`). It demonstrates full end-to-end authentication, endpoint RBAC, ABAC policy evaluation, TDF encryption, authorized decryption, and unauthorized denial without any Keycloak dependency.

## What this example provisions

The declarative authentik blueprint in [`blueprints/opentdf-blueprint.yaml`](./blueprints/opentdf-blueprint.yaml) creates:

- **OAuth2/OIDC provider and application (`opentdf`)**
  - Issuer: `http://localhost:9000/application/o/opentdf/`
  - Audience (`client_id`): `opentdf`
  - Asymmetric RSA signing key (`authentik Self-signed Certificate`) so OpenTDF verifies access tokens via JWKS
- **Groups**: `opentdf-admin`, `opentdf-standard`, `mygroup` (mirrors `service/cmd/keycloak_data.yaml`)
- **Custom scope mapping (`opentdf`)** emitting `groups`, `attributes` (`superhero_name`, `superhero_group`), `clientId`, and `department` claims so both `go run ./service provision fixtures` and the smoke test work identically to Keycloak
- **Principals** (with app-password tokens for `client_credentials` M2M authentication):

| Principal | Groups | Fixture / demo claims | Expected result |
| --- | --- | --- | --- |
| `opentdf` | `opentdf-admin`, `opentdf-standard` | `clientId: opentdf`, `department: finance` | Admin service account (matches Keycloak `opentdf` client) |
| `opentdf-sdk` | `opentdf-standard` | `clientId: opentdf-sdk` | Standard service account (matches `policy_fixtures.yaml` `subject_condition_sdk_client`) |
| `sample-user` | `opentdf-admin`, `mygroup` | `attributes.superhero_name: [thor]`, `attributes.superhero_group: [avengers]` | Mirrors Keycloak `sample-user` (matches `policy_fixtures.yaml` `subject_condition_set1`) |
| `alice` | `opentdf-standard` | `department: finance` | **Allowed** to decrypt finance TDF in `smoke-test.sh` |
| `bob` | `opentdf-standard` | `department: marketing` | **Denied** decrypt of finance TDF in `smoke-test.sh` |

In authentik, per-principal `client_credentials` authentication encodes `<username>:<app_password>` in Base64 as the `client_secret` (see [authentik M2M docs](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/machine_to_machine/)).

## Prerequisites

- Docker Compose v2
- Go (matching `service/go.mod`)
- `curl`, `jq`, and `base64` (for `smoke-test.sh`)

## Quickstart

From the repository root:

1. **Start authentik and PostgreSQL**

   ```shell
   docker compose -f examples/idp/authentik/docker-compose.yaml up -d --wait
   ```

   Wait until the `authentik-worker` has applied `blueprints/opentdf-blueprint.yaml` and `http://localhost:9000/application/o/opentdf/.well-known/openid-configuration` returns `200 OK`.

2. **Run database migrations and start OpenTDF Platform**

   ```shell
   go run ./service migrate --config-file examples/idp/authentik/opentdf-authentik.yaml
   go run ./service start --config-file examples/idp/authentik/opentdf-authentik.yaml
   ```

3. **Run the end-to-end smoke test**

   In a second terminal from the repository root:

   ```shell
   ./examples/idp/authentik/smoke-test.sh
   ```

   The script will:
   - Verify OIDC discovery and JWKS from authentik and `/.well-known/opentdf-configuration` from OpenTDF
   - Fetch and display signed JWT claims for `alice` and `bob`
   - Provision namespace `demo.opentdf.io`, attribute `department=finance`, and a subject mapping (`.department IN ["finance"] -> read`)
   - Encrypt a sample payload with `https://demo.opentdf.io/attr/department/value/finance`
   - Confirm `alice` decrypts the TDF and recovers the plaintext
   - Confirm `bob` is denied decryption

4. **Tear down**

   ```shell
   docker compose -f examples/idp/authentik/docker-compose.yaml down -v
   ```

## Key configuration differences from Keycloak

In [`opentdf-authentik.yaml`](./opentdf-authentik.yaml), only standard OIDC and claims-ERS settings change:

```yaml
services:
  entityresolution:
    mode: claims

server:
  auth:
    enabled: true
    dpop:
      enforce: false
    audience: "opentdf"
    issuer: "http://localhost:9000/application/o/opentdf/"
    policy:
      username_claim: preferred_username
      groups_claim: groups
      client_id_claim: aud
      extension: |
        g, opentdf-admin, role:admin
        g, opentdf-standard, role:standard
```

- **Trailing slash on `issuer`**: authentik's per-provider OIDC issuer includes a trailing `/`.
- **Asymmetric signing key**: authentik defaults to HS256 when no signing key is selected; always configure an RSA/EC signing key so JWKS validation works.
- **Claims ERS**: using `mode: claims` avoids any Keycloak Admin API dependency and evaluates Subject Mappings directly against verified JWT claims.
- **DPoP**: this example runs with `dpop.enforce: false` (bearer tokens). Treat DPoP compatibility as a separate verification step if your deployment enforces sender-constrained tokens.
