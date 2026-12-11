# Running OpenTDF Platform with authentik

> [!WARNING]
> This quickstart guide is intended for development and testing purposes only. The OpenTDF platform team does not
> provide recommendations for production deployments.

This example runs the OpenTDF platform locally with [authentik](https://goauthentik.io/) as the external OIDC provider and `claims` mode for Entity Resolution (no Keycloak dependency). See [OpenTDF and OpenID Connect (OIDC)](../../../docs/OIDC.md) for how OpenTDF integrates with external IdPs.

## Quickstart

From the repository root:

1. **Start Background Services**

   Starts PostgreSQL for OpenTDF (`localhost:5432`) and authentik (`http://localhost:9000`). The worker automatically applies [`blueprints/opentdf-blueprint.yaml`](./blueprints/opentdf-blueprint.yaml), which mirrors the test identities from [`service/cmd/keycloak_data.yaml`](../../../service/cmd/keycloak_data.yaml) plus an allow/deny pair (`alice` / `bob`).

   ```shell
   docker compose -f examples/idp/authentik/docker-compose.yaml up -d --wait
   ```

2. **Initialize the Database (and Optional Sample Fixtures)**

   ```shell
   go run ./service migrate --config-file examples/idp/authentik/opentdf-authentik.yaml
   ```

   To load the same sample attributes and subject mappings used by the Keycloak quickstart:

   ```shell
   go run ./service provision fixtures --config-file examples/idp/authentik/opentdf-authentik.yaml
   ```

3. **Start Server**

   ```shell
   go run ./service start --config-file examples/idp/authentik/opentdf-authentik.yaml
   ```

   You can now access platform services at `http://localhost:8080/` and authentik at `http://localhost:9000/` (admin login: `akadmin` / `changeme`).

4. **Run the Smoke Test**

   ```shell
   ./examples/idp/authentik/smoke-test.sh
   ```

   Verifies OIDC discovery/JWKS, provisions a `department=finance` policy, encrypts a TDF, confirms `alice` (`department: finance`) can decrypt it, and confirms `bob` (`department: marketing`) is denied.

5. **Tear Down**

   ```shell
   docker compose -f examples/idp/authentik/docker-compose.yaml down -v
   ```

## Provisioning Custom authentik Data

To customize users, groups, or claims, edit [`blueprints/opentdf-blueprint.yaml`](./blueprints/opentdf-blueprint.yaml) (mounted into the authentik containers at `/blueprints/custom`).

- Platform settings live in [`opentdf-authentik.yaml`](./opentdf-authentik.yaml) (`services.entityresolution.mode: claims`, `server.auth.issuer`, `server.auth.audience`, `server.auth.policy.groups_claim`, `server.auth.policy.client_id_claim`).
- The blueprint provisions three OAuth2 providers sharing `issuer_mode: global` and `aud: http://localhost:8080`:
  - `opentdf` (confidential M2M client)
  - `opentdf-sdk` (confidential client configured with `jwt_federation_providers: [opentdf]` for RFC 8693 token exchange)
  - `cli-client` (public PKCE client for `otdfctl auth login --client-id cli-client`)
- `server.auth.dpop.enforce` is `false` in this example; verify DPoP support separately if your deployment enforces sender-constrained tokens.
- For full configuration options, see [Platform Configuration](../../../docs/Configuring.md).
