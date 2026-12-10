# External OIDC Identity Provider Examples

OpenTDF Platform is **not** an identity provider. It validates signed JWT access tokens from any standard OpenID Connect (OIDC) provider that publishes `/.well-known/openid-configuration` and a JWKS endpoint, then uses verified claims for endpoint RBAC and ABAC policy evaluation.

See [OpenTDF and OpenID Connect (OIDC)](../../docs/OIDC.md) for the full architecture and deployment boundary.

## Worked examples

| IdP | Location | Entity Resolution | Notes |
| --- | --- | --- | --- |
| **Keycloak** | Root [`docker-compose.yaml`](../../docker-compose.yaml) + [`opentdf-dev.yaml`](../../opentdf-dev.yaml) | `keycloak` (or `claims`) | Default local quickstart documented in [`docs/Consuming.md`](../../docs/Consuming.md) |
| **authentik** | [`examples/idp/authentik/`](./authentik/README.md) | `claims` | Self-contained Compose stack, declarative blueprint, and encrypt/decrypt smoke test |

## Contract for bringing any OIDC provider

To integrate another OIDC provider (for example ZITADEL, Logto, Okta, Entra ID, or Dex) without Keycloak:

1. **Asymmetric JWT access tokens**: configure the provider to issue signed JWT access tokens (not opaque tokens and not HS256 shared-secret tokens) verifiable via its `jwks_uri`.
2. **Issuer & audience**: set `server.auth.issuer` to match the provider's discovery `issuer` claim exactly, and `server.auth.audience` to match the access token's `aud` claim.
3. **Claim selectors**: map `server.auth.policy.username_claim`, `groups_claim`, and `client_id_claim` to the claims your provider emits (do not assume Keycloak's `realm_access.roles`).
4. **Provider-independent Entity Resolution**: set `services.entityresolution.mode: claims` (or use an external directory/SQL/LDAP ERS) so ABAC Subject Mappings evaluate verified claims without calling the Keycloak Admin API.
5. **DPoP as a separate dimension**: start with `server.auth.dpop.enforce: false` to validate OIDC/RBAC/ABAC interop, then test DPoP separately if your IdP supports RFC 9449 sender-constrained tokens.
6. **Mirror the shared test fixtures**: provision the same core identities and attributes as [`service/cmd/keycloak_data.yaml`](../../service/cmd/keycloak_data.yaml) (`opentdf`, `opentdf-sdk`, `sample-user` with `superhero_name: [thor]` / `superhero_group: [avengers]`, groups `opentdf-admin`, `opentdf-standard`, `mygroup`) so `go run ./service provision fixtures` works identically across IdPs.
