# Platform API authorization for PEPs

Platform API authorization controls which endpoints an authenticated caller can
invoke. A policy enforcement point (PEP) that only asks for access decisions
needs permission to call its decision endpoint. It does not need
platform administrator access. Map the roles or groups your identity provider
(IdP) already issues; do not create `opentdf-admin` or `opentdf-standard` in
your identity and access management (IAM) system.

Endpoint authorization decides whether a caller may invoke `GetDecision`; the
[Authorization Service][authz-api] decides whether the entity in that request
may perform an action on a resource. The caller and evaluated entity can be
different. For example, a backend PEP can use its own access token to call
`GetDecision` and supply the user's token as the entity input. The PEP enforces
the returned decision.

> **Note:** This guide uses Casbin v2 (`server.auth.policy.version: v2`). Casbin
> v1 is deprecated, although it remains the fallback when `version` is unset.
> For new deployments, set `server.auth.policy.version: v2`. For existing v1
> deployments, [migrate grouping (`g`) and permission (`p`) rules](../service/internal/auth/README.md#moving-from-authz-v1-to-v2-policy)
> before switching versions.

## Map token claims to endpoint permissions

```mermaid
flowchart LR
    accTitle: Platform API authorization boundary for a PEP
    accDescr: The identity provider issues an access token to the PEP. The Platform validates the token and checks the Casbin v2 endpoint policy before allowing the request to reach the Authorization Service, which returns a resource decision to the PEP.
    IdP["IdP / IAM"] -->|Issues signed access token| PEP["PEP"]
    PEP -->|Calls RPC with access token| Authn["Platform: token validation"]
    Authn -->|Verified claims| Casbin["Platform: Casbin v2 endpoint policy"]
    Casbin -->|Endpoint allowed| Authz["Authorization Service: GetDecision"]
    Authz -->|Entity decision| PEP
```

1. The IdP authenticates the user or OAuth client and issues a signed access
   token. For issuer, audience, and token validation settings, see
   [OpenID Connect configuration](./OIDC.md).
2. The Platform validates the token, then builds Casbin v2 policy subjects from
   configured claims under `server.auth.policy`: a username (`username_claim`),
   roles or groups (`groups_claim`, prefixed with `role:`), and an OAuth client
   ID (`client_id_claim`, prefixed with `client:`).
3. In Casbin, `g` rows map subjects to policy roles and `p` rows grant permissions
   to those roles. For example, `g, role:corp-platform-operators, role:admin`
   maps an existing upstream IAM group to the Platform administrator role. Use a
   group whose members should have full platform access. Assign the PEP a
   separate role with only the required endpoint permissions.

## Defaults

Casbin is the default endpoint policy engine. Set
`server.auth.policy.version: v2` to enable the Casbin v2 model (RPC paths and
resource dimensions). This setting is independent of the Authorization Service
API version.

For claim settings and their defaults, see the
[endpoint authorization configuration reference](./Configuring.md#casbin-endpoint-authorization).

The built-in Casbin v2 policy maps default role values to endpoint permissions:

| Default token role value | Policy role | Endpoint permissions |
| --- | --- | --- |
| `opentdf-admin` | `role:admin` | All protected endpoints |
| `opentdf-standard` | `role:standard` | Discovery, health, KAS (`/kas.AccessService/*`), Policy service read RPCs, and all Authorization Service RPCs |
| Any authenticated caller (fallback) | `role:unknown` | KAS `Rewrap` (`/kas.AccessService/Rewrap`) |

`opentdf-admin` and `opentdf-standard` are built-in default token role values,
not roles the Platform creates or requires in your IdP. In production, do not
create `opentdf-*` roles in your IAM system; map your existing upstream IAM
roles or groups to `role:admin`, `role:standard`, or a custom policy role in
`server.auth.policy.extension` (or replace the built-in policy with
`server.auth.policy.csv` to remove the default `opentdf-*` mappings altogether).
The [local quickstart][quickstart] provisions sample Keycloak roles and accounts
separately. There is no built-in PEP-specific role.

The fallback applies even when the token contains a mapped role. Permission to
call `Rewrap` does not guarantee key release; KAS still checks whether it can
release the key. Public discovery, health check, and KAS public-key endpoints
are handled separately.

See the exact [Casbin v2 policy][v2-policy].

## Configure a least-privilege PEP

### Before you begin

- Identify the APIs your PEP needs to call.
- Confirm your deployment sets `server.auth.policy.version: v2`. If you are
  migrating from deprecated Casbin v1 rules, review the
  [Casbin migration guidance](../service/internal/auth/README.md#moving-from-authz-v1-to-v2-policy)
  before changing the configuration.
- Identify the role or client ID claim your IdP will issue in the access token.
  For token validation and claim settings, see
  [OpenID Connect configuration](./OIDC.md#relevant-oidc-concepts-in-opentdf).

### 1. Choose the OAuth flow

Choose the OAuth flow your PEP uses:

| OAuth flow | Identity in the access token | Map to a policy role |
| --- | --- | --- |
| Client credentials | PEP service account | Service account role or client ID |
| Authorization code with PKCE | Signed-in user | User role or PEP client ID |
| Token exchange | User | Role or client ID in exchanged token |

### 2. Configure the endpoint policy

Use the section below that matches your OAuth flow.

The examples grant the Authorization Service v2 `GetDecision` RPC. Merge the
policy settings into your existing Platform configuration, keeping the issuer
and audience settings for your deployment.

Replace the example upstream IAM role values (`corp-platform-operators`,
`corp-tdf-users`, and `corp-decision-callers`) and client ID (`reports-pep`)
with the values your IdP actually issues. The `role:pep-decision` policy role
is defined by the configuration; it does not need to exist in your IdP.

#### Client credentials: map existing IAM roles

Register a confidential client for the backend PEP. Assign its service account
the existing `corp-decision-callers` role and configure the IdP to include that
role in the **access token** issued by the client credentials grant. The PEP uses
its client ID and secret at the IdP's token endpoint, then presents the access
token to the Platform. If your IdP emits the role in `groups` instead of
`realm_access.roles`, set `groups_claim: groups`.

```yaml
server:
  auth:
    policy:
      version: v2
      groups_claim: realm_access.roles
      extension: |
        g, role:corp-platform-operators, role:admin
        g, role:corp-tdf-users, role:standard
        g, role:corp-decision-callers, role:pep-decision
        p, role:pep-decision, /authorization.v2.AuthorizationService/GetDecision, *, allow
```

In Casbin v2, `extension` appends rules to the active base policy. With
`server.auth.policy.csv` unset, this example keeps the built-in `opentdf-admin`
and `opentdf-standard` mappings and the `Rewrap` grant for `role:unknown`.
The new `role:pep-decision` grants only `GetDecision`. If you supply a custom
`csv`, the extension applies to that policy instead. The built-in grants no
longer apply unless you include them in your rules.

#### Authorization code with PKCE: distinguish the user from the PEP

With Proof Key for Code Exchange (PKCE), the user signs in and the OAuth client
redeems the authorization code with a verifier. The resulting access token
represents the user. It does not inherit roles from the PEP's service account.

You can grant `GetDecision` to tokens issued to a dedicated
PEP client. For example, a user token with `sub` identifying the user and
`azp: reports-pep` produces the endpoint-policy subject `client:reports-pep`.
The rule also matches a client credentials token with that `azp` value. It matches
the OAuth client claim regardless of the grant type or the user's group membership.
Limit who can obtain tokens for that client in the IdP.

```yaml
server:
  auth:
    policy:
      version: v2
      groups_claim: realm_access.roles
      client_id_claim: azp
      extension: |
        g, role:corp-platform-operators, role:admin
        g, role:corp-tdf-users, role:standard
        g, client:reports-pep, role:pep-decision
        p, role:pep-decision, /authorization.v2.AuthorizationService/GetDecision, *, allow
```

Casbin v2 uses `role:` on IAM role subjects and `client:` on client subjects. Its
`p` rows use the full RPC path and a resource-dimensions column (`*` here).
When using the built-in policy, check for role claim values such as `admin`
or `standard`, which match the policy roles directly.

To restrict the PEP to `GetDecision` at protected endpoints, account for
permissions from all of its token claims and from the base policy. For example,
to remove the built-in `opentdf-*` mappings or the `Rewrap` grant for every
authenticated caller, replace the base policy with `server.auth.policy.csv`,
omit the `opentdf-*` and `role:unknown` rules, and grant `Rewrap` explicitly to
the callers that still need it. Retain the permissions and mappings needed by
other clients and operators.

#### Token exchange: call the Platform on behalf of a user

Use [OAuth token exchange (RFC 8693)][rfc8693] when your backend needs a new access
token for the Platform on behalf of a user, for example when the original access
token is intended for another audience. The PEP authenticates to the IdP with its
exchange client credentials and submits the original user access token as
`subject_token`. The IdP decides whether to allow the exchange and which claims,
scopes, and audience to issue. The following sequence shows which token the PEP
uses at each boundary:

```mermaid
sequenceDiagram
    accTitle: Token exchange for a backend PEP
    accDescr: The application sends a user token to the PEP. The PEP authenticates to the identity provider to exchange it, then calls GetDecision with the new token.
    participant App as User application
    participant PEP as Backend PEP
    participant IAM as IdP token endpoint
    participant Platform
    App->>PEP: Request with user access token
    PEP->>IAM: Token exchange with client authentication and subject token
    IAM-->>PEP: New access token for the Platform
    PEP->>Platform: GetDecision with the new access token
```

With the [Go SDK](../sdk/README.md), configure `sdk.WithClientCredentials` for the
exchange client and `sdk.WithTokenExchange` for the subject token and any audience
parameters your IdP requires. Together these options select the token exchange
grant. Check that the new token's `aud` includes the audience the Platform expects
and that the token contains the role claim or client ID used by your policy. For
example, if the IdP issues `azp: reports-pep` on the new token, the v2
`client:reports-pep` mapping above applies. The exchange client's service-account
roles are not automatically copied onto the new token.

Enable [Keycloak standard token exchange][keycloak-exchange] on the confidential
requester client. When another client obtained the subject token, its audience
must include the requester. Configure the requester's client scopes and audience
mappings so the exchanged token includes the Platform audience. Keycloak's optional
`audience` request parameter filters available audiences by client ID; it does
not add an audience.

### 3. Verify effective permissions

1. Inspect the actual access token claims in a test environment. Check the issuer,
   audience, configured role claim, and, for a v2 client rule, the string client
   ID claim. Avoid logging the token itself.
2. With the PEP token, verify that the decision RPC returns a decision and that
   the Platform denies an unrelated protected RPC, such as a policy write. Check
   every subject in the token for other grants, including the built-in `Rewrap`
   rule.
3. With a token lacking the mapped IAM role or client ID and any other grants for
   the same RPC, verify that the Platform denies `GetDecision` at the endpoint.
   A successful `GetDecision` call can still return `DECISION_DENY` for the
   evaluated entity.

## Next steps

- Use the [Authorization Service API reference][authz-api] to construct the
  decision request and interpret its response.

[authz-api]: ./openapi/authorization/v2/authorization.openapi.yaml
[quickstart]: ./Consuming.md#running-the-platform-locally
[v2-policy]: ../service/internal/auth/authz/casbin/v2/policy.csv
[rfc8693]: https://datatracker.ietf.org/doc/html/rfc8693
[keycloak-exchange]: https://www.keycloak.org/securing-apps/token-exchange#_standard-token-exchange
