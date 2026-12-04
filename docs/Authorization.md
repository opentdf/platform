# Platform API authorization for PEPs

Platform API authorization controls which endpoints an authenticated caller can
invoke. A policy enforcement point (PEP) that only asks for access decisions
needs permission to call its decision endpoint. It does not need
platform administrator access. Map the roles or groups your identity provider
(IdP) already issues; you do not need to create `opentdf-admin` in your identity
and access management (IAM) system.

Endpoint authorization decides whether a caller may invoke `GetDecision`; the
[Authorization Service][authz-api] decides whether the entity in that request
may perform an action on a resource. The caller and evaluated entity can be
different. For example, a backend PEP can use its own access token to call
`GetDecision` and supply the user's token as the entity input. The PEP enforces
the returned decision.

## Architecture: from token claims to permissions

```mermaid
flowchart LR
    IAM["IAM / IdP"] -->|Issues access token| PEP["PEP"]
    PEP -->|Calls API with access token| Authn["Platform validates token"]
    Authn -->|Verified claims| Casbin["Platform: Casbin endpoint policy"]
    Casbin -->|Endpoint allowed| API["Authorization Service: GetDecision"]
    API -->|Decision for the entity in the request| PEP
```

1. The IdP authenticates the user or OAuth client and issues a signed access
   token. For issuer, audience, and token validation settings, see
   [OpenID Connect configuration](./OIDC.md).
2. The Platform validates the token, then builds policy subjects from configured
   claims: a username (`username_claim`), roles or groups (`groups_claim`), and,
   with Casbin v2, an OAuth client ID (`client_id_claim`). All three settings are
   under `server.auth.policy`.
3. In Casbin, `g` rows map subjects to policy roles and `p` rows grant permissions
   to those roles. For example, `g, corp-platform-operators, role:admin` maps an
   existing IAM group to the Platform administrator role in Casbin v1. Use a group
   whose members should have full platform access. Assign the PEP a separate role
   with only the required endpoint permissions.

## Defaults

The default endpoint policy engine is Casbin, with
`server.auth.policy.version: v1`. This setting is independent of the Authorization
Service API version: Casbin v1 can authorize calls to the v2 `GetDecision` endpoint.

| Setting under `server.auth.policy` | Default | Used for |
| --- | --- | --- |
| `groups_claim` | `realm_access.roles` | IdP roles or groups |
| `username_claim` | `preferred_username` | Username in the access token |
| `client_id_claim` | `azp` | Client ID (endpoint matching in v2 only) |

The built-in Casbin v1 policy maps IAM role claims to policy roles. The role
names in the diagram are the values the policy recognizes; it does not create
roles in your IdP. The [local quickstart][quickstart] provisions sample Keycloak
roles and accounts separately.

```mermaid
flowchart LR
    Admin["Token role: opentdf-admin"] -->|Default mapping| AdminRole["role:admin"]
    AdminRole -->|Allows| All["All protected endpoints"]
    Standard["Token role: opentdf-standard"] -->|Default mapping| StandardRole["role:standard"]
    StandardRole -->|Allows| Read["Policy reads, decision RPCs, and Rewrap"]
    Authenticated["Any authenticated caller"] -->|Built-in fallback subject| Fallback["role:unknown"]
    Fallback -->|Allows| Rewrap["KAS Rewrap"]
```

- `role:admin` grants full endpoint access.
- `role:standard` grants policy and KAS registry reads, KAS `Rewrap`, and the
  decision RPCs named in the policy. There is no built-in PEP-specific role.
- `role:unknown` is available to every authenticated caller, even if the token
  contains a mapped role. The built-in rule allows calls to KAS `Rewrap`; KAS
  still checks whether it can release the key. Public discovery, health check,
  and KAS public-key endpoints are handled separately.

See the exact [Casbin v1 policy][v1-policy] and [Casbin v2 policy][v2-policy].
The v2 built-in policy keeps the same default IAM role names and grants
`role:standard` access to more RPCs, including all Authorization Service RPCs in
both API versions.

## Configure a least-privilege PEP

Choose the APIs your PEP calls and the access token it sends to the Platform:

| OAuth flow | Identity in the access token | Map to a policy role |
| --- | --- | --- |
| Client credentials | PEP service account | Service account role or client ID |
| Authorization code with PKCE | Signed-in user | User role or PEP client ID |
| Token exchange | User | Role or client ID in exchanged token |

Matching a client ID as an endpoint-policy subject requires Casbin v2.

The examples grant the Authorization Service v2 `GetDecision` RPC. Merge the
policy settings into your existing Platform configuration, keeping the issuer
and audience settings for your deployment. Use the example that matches your
Casbin version.

### Client credentials: map existing IAM roles with Casbin v1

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
      version: v1
      groups_claim: realm_access.roles
      extension: |
        g, corp-platform-operators, role:admin
        g, corp-decision-callers, role:pep-decision
        p, role:pep-decision, authorization.v2.AuthorizationService/GetDecision, read, allow
```

```mermaid
flowchart LR
    Ops["Token role: corp-platform-operators"] -->|Custom mapping| AdminRole["role:admin"]
    AdminRole -->|Allows| All["All protected endpoints"]
    PEP["Token role: corp-decision-callers"] -->|Custom mapping| PEPRole["role:pep-decision"]
    PEPRole -->|Allows| Decision["GetDecision"]
    Authenticated["Any authenticated caller"] -->|Built-in fallback subject| Fallback["role:unknown"]
    Fallback -->|Allows| Rewrap["KAS Rewrap"]
```

In v1, a nonempty `extension` appends rules to the base policy and suppresses the
automatic `opentdf-admin` and `opentdf-standard` mappings. Include any other
mappings you still need. The example adds only `GetDecision` for
`role:pep-decision`; it still retains base permissions such as `Rewrap` through
`role:unknown`.

### Authorization code with PKCE: distinguish the user from the PEP

With Proof Key for Code Exchange (PKCE), the user signs in and the OAuth client
redeems the authorization code with a verifier. The resulting access token
represents the user. It does not inherit roles from the PEP's service account.
With Casbin v1, map a role or group that the IdP includes in the user's token.
That mapping applies wherever the Platform accepts a token with the same role
or group.

With Casbin v2, you can instead grant `GetDecision` to tokens issued to a dedicated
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
      client_id_claim: azp
      extension: |
        g, role:corp-platform-operators, role:admin
        g, client:reports-pep, role:pep-decision
        p, role:pep-decision, /authorization.v2.AuthorizationService/GetDecision, *, allow
```

Casbin v2 uses `role:` on IAM role subjects and `client:` on client subjects. Its
`p` rows use the full RPC path and a resource-dimensions column (`*` here). Its
`extension` keeps the built-in mappings. Check for role claim values such as
`admin` or `standard`, which also match the built-in policy roles directly.

To restrict the PEP to `GetDecision` at protected endpoints, account for
permissions from all of its token claims and from the base policy. For example,
to remove the built-in `Rewrap` grant for every authenticated caller, replace the
base policy with `server.auth.policy.csv`, omit the `role:unknown` rule, and grant
`Rewrap` explicitly to the callers that still need it. Retain the permissions and
mappings needed by other clients and operators. In v1, the automatic IAM name
mappings still apply when both `extension` and the deprecated `map` are unset.

### Token exchange: call the Platform on behalf of a user

Use [OAuth token exchange (RFC 8693)][rfc8693] when your backend needs a new access
token for the Platform on behalf of a user, for example when the original access
token is intended for another audience. The PEP authenticates to the IdP with its
exchange client credentials and submits the original user access token as
`subject_token`. The IdP decides whether to allow the exchange and which claims,
scopes, and audience to issue. The PEP then calls the Platform with the **new**
access token. The Platform validates that token and checks its claims against
the endpoint policy.

```mermaid
sequenceDiagram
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

### Verify effective permissions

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

[authz-api]: ./openapi/authorization/v2/authorization.openapi.yaml
[quickstart]: ./Consuming.md#running-the-platform-locally
[v1-policy]: ../service/internal/auth/authz/casbin/v1/casbin_policy.csv
[v2-policy]: ../service/internal/auth/authz/casbin/v2/policy.csv
[rfc8693]: https://datatracker.ietf.org/doc/html/rfc8693
[keycloak-exchange]: https://www.keycloak.org/securing-apps/token-exchange#_standard-token-exchange
