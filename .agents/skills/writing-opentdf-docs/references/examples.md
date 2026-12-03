# Documentation patterns and examples

Concrete patterns for [SKILL.md](../SKILL.md).

## 1. Guide skeleton

Use this structure for operator and integration guides:

````markdown
# [Task or capability, for example: Platform API authorization for PEPs]

[2-3 sentences: what this controls, who needs it, and the primary anti-pattern
to avoid—such as not creating built-in sample roles in production IAM.]

[1 short paragraph disambiguating adjacent layers—for example, endpoint
authorization vs. the Authorization Service's resource decisioning.]

## Architecture and trust boundary

```mermaid
flowchart LR
    IdP["IdP / IAM"] -->|Issues signed token| Client["PEP / SDK"]
    Client -->|Calls RPC with token| Authn["Platform: token validation"]
    Authn -->|Verified claims| Policy["Platform: endpoint policy"]
    Policy -->|Allowed| Service["Target service RPC"]
```

1. **External IdP / IAM:** [what the operator configures externally]
2. **Platform configuration:** [how claims or inputs map to internal behavior]
3. **Client / PEP:** [what credentials or tokens the caller sends]

## Defaults

[Name the default mode/version. Distinguish compiled-in binary defaults from
local quickstart fixtures.]

| Setting | Default | Behavior |
| --- | --- | --- |
| `field_name` | `default_value` | Concise effect |

[Default Mermaid diagram showing built-in mappings and fallback rules.]

## Configure [least-privilege / custom scenario]

[State which config file this merges into and whether it extends, suppresses,
or replaces built-in defaults.]

```yaml
# Minimal valid snippet with placeholder secrets/URLs
```

[Paired custom Mermaid diagram using the same orientation and stage labels as
the default diagram, including any inherited fallback paths.]

## Verify effective behavior

1. **Positive check:** [expected allowed call or output]
2. **Negative check:** [expected denied call proving least privilege]
````

## 2. Paired default vs. custom Mermaid diagrams

Keep node categories, direction (`LR`), and edge verbs parallel between the
built-in view and the customized view so the diff is visually obvious:

````markdown
### Built-in mapping

```mermaid
flowchart LR
    Admin["Token role: opentdf-admin"] -->|Default mapping| AdminRole["role:admin"]
    AdminRole -->|Allows| All["All protected endpoints"]
    Standard["Token role: opentdf-standard"] -->|Default mapping| StdRole["role:standard"]
    StdRole -->|Allows| Read["Policy reads, decision RPCs, Rewrap"]
    Any["Any authenticated caller"] -->|Fallback subject| Unknown["role:unknown"]
    Unknown -->|Allows| Rewrap["KAS Rewrap"]
```

### Custom least-privilege PEP mapping

```mermaid
flowchart LR
    Ops["Token role: corp-platform-ops"] -->|Custom mapping| AdminRole["role:admin"]
    AdminRole -->|Allows| All["All protected endpoints"]
    PEP["Token role: corp-pep-callers"] -->|Custom mapping| PEPRole["role:pep-decision"]
    PEPRole -->|Allows| Decision["GetDecision"]
    Any["Any authenticated caller"] -->|Fallback subject| Unknown["role:unknown"]
    Unknown -->|Allows| Rewrap["KAS Rewrap"]
```
````

Why this works:

- Both diagrams flow left-to-right: **External token claim -> Policy role ->
  Allowed endpoints**.
- Retaining the `role:unknown` row in the custom diagram prevents operators
  from assuming a custom `extension` removes built-in fallback access.

## 3. White-label naming and MDX portability rewrites

| Draft (breaks white-label or MDX import) | Rewrite (portable and white-label) | Why |
| --- | --- | --- |
| `OpenTDF validates the JWT and checks Casbin.` | `The Platform validates the JWT and checks its endpoint policy.` | Uses **Platform** instead of `OpenTDF` for the server runtime. |
| `Configure your OpenTDF client with client credentials.` | `Configure the SDK with client credentials.` | Uses **SDK** for client libraries. |
| `Rename opentdf-admin to platform-admin in the default table.` | Keep `` `opentdf-admin` `` in code font and note it is a literal built-in role string. | Never alter literal config values or role strings. |
| `See the [v2 policy](../service/internal/auth/authz/casbin/v2/policy.csv).` | Summarize the built-in `role:admin`, `role:standard`, and `role:unknown` grants inline. | `../service/...` 404s when `docs/*.md` is imported into Docusaurus. |
| `Set <issuer>/.well-known/openid-configuration for {tenant}.` | ``Set `<issuer>/.well-known/openid-configuration` for `{tenant}`.`` | Unescaped `<issuer>` and `{tenant}` break MDX compilation. |
| `> [!WARNING]` or `:::warning` in a shared `.md` guide | `> **Warning:** ...` | Standard blockquotes render cleanly in GitHub, Docusaurus, and downstream portals. |
