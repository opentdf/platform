# Documentation patterns and examples

Concrete patterns for [SKILL.md](../SKILL.md).

## 1. Separate concept/reference from procedural how-to

Prefer two linked documents when a topic covers both system behavior and a
multi-step setup task:

- **Concept / reference page** (noun-phrase headings, unnumbered): scope and
  disambiguation, architecture/trust-boundary diagram, and defaults/reference
  tables.
- **How-to guide** (imperative verb headings, numbered peer steps): unnumbered
  `Before you begin`, numbered steps (`1.`, `2.`, `3.`), nested alternatives
  (`####`) under the step they belong to, verification, and `Next steps`.

When a topic is small enough to stay on one page, keep that same boundary
between unnumbered reference sections and numbered task steps:

````markdown
# [Task or capability, for example: Platform API authorization for PEPs]

[2-3 sentences: what this controls, who needs it, and the primary anti-pattern
to avoid—such as not creating built-in sample roles in production IAM.]

[1 short paragraph disambiguating adjacent layers—for example, endpoint
authorization vs. the Authorization Service's resource decisioning.]

## Architecture and trust boundary

```mermaid
flowchart LR
    accTitle: Platform request and endpoint authorization boundary
    accDescr: The IdP issues a signed token to the client. The Platform validates the token and checks endpoint policy before forwarding the call to the target service RPC.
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
local quickstart fixtures. Use a table for flat role or setting mappings.]

| Setting or default role | Policy role / default | Behavior |
| --- | --- | --- |
| `field_name` | `default_value` | Concise effect |

## Configure [least-privilege / custom scenario]

### Before you begin

- [Prerequisite 1]
- [Prerequisite 2]

### 1. Choose the flow

[Decision table or criteria for choosing an option.]

### 2. Apply the configuration

[State which config file this merges into and whether it extends, suppresses,
or replaces built-in defaults.]

#### Option A: [First path]

```yaml
# Minimal valid snippet with placeholder secrets/URLs
```

#### Option B: [Alternative path]

```yaml
# Minimal valid snippet for the alternative path
```

### 3. Verify effective behavior

1. **Positive check:** [expected allowed call or output]
2. **Negative check:** [expected denied call proving least privilege]

## Next steps

- [Follow-up task or reference link]
````

## 2. Choose tables vs. Mermaid diagrams

Use a diagram only when spatial relationships, trust boundaries, or multi-party
message order are clearer visually than in a table or YAML block:

| Content shape | Preferred representation | Why |
| --- | --- | --- |
| Flat role or config mappings | Markdown table | Denser, easier to scan, and avoids repeating YAML or prose. |
| Linear setup instructions | Numbered headings / list | Preserves prerequisite order and nested alternatives cleanly. |
| Trust boundaries or multi-hop architecture | Mermaid `flowchart LR` with `accTitle` / `accDescr` | Separates external IdP, Platform enforcement, and target services at a glance. |
| Multi-party token or protocol flows | Mermaid `sequenceDiagram` with `accTitle` / `accDescr` | Makes clear which credential or token crosses each boundary. |

When a default vs. custom flow diagram both earn their place (for example,
comparing two routing topologies), keep node categories, direction (`LR`), and
edge verbs parallel, and include inherited fallback paths so operators see the
full effective state.

## 3. White-label naming and MDX portability rewrites

| Draft (breaks white-label or MDX import) | Rewrite (portable and white-label) | Why |
| --- | --- | --- |
| `OpenTDF validates the JWT and checks Casbin.` | `The Platform validates the JWT and checks its endpoint policy.` | Uses **Platform** instead of `OpenTDF` for the server runtime. |
| `Configure your OpenTDF client with client credentials.` | `Configure the SDK with client credentials.` | Uses **SDK** for client libraries. |
| `Rename opentdf-admin to platform-admin in the default table.` | Keep `` `opentdf-admin` `` in code font and note it is a literal built-in role string. | Never alter literal config values or role strings. |
| `See the [v2 policy](../service/internal/auth/authz/casbin/v2/policy.csv).` | Summarize the built-in `role:admin`, `role:standard`, and `role:unknown` grants inline. | `../service/...` 404s when `docs/*.md` is imported into Docusaurus. |
| `Set <issuer>/.well-known/openid-configuration for {tenant}.` | ``Set `<issuer>/.well-known/openid-configuration` for `{tenant}`.`` | Unescaped `<issuer>` and `{tenant}` break MDX compilation. |
| `> [!WARNING]` or `:::warning` in a shared `.md` guide | `> **Warning:** ...` | Standard blockquotes render cleanly in GitHub, Docusaurus, and downstream portals. |
