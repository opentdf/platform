---
name: writing-opentdf-docs
description: Write, update, or review user-facing Platform and SDK guides, configuration examples, and Mermaid diagrams. Use when authoring or auditing docs in docs/ or READMEs to enforce task-first structure, trust boundaries, white-label component naming, paired Mermaid diagrams, and MDX/Docusaurus import portability.
---

# Writing user-facing docs

Start with the reader's task and verify every claim, default, and example
against the code, protobuf/OpenAPI definitions, and tests for the version being
documented. Read [references/examples.md](references/examples.md) when drafting
a new guide or reviewing rewrites.

## 1. Structure a guide around boundaries and misconceptions

Use this order for conceptual and configuration guides. Keep narrow reference
tables or short how-tos in their surrounding format.

1. **Define scope, disambiguation, and anti-patterns.**
   - State what the feature controls and who configures it in the opening
     paragraph.
   - Disambiguate similarly named layers in one sentence (for example, API
     endpoint authorization vs. the Authorization Service's resource decisions).
   - Call out the primary operator misconception up front (for example, *"Do
     not create quickstart roles in production IAM; map existing IAM roles
     instead"* or *"Do not grant admin access when a caller only needs one
     RPC"*).
2. **Show the architecture and ownership boundary.**
   - Separate what lives in external infrastructure (such as an IdP or KMS),
     what lives in Platform configuration, and what runs in client, SDK, or PEP
     code.
   - When configuration maps external inputs to internal behavior, trace the
     input, mapping rule, and effective permission or outcome.
3. **Separate binary defaults from quickstart fixtures.**
   - Name the default engine or version (for example, `version: v1`).
   - Distinguish defaults compiled into the binary from sample data seeded by
     `docker compose` or provisioning scripts.
4. **Show minimal task-scoped configuration.**
   - Show the smallest working configuration for the task and state which file
     or root key it merges into.
   - State **additive vs. replacement** behavior explicitly: whether setting a
     field appends to built-in rules, suppresses default mappings, or replaces
     the base policy wholesale.
   - Use obvious placeholders for secrets and environment-specific URLs.
5. **Show positive and negative verification.**
   - Give concrete checks proving both that the intended operation succeeds and,
     for security or access controls, that an out-of-scope operation is denied.

## 2. Keep prose white-label and portable across doc sites

Guides in `docs/` are imported into downstream documentation sites (including
Docusaurus MDX sites via `docusaurus-plugin-remote-content` and commercial
platform docs). Avoid generic `OpenTDF` branding in prose and diagrams.

| Referent | Use in prose, headings, and diagrams | Avoid |
| --- | --- | --- |
| Running server suite | **the Platform** | *OpenTDF*, *OpenTDF server* |
| Specific service | **Key Access Server (KAS)**, **Authorization Service**, **Entity Resolution Service (ERS)**, **Policy Service** | *OpenTDF KAS*, *OpenTDF authz* |
| Client libraries | **the SDK**, **Go SDK**, **Java SDK**, **Web SDK** | *OpenTDF client*, *OpenTDF SDK* |
| Command-line tool | **the CLI (`otdfctl`)** or **`otdfctl`** | *the OpenTDF CLI* |
| Payload format | **TDF** (or **NanoTDF**) | *OpenTDF file* |
| Open-source project or spec | **OpenTDF** (only when naming the OSS org or specification itself) | Using *OpenTDF* for runtime components |

Never rename literal identifiers: preserve exact config keys, environment
variables (`OPENTDF_*`), discovery paths (`/.well-known/opentdf-configuration`),
built-in role strings (`opentdf-admin`, `opentdf-standard`), filenames
(`opentdf.yaml`), CLI flags, and Go/protobuf package paths.

## 3. Keep Markdown safe for remote MDX import

Downstream sites fetch individual files from `docs/` without copying `service/`,
`sdk/`, or `docs/openapi/`, and compile `.md` files with an MDX parser.

- **No relative links outside imported `docs/` pages.** Do not link to
  `../service/...`, `../sdk/...`, or `./openapi/...`; those paths 404 after
  import. Do not replace them with `https://github.com/opentdf/...` links in
  white-label guides. Inline a concise summary table or rule excerpt instead.
- **Check sibling `docs/*.md` links.** Before adding `./OtherGuide.md` to an
  imported file (such as `docs/Configuring.md`), confirm the target file is also
  imported at that relative path or keep the section self-contained.
- **Escape MDX-sensitive characters.** Always wrap `<placeholders>`,
  `{variables}`, generic types, and URL templates in backticks so MDX never
  parses them as JSX tags or expressions.
- **Use portable callouts.** Use standard Markdown blockquotes (`> **Note:**` or
  `> **Warning:**`) rather than GitHub-only `> [!NOTE]` alerts or
  Docusaurus-only `:::note` admonitions unless the target file is strictly `.mdx`.

## 4. Draw paired, self-consistent Mermaid diagrams

- Use `flowchart LR` (or `TB`) for architecture, trust boundaries, and mapping
  rules; use `sequenceDiagram` for ordered multi-party protocol flows (such as
  OIDC or token exchange).
- Match node names to the exact component terms used in prose (**Platform**,
  **Authorization Service**, **PEP**, **IdP**), and label every edge with the
  artifact, action, or mapping rule.
- When showing how custom configuration changes default behavior, pair a
  **default** diagram with a **custom** diagram using the same orientation, node
  shapes, and stage order. Include any inherited fallback rules in the custom
  diagram (or call them out immediately below) so operators see the full
  effective state.
- Summarize the diagram's takeaway in adjacent text so readers do not rely on
  visual layout alone.

## 5. Verify before handoff

Run these checks before marking documentation work complete:

1. **Code & behavior accuracy:** Verify defaults, claim paths, RPC names, and
   example configs against code or unit tests. If `sdk/README.md` Go blocks
   changed, run `cd sdk && go test -run TestREADMECodeBlocks`.
2. **Prose wrapping & lint:** Wrap prose and list items at 80 columns (`MD013`
   with `code_blocks: false`) and run `markdownlint-cli2` when available.
3. **MDX & link portability:** Check that no `<...>` or `{...}` appears outside
   backticks or fenced blocks, and verify that links obey Section 3.
4. **Terminology scan:** Search the file for case-insensitive `opentdf` and
   confirm every match is a literal identifier or an intentional reference to
   the open-source project/specification.
5. **Disclosure:** State which examples and tests ran, and note if Mermaid
   visual rendering was not checked in a browser.
