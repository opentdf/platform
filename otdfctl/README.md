# otdfctl: cli to manage OpenTDF Platform

This command line interface is used to manage OpenTDF Platform.

The main goals are to:

- simplify setup
- facilitate migration
- aid in configuration management

## TODO list

- [ ] Add support for json input as piped input
- [ ] Add help level handler for each command
- [ ] Add support for `--verbose` persistent flag
- [ ] Helper functions to support common tasks like pretty printing and json output

## Usage

The CLI is configured via profiles. Use `otdfctl profile create <name> <endpoint>` (and optionally `--set-default`) to define how the CLI should connect to your platform instance.

On Linux, persistent profiles require an available, unlocked Secret Service keyring in the current D-Bus session. Profiles are encrypted files; their encryption keys remain in the keyring. On headless systems without a keyring, skip profile creation and `auth client-credentials`; pass `--host` with `--with-client-creds` or `--with-client-creds-file` to each platform command instead.

Load up the platform (see its [README](https://github.com/opentdf/platform?tab=readme-ov-file#run) for instructions).

## Interactive policy console (TUI)

`otdfctl` provides an interactive terminal console for browsing Platform policy
and key inventory, reviewing audit findings, applying confirmed updates and key
rotations, and testing Authorization V2 decisions.

### Start and authenticate

Launch with `otdfctl tui`, `otdfctl policy tui`, or `otdfctl interactive`
(alias `otdfctl i`), taking no positional arguments:

- **Saved profiles:** Auto-connects once to `--profile <name>` or the default
  profile; otherwise opens the profile picker (`Enter` uses saved credentials;
  `b` starts browser OAuth 2.0 PKCE login, default public client `cli-client`).
- **Flag sessions:** Passing `--host`, `--tls-no-verify`, or a credential flag
  (`--with-access-token`, `--with-client-creds`, or `--with-client-creds-file`)
  skips saved profiles. Supply a host and exactly one nonempty credential
  flag. Restart without these flags to use browser login.
- **Transport and refresh:** Browser PKCE login enforces HTTPS on discovered
  OIDC endpoints (unless the profile is loopback or skips TLS verification),
  rejects token-exchange redirects, and pins the verified token endpoint for
  refreshes. Credential writes serialize in-process and check for profile
  changes before saving (best-effort across processes). Press `p` or `Ctrl+P`
  to switch profiles (blocked while a write applies).

### Views and navigation

Uses a two-pane layout (55% active view, 45% **Overview**) at 90 columns or
wider, or a single focused pane below 90 columns.

- **`[1]` Policy:** **Policy Tree** (namespace → attribute → value hierarchy).
- **`[2]` Keys:** **KAS & Keys** lists each Key Access Server (KAS) and its
  keys (including rotated, unmapped, and global base keys). **Providers** shows
  the manager and linked keys with `Configuration: [redacted]`.
- **`[3]` Mappings:** **Subject Mappings** pairs values and actions with
  conditions. **Conditions** shows a rule, first using value, extra-mapping
  count, and short IDs when rows match. **Actions** classifies `create`,
  `read`, `update`, and `delete` as standard and other names as custom.
- **`[4]` Access Test:** Press `Enter` (or `t` from any view) to test an
  Authorization V2 decision.
- **`[5]` Audit:** Read-only finding list. Select a finding for its explanation
  and suggested fix; press `Enter` to open the affected resource in its native
  view and `Backspace` to return.

Press `Tab` to focus **Overview**, then `↑`/`↓` and `Enter` to follow links
(for example, namespace → attribute → value → assigned keys, or condition /
action **Used By** → subject mapping). **Who Has Access** shows configured
inventory mappings (`ALLOW` / `WHEN`), not an authorization decision. The
footer and help guide (`?`) surface contextual shortcuts for the selected row.

| Keys | Action |
| --- | --- |
| `1`–`5` | Switch top-level views in browse mode |
| `[`/`]` | Cycle subtabs in **Keys** and **Mappings**; switch top-level views elsewhere |
| `{`/`}` | Cycle subtabs in **Keys** and **Mappings** |
| `←`/`→` | In list focus, collapse (`←`) or expand (`→`) a branch first, then cycle subtabs in **Keys** and **Mappings**; match `h`/`l` elsewhere |
| `↑`/`↓`, `k`/`j`, `PgUp`/`PgDn` | Move selection or scroll (`k` moves up) |
| `Tab`/`Shift+Tab`, `Ctrl+U`/`Ctrl+D` | Toggle focus between list and **Overview** / scroll **Overview** or forms |
| `Enter` | Toggle branch, open affected resource in **Audit**, open **Access Test**, focus **Overview**, or follow selected link |
| `l` | Expand branch or move to first child, focus **Overview**, or follow selected link |
| `h`, `Backspace`, `Esc` | Return to list (`h`, `Esc`), collapse or move to parent (`h`), go back (including returning to **Audit**), or cancel modal/search |
| `y`, `Y` | Copy full ID (`y`) or full FQN / KAS URI (`Y`, falling back to full ID) |
| `m` | Toggle mouse click-to-copy on/off (turn off for native terminal text selection) |
| `/`, `R`, `?`, `p`/`Ctrl+P`, `q` | Filter view, refresh, help, switch profiles, quit (`Ctrl+C` also quits) |
| `n`/`c`, `e`/`u`, `a`/`d`, `D`, `r`, `t` | Create chooser, edit, assign/remove key, delete mapping or unused condition set, rotate active key, open **Access Test** |

### Clipboard and mouse controls

- **Keyboard copy:** **Overview** shortens UUIDs for display. Press `y` to copy
  the selected item's full ID, or `Y` to copy its full FQN or KAS URI (falling
  back to full ID when neither exists).
- **Click-to-copy and mouse toggle:** Left-click an `ID`, `FQN`, `URI`, or
  `KAS URI` row in **Overview** to copy its full value and show a toast
  confirmation. Press `m` to disable mouse capture when you want native
  terminal text selection, and `m` again to re-enable clicks.
- **Local vs. SSH clipboard:** Local sessions write to the native OS clipboard.
  SSH sessions (`SSH_TTY`, `SSH_CONNECTION`, or `SSH_CLIENT` set) send an
  OSC 52 escape sequence to stdout instead, which requires a TTY and a terminal
  or multiplexer that allows OSC 52 clipboard writes.

### Creation, edits, and key rotation

Press `n` or `c` to open a scoped creation chooser showing only types valid for
the current view and selection (unavailable items are omitted when inventory
prerequisites are missing; `Esc` returns from a form to the chooser, and a
second `Esc` restores your exact view, subtab, and row):

| View and selection | `n` / `c` choices (first item defaults) |
| --- | --- |
| **Policy** — namespace | Attribute, Namespace |
| **Policy** — attribute | Value, Attribute, Namespace |
| **Policy** — value | Subject Mapping, Value, Attribute |
| **Keys → KAS & Keys** | KAS, Key (when a KAS or key is selected), Key → Policy Mapping |
| **Keys → Providers** | Provider Config |
| **Mappings** (any subtab) | Current subtab type first, plus the other two of Subject Mapping, Condition Set, Action |

Use your terminal’s Paste command for form input. The console disables
`Ctrl+V` clipboard reads so pasted secrets cannot arrive in another field.

- **Policy resources:** Create namespaces, attributes, values, single-condition
  sets (`IN`, `NOT_IN`, `IN_CONTAINS`), custom actions (namespace-scoped or
  global; rejects standard `create`, `read`, `update`, `delete`), and scoped
  subject mappings (condition sets, actions, and values must match the mapping
  namespace; global mappings accept any value). Edit (`e`/`u`) merges metadata
  labels (`EXTEND`), replaces a condition set, or updates mapping conditions or
  actions.
- **KAS registration and provider configs:** **KAS** registration takes an
  HTTP(S) URI (no credentials, query, or fragment), an optional name, and an
  optional single label (`key` and `value`). **Provider Config** creation takes
  a name, manager, and a JSON object entered in a masked input (not a file
  path); the confirmation preview and **Overview** show
  `Configuration: [redacted]`.
- **Key creation and mapping:** Select a KAS or key under **KAS & Keys** to
  create a key; when multiple KAS entries exist, a KAS picker selects the
  destination KAS (existing keys cannot be reparented to another KAS). Map an
  active key to an unlinked namespace, attribute, or value via the separate
  **Key → Policy Mapping** create option or `a`/`d` in **Policy**.
- **Key modes and rotation:** Key creation and rotation support explicit
  `remote` (inventory provider and wrapping key ID) and `public_key` modes only
  (global base-key rotation requires `remote`; local and provider-root modes
  are unsupported) and require a single-line base64 `PUBLIC KEY` PEM matching
  the selected algorithm (never private key material). Type the new `KID` to
  create or the current `KID` to rotate. Rotation rechecks key status, global
  base-key status, and mapping impact before `RotateKasKey` (not atomic with
  concurrent writers).
- **Review gate and deletion:** Every write previews changes and defaults to
  **Cancel**. Multi-page previews require `Space` to acknowledge each page
  before confirming (resizing restarts review). Press `D` on a subject mapping
  or unused condition set and type its exact ID to delete; condition-set
  deletion rechecks static and dynamic references first, though concurrent
  changes after that check can still be affected.

### Access Test and Audit

- **Access Test (`[4]` or `t`):** Evaluates a **username** (no `@`) or
  **email** (`@`) as a single-subject chain, an action name, and validated
  comma-separated value FQNs, with no fulfillable obligations. It does not
  accept tokens or arbitrary claims. In the form, press `Ctrl+F` to open a
  searchable picker of loaded full value FQNs: type to filter, use `↑`/`↓` and
  `Enter` to add a value (repeat to add multiple), or press `Esc` to cancel;
  manual comma-separated entry remains supported. Results display a `✓ ALLOW`
  or `✗ DENY` banner only on explicit verdicts
  (`DECISION_PERMIT`/`DECISION_DENY`), followed by a request summary,
  **Required obligations** (sorted or `(none returned)`), **Entitlements**
  (per entity, value FQNs and scoped actions, `(none returned)`, or
  `(unavailable)` if `GetEntitlements` fails without hiding the decision or
  context), and **Related mappings** (inventory links only, not a decision
  explanation; notes `(inventory incomplete)` when snapshot warnings exist).
- **Audit (`[5]`):** Groups values without direct subject mappings, condition
  sets unused by subject or dynamic value mappings, and active non-base keys
  without direct policy mappings (unmapped keys may still be needed for
  existing data; rotated and global base keys are excluded). Press `Enter` on a
  finding to jump to the affected resource and `Backspace` to return.
  Incomplete reads, pagination errors, or invalid IDs suppress audits and
  disable writes until a clean refresh (`R`).

### Limitations

- Other deletions, deactivation, reactivation, `unsafe` commands, additional
  domains (obligations, resource/dynamic mappings, registered resources, KAS
  grants), and multi-condition editing are outside this console. See
  `otdfctl policy --help` for CLI alternatives. The registry API does not
  support moving an existing key to another KAS.
- Server-returned text is stripped of terminal escapes (ASCII-quoted in
  decision output), provider configs are redacted, raw errors map to fixed
  guidance (use CLI `--log-level debug` for details), and browser login
  requires a local desktop browser (`open`, `xdg-open`, or `rundll32`).

## Development

### CLI

The CLI is built using [cobra](https://cobra.dev/).

The primary function is to support CRUD operations using commands as arguments and flags as the values.

The output format (currently `styled` or `json`) is stored with each profile (via `otdfctl profile create --output-format <styled|json>` or `otdfctl profile set-output-format <profile> <styled|json>`) and can still be overridden per command with the `--json` flag.

#### To add a command

1. Capture the flag value and validate the values
   1. Alt support JSON input as piped input
2. Run the handler which is located in `pkg/handlers` and pass the values as arguments
3. Handle any errors and return the result in a lite TUI format

### TUI

The interactive policy console lives under `tui/` (built with
[Bubble Tea](https://github.com/charmbracelet/bubbletea) and
[Huh](https://github.com/charmbracelet/huh)), with inventory loading in
`tui/data`, confirmed mutations and key rotation in `tui/manage`, Authorization
V2 evaluation in `tui/decision`, and CLI/session wiring in `cmd/consolecmd` and
`cmd/common/tui_connector.go`. See
[Interactive policy console (TUI)](#interactive-policy-console-tui) for usage
and safety behavior.

## Documentation

Documentation drives the CLI in this project. This can be found in `/docs/man` and is used in the
CLI via the `man.Docs.GetDoc()` function.

## Testing

The CLI is equipped with a test mode that can be enabled by building the CLI with `config.TestMode = true`.
For convenience, the CLI can be built with `make build-test`.

**Test Mode features**:

- Use the in-memory keyring provider for user profiles
- Enable provisioning profiles for testing via `OTDFCTL_TEST_PROFILE` environment variable

### BATS

> [!NOTE]
> Bat Automated Test System (bats) is a TAP-compliant testing framework for Bash. It provides a simple way to verify that the UNIX programs you write behave as expected.

BATS is used to test the CLI from an end-to-end perspective. To run the tests you will need to ensure the following
prerequisites are met:

- bats is installed on your system
  - Follow bats-core advice [here](https://github.com/bats-core/homebrew-bats-core?tab=readme-ov-file#homebrew-bats-core)
- The platform is running and provisioned with basic keycloak clients/users
  - See the [platform README](https://github.com/opentdf/platform) for instructions

To run the tests you can either run `make test-bats` or execute specific test suites with `bats e2e/<test>.bats`.

#### Terminal Size

Some tests for output rendered in the terminal will vary in behavior depending on terminal size.

Terminal size when testing:

1. set to standard defaults if running `make test-bats`
2. can be set manually by mouse in terminal where tests are triggered
3. can be set by argument `./e2e/resize_terminal.sh < rows height > < columns width >`
4. can be set by environment variable, i.e. `export TEST_TERMINAL_WIDTH="200"` (200 is columns width)

#### TestRail Integration (Optional)

This project supports optional integration with TestRail for uploading BATS test results.

##### 1. Prerequisites

- TestRail account with API access enabled
- `jq`, `curl` installed

##### 2. Setup

1. Copy and configure TestRail connection: 
`cp testrail.config.example.json testrail.config.json`

  Edit `testrail.config.json` with:
  - `url`: Your TestRail instance URL
  - `projectId`: Your TestRail project ID 
  - `tapFile`: Path to BATS TAP results file 

2. Copy and configure test mapping:
  `cp testname-to-testrail-id.example.json testname-to-testrail-id.json`

Fill in the mapping between test names (exactly as they appear in TAP output) and your TestRail case IDs.
Can be flat JSON:
```json
{
  "test_name_1": "C12345",
  "test_name_2": "C67890"
}
```
Or nested for better organization:
```json
{
  "group_1": {
    "test_name_1": "C12345",
    "test_name_2": "C67890"
  },
  "group_2": {
    "test_name_3": "C54321"
  }
}
```

3. Set TestRail credentials via environment variables
```bash
   export TESTRAIL_USER=you@example.com
   export TESTRAIL_PASS=your_api_key
```

##### 3. Run Tests and Upload Results

1. Run BATS with TAP report output (e2e folder): `bats --tap bats-tests/ > e2e/bats-results.tap`
Alternatively, get the TAP test report from the CI pipeline artifacts.
2. Upload results to TestRail:
`TESTRAIL_CLI_RUN_NAME=*optional-testrail-run-name* ./testrail-integration/upload-bats-test-results-to-testrail.sh`


