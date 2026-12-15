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

### Navigation, views, and audits

Uses a two-pane layout (55% active view, 45% **Overview**) on terminals 90
columns wide or wider, or a compact single-pane view showing only the focused
pane below 90 columns. Top-bar navigation uses `1`–`5` to switch top-level
views in browse mode. `[`/`]` cycles subtabs in views that have them (**Keys** and
**Mappings**) and cycles top-level views elsewhere; `{`/`}` also cycles
subtabs. When the list is focused in **Keys** or **Mappings**, `←`/`→` cycle
subtabs unless collapsing an open KAS branch (`←`) or expanding a collapsed KAS
branch (`→`), while `h`/`l` keep tree and **Overview** navigation as before:

- **`[1]` Policy:** **Policy Tree** (default namespace → attribute → value
  hierarchy).
- **`[2]` Keys:** Expand a KAS to see its keys, including rotated, unmapped,
  and global base keys. **Providers** shows the manager and linked keys, never
  the provider configuration.
- **`[3]` Mappings:** **Subject Mappings** pairs values and actions with their
  conditions. **Conditions** shows a rule and the first value that uses it.
  A count indicates additional mappings. Short IDs distinguish otherwise
  identical rows. **Actions** classifies the four built-in names (`create`,
  `read`, `update`, `delete`) as standard and other names as custom.
- **`[4]` Access Test:** Press `Enter` to test a subject, action, and value
  FQNs. You can also open the form with `t` while browsing.
- **`[5]` Audit:** Select a finding for an explanation and suggested next step.

Press `Tab` to focus **Overview**, then `↑`/`↓` and `Enter` to follow a link.
From a namespace, follow its attributes to values and their assigned keys.
From a condition or action, follow **Used By** to a subject mapping. The
inspector shortens resource IDs. Press `y` for the full ID or `Y` for the
full FQN to copy it to the system clipboard when available.

**Who Has Access** shows configured actions (`ALLOW`) and conditions (`WHEN`).
These mappings describe inventory, not an authorization decision. Use
**Access Test** to ask the Authorization Service for a decision.

Press `n` or `c` to open a contextual creation chooser listing only resource
types valid for the current view and selection; key creation is available only
when a KAS is selected. Creation and edit dialogs open as centered forms. From
a creation form, `Esc` returns to the chooser, and a second `Esc` returns to
your exact view, subtab, and selected row. The footer and help guide (`?`)
surface contextual shortcuts for the selected item.

| Keys | Action |
| --- | --- |
| `1`–`5` | Switch top-level views in browse mode |
| `[`/`]` | Cycle subtabs in **Keys** and **Mappings**; switch top-level views elsewhere |
| `{`/`}` | Cycle subtabs in **Keys** and **Mappings** |
| `←`/`→` | In list focus, cycle subtabs in **Keys** and **Mappings** unless collapsing (`←`) or expanding (`→`) a KAS branch; match `h`/`l` elsewhere |
| `↑`/`↓`, `k`/`j`, `PgUp`/`PgDn` | Move selection or scroll (`k` moves up) |
| `Tab`/`Shift+Tab`, `Ctrl+U`/`Ctrl+D` | Toggle focus between list and **Overview** / scroll **Overview** or forms |
| `Enter` | Toggle a branch, open **Access Tester**, focus **Overview**, or follow a selected link |
| `l` | Expand a branch or move to its first child, focus **Overview**, or follow a selected link |
| `h`, `Backspace`, `Esc` | Return to list (`h`, `Esc`), collapse or move to parent (`h`), go back, or cancel form, chooser, or search |
| `y`, `Y` | Copy full ID (`y`) or full FQN (`Y`) to the system clipboard when available |
| `/`, `R`, `?`, `p`/`Ctrl+P`, `q` | Filter view, refresh, help, switch profiles, quit (`Ctrl+C` also quits) |
| `D` | Delete a subject mapping or an unused condition set |
| `n`/`c`, `e`/`u`, `a`/`d`, `r`, `t` | Open create chooser, edit, assign/remove key (`a`/`d`), rotate active key, open **Access Tester** |

**Audit** groups values without direct subject mappings, condition sets unused
by subject or dynamic value mappings, and active keys without direct policy
mappings. A key without mappings may still be needed for existing data. Audit
excludes rotated keys and the global base key. Incomplete reads, pagination
errors, or invalid IDs suppress audits and disable writes until a clean
refresh (`R`).

### Mutations, key rotation, and decision semantics

- **Policy writes:** Create namespaces, attributes, values, single-condition
  sets (`IN`, `NOT_IN`, `IN_CONTAINS`), mappings, and KAS keys (select a KAS
  first); merge metadata labels (`EXTEND`), replace condition sets, or update
  mapping conditions/actions; assign/remove keys. Scoped mappings are enforced
  (condition sets, actions, and values match the mapping namespace; global
  mappings accept any value). Every write previews changes and defaults to
  **Cancel**. For multi-page previews, press `Space` to acknowledge each page
  before confirming. Resizing restarts the review. To delete a subject mapping
  or an unused condition set, press `D` and type its exact ID before confirming.
  The console rechecks static and dynamic references before deleting a condition
  set. A concurrent change after that check can still be affected by deletion.
- **Key creation and rotation:** Supports explicit `remote` (inventory provider
  and wrapping key ID) and `public_key` modes only; global base-key rotation
  requires `remote` mode (local and provider-root modes are unsupported).
  Accepts only a single-line base64 `PUBLIC KEY` PEM matching the selected
  algorithm (never private key material). Type the new `KID` to create a key
  or the current `KID` to rotate it. Rotation rechecks key status, global
  base-key status, and mapping impact before `RotateKasKey`. Other writers
  can still change these between the check and rotation.
- **Decision tester (`t`):** Sends a username (no `@`) or email (`@`) as a
  single-subject chain (no tokens), action name, and validated value FQNs with
  no fulfillable obligations. Results open in a scrollable view showing a
  `Decision: ALLOW` or `Decision: DENY` banner only on explicit verdicts
  (`DECISION_PERMIT`/`DECISION_DENY`), followed by **Request**, **Required
  obligations** (sorted list or `(none returned)`), **Entitlements** (per
  returned entity, value FQNs and scoped actions, `(none returned)`, or
  `(unavailable)` if `GetEntitlements` fails without hiding the decision or
  mapping context), and **Related mappings** (`Inventory only; not a decision
  explanation.`, listing local static subject mappings matching requested or
  entitled value FQNs and noting `(inventory incomplete)` when snapshot
  warnings exist).

### Limitations

- Other deletions, deactivation, reactivation, `unsafe` commands, more domains
  (obligations, resource/dynamic mappings, registered resources, KAS grants),
  multi-condition sets, and unsupported key modes/workflows require CLI
  `otdfctl policy ...` commands.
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


