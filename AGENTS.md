# Repository Guidelines

## Project Structure & Module Organization

This repo is a Go workspace (`go.work`) containing multiple Go modules, built using make.

- `service/`: main OpenTDF server and platform services (binary entrypoint: `service/main.go`).
- `sdk/`: Go SDK and generated clients.
- `otdfctl/`: Command line for interacting with server, providing CLI for all SDK operations.
- `lib/*/`: shared libraries (e.g., `lib/ocrypto`, `lib/identifier`).
- `protocol/` and `service/`: protobuf sources; generated Go lives under `protocol/go/` and docs under `docs/grpc/` + `docs/openapi/`.
- `tests-bdd/`: BDD/integration-style tests (Godog) and feature files (`tests-bdd/features/`).
- `docs/` and `adr/`: documentation and architecture decisions.

## User-facing Documentation

Update user-facing documentation in the same PR whenever a change adds,
modifies, or deprecates external behavior, even in a stacked PR series:

- **Platform config, defaults, or auth/OIDC behavior** (`service/pkg/config/`,
  `service/internal/auth/`): update `docs/Configuring.md`, and update
  `docs/OIDC.md` when OIDC discovery, token validation, or claim-handling
  behavior changes.
- **Exported Go SDK options, auth flows, or helpers** (`sdk/options.go`,
  `sdk/*.go`, `sdk/auth/`): update `sdk/README.md` and run
  `cd sdk && go test -run TestREADMECodeBlocks`.
- **CLI commands, flags, or profile behavior** (`otdfctl/`): update
  `otdfctl/README.md` and regenerate `otdfctl/docs/man/` when CLI help changes.

Load the [writing-opentdf-docs skill](.agents/skills/writing-opentdf-docs/SKILL.md)
when writing or reviewing guides in `docs/` or READMEs. It covers trust-boundary
structure, paired Mermaid diagrams, white-label component naming, and
MDX/Docusaurus import portability.

## Build, Test, and Development Commands

Prefer `make` targets at repo root:

- `make toolcheck`: verifies required tooling (Buf, golangci-lint, generators).
- `make build`: regenerates protos/codegen and builds `opentdf`, `sdk`, and `otdfctl`.
- `make lint`: runs `buf lint`, `golangci-lint`, and `govulncheck` across modules.
- `make test`: runs `go test ./... -race` across core modules (does **not** include `tests-bdd/`).
- `make fuzz`: fuzzes every `FuzzXxx` target across modules. Not part of `make test` or CI; run it deliberately.
- `docker compose up`: brings up local infra (Postgres + Keycloak). See `docs/Contributing.md`.

## Coding Style & Naming Conventions

- Go formatting is enforced: run `make fmt` (uses `golangci-lint fmt`; Go uses tabs for indentation).
- Imports should be goimports-compatible; keep package names lowercase; exported identifiers use `PascalCase`.
- Protobuf changes must pass `buf lint` and should be regenerated via `make proto-generate`.
- Always run `make fmt` on Go files after making changes.
- Always use signed commits with 'conventional commit' messages.

## Testing Guidelines

### Required Tests Before Committing

**CRITICAL**: All Go code changes must pass these checks before being marked as complete:

1. **Linting**: `make lint`
   - Must pass with 0 new issues
   - Fixes common issues: formatting, shadowing, unused code, suspicious constructs
   - Never let the user discover linting issues from CI

2. **Unit Tests**: `make test` from repo root
   - All existing tests must continue to pass
   - Add tests for new functionality

3. **README Code Block Tests**:
   - SDK README examples: `cd sdk && go test -run TestREADMECodeBlocks`
   - Ensures documentation examples remain compilable

### Test Types

- **Unit tests**: `*_test.go` next to code; run `make test`.
- **BDD tests**: run `cd tests-bdd && go test ./...` (requires Docker; feature files are `tests-bdd/features/*.feature`).
- **Integration tests** may require the compose stack; follow module README(s) under `service/`.
- **README tests**: verify code examples in documentation compile and work correctly.
- **Fuzz tests**: `FuzzXxx` functions in `*_test.go`; run `make fuzz` (override the per-target budget with `make fuzz FUZZTIME=10m`). A plain `make test` only replays their seed corpus — it does not fuzz. When a run finds a crasher, Go writes it to `testdata/fuzz/<Target>/<hash>`, and every later `go test` replays it as a seed; commit that file together with the fix, never ahead of it.
- **Cross-SDK e2e (xtest)**: the `opentdf/tests` repo runs the platform against the go/java/js SDKs. Use it to validate cross-language behavior (e.g. DPoP, TDF interop) that unit tests can't cover.

### Running xtest on a branch

xtest lives in `opentdf/tests` and is triggered with `gh workflow run`. Push your branch first, then point each `*-ref` input at the branch to test (use the default branch for components you didn't change). Example — testing a platform + otdfctl branch against the standard java/web SDK branches:

```bash
gh workflow run xtest.yml \
  --repo opentdf/tests \
  --ref main \
  -f platform-ref=my-platform-branch \
  -f otdfctl-ref=my-platform-branch \
  -f java-ref=main \
  -f js-ref=main
```

The command prints the run URL. Poll it with `gh run view <run-id> --repo opentdf/tests`, and read a job's logs with `gh run view --job=<job-id> --repo opentdf/tests --log`. When checking a specific feature, confirm its tests actually ran and were not `SKIPPED` (grep the log for the test file, e.g. `test_dpop.py`).

## Commit & Pull Request Guidelines

- Commit messages follow Conventional Commits (e.g., `feat(sdk): ...`, `fix(core): ...`).
- DCO sign-off is required: use `git commit -S -s -m "feat(scope): summary"` (`-S` = cryptographic signing, `-s` = DCO). See `CONTRIBUTING.md`.
- PRs should describe changes, include testing notes, and update docs/tests when applicable (see `.github/pull_request_template.md`).

### Backporting

Prefer the automated GitHub Actions workflow (`.github/workflows/backport.yaml`) over manual `git cherry-pick` when backporting a merged PR to a release branch:

- **Before merge**: add the target label `backport release/<target>` (e.g., `backport release/sdk/v0.6` or `backport release/service/v0.10`) to the PR. Labels and release branches are created automatically on `.0` releases (`.github/workflows/create-release-branch.yaml`).
- **After merge**: add the `backport release/<target>` label to the merged PR and comment `/backport` to trigger the workflow.
- **Conflicts & signing**: the workflow uses `korthout/backport-action` with `conflict_resolution: draft_commit_conflicts` (opening a draft PR with conflict markers to resolve if cherry-picking fails) and automatically signs the recreated `HEAD` commit via the GitHub App (earlier commits in a multi-commit backport are not signed by the App).

## Security & Configuration Tips

- Don’t commit secrets/keys. Use local configs like `opentdf-dev.yaml` and follow `SECURITY.md`.
- Avoid privileged PR triggers by default. If `pull_request_target` is required for base-trusted automation, review and justify the trust boundary first: never check out or execute PR-controlled head/merge code, explicitly use trusted default-branch code, and grant only necessary permissions. Only then use a narrowly documented inline `zizmor: ignore[dangerous-triggers]` for that trigger, as in `.github/workflows/label.yaml`; an ignore is not generically safe and must not suppress other findings.
