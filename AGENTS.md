# Repository Guidelines

## Project Structure

Go workspace (`go.work`) with multiple modules, built via `Makefile`:

- `service/`: OpenTDF server and platform services (`service/main.go`).
- `sdk/`: Go SDK and generated clients.
- `otdfctl/`: CLI for all SDK operations.
- `lib/*/`: shared libraries (`lib/ocrypto`, `lib/identifier`, `lib/fixtures`, `lib/flattening`).
- `protocol/` & `service/`: protobuf sources; generated Go in `protocol/go/`, docs in `docs/grpc/` and `docs/openapi/`.
- `tests-bdd/`: Godog BDD tests (`tests-bdd/features/`); requires Docker.
- `docs/` & `adr/`: user docs and architecture decision records.

## Build, Lint & Test

Prefer root `Makefile` targets:

- `make fmt`: format all Go modules (`golangci-lint fmt`). Run after Go edits.
- `make go-lint` / `make proto-lint`: run `golangci-lint` / `buf lint` (`make lint` also runs `govulncheck`, which may fail on pre-existing advisories).
- `make test`: run `go test ./... -race` across all modules (including `tests-bdd/`). For fast iteration, run `cd <module> && go test -race ./...` on changed modules.
- `make build` / `make proto-generate`: regenerate protos/codegen and build `opentdf`, `sdk`, and `otdfctl`.
- `make fuzz`: fuzz all `FuzzXxx` targets (override budget with `FUZZTIME=10m`; not run by `make test` or CI; commit any `testdata/fuzz/<Target>/<hash>` crasher with its fix).
- `make toolcheck`: verify required tool versions (`buf`, `golangci-lint`, generators).
- `docker compose up`: start local Postgres + Keycloak (see `docs/Contributing.md`).

### Required Checks Before Committing

1. `make fmt` and `make go-lint` (plus `make proto-lint` and `make proto-generate` for `.proto` changes) with 0 new issues.
2. `go test -race ./...` on changed modules (or `make test` repo-wide).
3. `cd sdk && go test -run TestREADMECodeBlocks` whenever `sdk/README.md` changes.

### Cross-SDK E2E (`xtest`)

For cross-language validation (Go/Java/JS SDKs), push your branch and trigger `opentdf/tests`:

```bash
gh workflow run xtest.yml --repo opentdf/tests --ref main \
  -f platform-ref=<branch> -f otdfctl-ref=<branch> -f java-ref=main -f js-ref=main
```

Inspect runs with `gh run view <run-id> --repo opentdf/tests` (and `--job=<id> --log`); confirm target tests ran and were not `SKIPPED`.

## User-facing Documentation

Update user-facing docs when adding, modifying, or deprecating external behavior (in a stacked PR series, document in the PR that exposes the behavior rather than dark prefactor PRs):

- **Platform config, defaults, or auth/OIDC** (`service/pkg/config/`, `service/internal/auth/`): update `docs/Configuring.md` (and `docs/OIDC.md` for OIDC discovery, token validation, or claim handling).
- **Exported Go SDK options, auth flows, or helpers** (`sdk/options.go`, `sdk/*.go`, `sdk/auth/`): update `sdk/README.md` and run `cd sdk && go test -run TestREADMECodeBlocks`.
- **CLI commands, flags, or profiles** (`otdfctl/`): update `otdfctl/README.md` and regenerate `otdfctl/docs/man/` when CLI help changes.

Load [`.agents/skills/writing-opentdf-docs/SKILL.md`](.agents/skills/writing-opentdf-docs/SKILL.md) when writing or reviewing guides in `docs/` or READMEs.

## Commits, PRs & Backports

- Use Conventional Commits with cryptographic signing and DCO sign-off (`git commit -S -s -m "feat(scope): summary"`; see `CONTRIBUTING.md`).
- Follow `.github/pull_request_template.md` for PR descriptions and testing notes.
- **Backports**: prefer `.github/workflows/backport.yaml` over manual `git cherry-pick` — add the `backport release/<target>` label (e.g., `backport release/sdk/v0.6`) before merge, or add the label and comment `/backport` after merge.

## Security

- Never commit secrets or keys; use local configs like `opentdf-dev.yaml` and follow `SECURITY.md`.
