# Contributing to Kuzushi

Thanks for your interest in contributing!

## Getting Started

One command, deterministic, loud on failure:

```sh
git clone <your-fork>
cd Kuzushi
pnpm setup          # verifies pinned Rust + Node >= 22, then runs pnpm install
pnpm doctor         # re-check the environment at any time (read-only)
pnpm verify:quick    # Node tests, Rust format/check, architecture, docs, and policy gates
```

`pnpm setup` also adds the `upstream-codex` git remote
(`https://github.com/openai/codex.git`) so you can diff Kuzushi against the
upstream substrate. Nothing in the build fetches it, so it is safe to skip, and
a remote you have deliberately pointed at your own fork is left alone. Add it by
hand with `node scripts/ensure-upstream-remote.mjs` in a clone that skipped
setup.

Before a release or when reproducing CI end to end, install the pinned
`cargo-llvm-cov` and `cargo-mutants` versions printed by the commands, then run
`pnpm verify:ci`. It runs the quick checks plus measured coverage, strict
Clippy, cargo-deny, full Rust tests, changed-code mutation sampling, native/package
assembly, and e2e smoke serially. The Node 22 floor lane (Full CI's
`verify-pack` job), Linux bubblewrap/AppArmor setup, and artifact transfer are
matrix/infrastructure checks and remain CI-only; the receipt lists those
exceptions explicitly.

Ready pull requests run the quick workflow when they are opened, reopened,
marked ready for review, or updated with new commits; drafts allocate no runner.
It lints the PR's commit messages, runs the fail-fast quality gauntlet
(`verify:quick` plus Clippy) and then the Rust test suite. macOS and Windows
runtime suites join only when the change touches platform-sensitive code.
Merge-queue candidates get the same pass; there is no post-merge run on `main`.
A pull request that changes only Markdown, `docs/`, or `design/` skips the
workflow. Coverage, mutation, packaging, and e2e jobs live only in the full
suite, which runs monthly, before every tagged release, or when deliberately
requested for a branch:

```sh
gh workflow run ci-full.yml --ref <branch>
```

Use a full run before merging platform, packaging, release, coverage-policy, or
mutation-policy changes. For an ordinary PR, iterate as a draft with the quick
local contract; every push to a ready PR starts a fresh hosted quick run.

Requires Rust 1.96.1 (including rustfmt and Clippy) and Node 22+ to run the
CLI. Development pins Node 26.3.1, the version CI uses: the KWP dynamic-module
tests need its network permission boundary and skip themselves on older Node,
so run them on 26.3.1 before changing module loading. The repo has
`rust-toolchain.toml`, `.nvmrc`, and `.tool-versions` so `rustup`, `nvm use`,
`asdf install`, and `mise install` all pick up the right version
automatically. pnpm is pinned via `packageManager` in `package.json` and
activated by `pnpm setup` through corepack — you don't need to install
pnpm yourself.

### Engine-disabled Rust core validation

The default product includes the public `oxidized-joern` CPG engine at the
revision pinned in the workspace manifest and lockfile. Ordinary setup, CI,
fork PRs, and release builds resolve it anonymously over HTTPS and exercise the
complete product without a cross-repository secret.

Embedding consumers may still disable the historical `private-cpg` feature
name. Use the repository contract to validate that fail-closed surface:

```sh
bash scripts/check-public-rust-core.sh
```

The command resolves the same pinned public source, then runs core check,
Clippy, focused tests, and rustfmt with the CPG feature disabled. The adapter
reports no supported languages or graph readiness instead of manufacturing an
empty success. The default CI lanes separately compile, test, package, and run
the real engine-backed product.

Using VS Code / Codespaces? Open the repo and "Reopen in Container"; the
`.devcontainer/` definition runs bootstrap + installs semgrep + python for you.

## Development

```sh
pnpm dev -- --target /path/to/repo  # run the Rust operator shell
pnpm dev -- scan /path/to/repo      # run a Rust scan from source
cargo test --workspace --locked     # test the native product
pnpm test:performance               # run the serial Workbench input-to-paint budget
pnpm test                           # test Node scripts and repository contracts
pnpm check                          # run Biome checks
pnpm quality:architecture           # enforce shared Rust boundaries and artifact contracts
pnpm quality:model-safety           # enforce no-silent-fallback model policy
pnpm quality:crap-risk              # enforce complexity/test-risk limits on changed code
pnpm test:coverage                  # enforce Node and changed-line Rust coverage
pnpm test:mutations                 # kill all platform-active mutants for small Rust diffs, or a deterministic distributed sample of 12
cargo deny check advisories licenses bans sources  # dependency policy used by CI
pnpm build:native                   # assemble the native npm runtime
cargo build --workspace --locked    # build the native product and MCP servers
```

### Workspace `default-members` and `cargo-hakari`

Plain `cargo build` and `cargo test` (without `--workspace` or `-p`) compile
only `default-members` in `Cargo.toml`, skipping the opt-in `kuzushi-bdd-tui`
harness and `kuzushi-eval` recall scorer. Pass `-p <crate>` or `--workspace`
when working on those crates.

Shared third-party dependency features across the product crates are unified by
`crates/kuzushi-workspace-hack` (configured in `.config/hakari.toml`), so
switching between `-p <crate>` and `--workspace` builds reuses one compiled
dependency set instead of rebuilding per-crate feature splits.
`kuzushi-build-info` is intentionally excluded (zero dependencies so commits
only rebuild build provenance), and `kuzushi-bdd-tui` / `kuzushi-eval` stay in
`traversal-excludes` so test-only dependencies do not leak into product builds.

Whenever you add, remove, or change dependencies or workspace crates, refresh
the workspace-hack crate:

```sh
cargo hakari generate && cargo hakari manage-deps
cargo hakari verify
```

Benchmark corpus setup:

```sh
pnpm setup:benchmarks list
pnpm setup:benchmarks govwa juice-shop
pnpm setup:benchmarks all
```

## Continuous integration

Quick CI (`.github/workflows/ci.yml`) runs one `quality-gauntlet` job per
ready pull-request head. It executes `pnpm verify:quick:summary` — the same
gate you run locally — plus an actionlint pass over every workflow. Full CI
(`.github/workflows/ci-full.yml`) adds the cross-platform, coverage, mutation,
packaging, and end-to-end jobs, and runs monthly, on release candidates, or on
request. Its changed-code gates measure the interval since the newest
successful ancestral full run. A release candidate passes that base explicitly;
the monthly schedule cannot, so it falls back to the baseline declared in
`.github/quality-baseline`.

Both workflows run on **one ephemeral self-hosted Apple-Silicon runner on the
repository owner's Mac**, labelled `self-hosted, macOS, ARM64, kuzushi-mac`.
Two consequences matter when you read a CI result:

- **A queued job may mean the runner is offline, not that CI is slow.** There
  is exactly one runner. It runs as a system LaunchDaemon, so it survives
  logout and reboot, but it registers ephemerally per job and is briefly absent
  between jobs.
- **A green run does not prove the Linux-only patch-validation sandbox.**
  Bubblewrap and AppArmor do not exist on macOS, so `rust-cli` records in its
  job summary that it did not exercise them. `windows-compile` still runs on
  `windows-latest`.

Re-run any job on GitHub-hosted Linux by dispatching the workflow with the
`hosted` input set to `true`.

Setup, threat model, and teardown for the runner live in
[scripts/runner/README.md](scripts/runner/README.md), summarised in
[docs/quality/self-hosted-runner.md](docs/quality/self-hosted-runner.md).

## Submitting Changes

1. Create a branch from `main`
2. Make your changes
3. Run `pnpm verify:quick`, the focused tests for your change, and
   `cargo deny check advisories licenses bans sources`. Use `pnpm verify:ci`
   before release-bound changes.
4. Open a pull request against `main`

Keep PRs focused — one feature or fix per PR.

## The merge gate

Kuzushi is a solo private repository. Routine verification runs locally, and
hosted GitHub Actions is reserved for releases. Branch protection on `main`
requires no status check, so the merge gate is **trust-on-owner**: the person
with push access is the gate. The signed receipt below does not change that. It
records what was actually run, so the trust is explicit and auditable instead of
implied.

```sh
KUZUSHI_CRAP_RISK_BASE_REF=origin/main pnpm verify:quick:summary  # run the gate
pnpm verify:receipt:sign                                         # sign the result
node scripts/verify-receipt.mjs verify --commit "$(git rev-parse HEAD)"
```

`pnpm verify:quick:summary` writes a receipt into the git directory (outside the
working tree, so it cannot attest a tree that contains it) binding the run to
the commit, tree, clean/dirty state, toolchain, host, and a digest of the plan
that ran. The tree is snapshotted at both ends of the run, so an edit made while
the plan was running is recorded as drift rather than hidden. It also records what the run does **not** cover, including every
CI-only gate a `quick` run skipped. `pnpm verify:receipt:sign` signs it with the
owner's SSH key; `verify` refuses a receipt that is unsigned, stale, dirty,
failing, from a different commit, or produced by a weaker plan.

`.husky/pre-push` asks for that receipt before a push reaches `main`. It is
advisory by design — `git push --no-verify` bypasses it — and it is not a
substitute for the release pipeline in [RELEASING.md](RELEASING.md).

Full contract, receipt schema, and how to trust a signing key:
[docs/quality/local-verify-receipt.md](docs/quality/local-verify-receipt.md).

## Adding a New Built-in Tool

See [AGENTS.md](AGENTS.md) and [docs/modules.md](docs/modules.md) for the full
runtime and compatibility contracts. The short version:

1. Define the Rust `ToolDescriptor`, including every user-facing `OptionSpec`,
   under `crates/kuzushi-core/src/modules/`.
2. Add the Rust executor and route it through the shared `ModuleRegistry`
   preparation/dispatch boundary used by scan, shell, and run modes.
3. Add focused descriptor, option-validation, executor, and cross-mode tests.

There is no TypeScript SDK in this repository; third-party module authors
target `schemas/module.manifest.schema.json` and the KWP worker protocol.

## Reporting Bugs

Open an issue with:
- What you expected
- What happened
- Steps to reproduce
- Kuzushi version (`kuzushi --version`), Node version, OS

## Security Vulnerabilities

**Do not open a public issue.** See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
