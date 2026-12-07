# Lean-out: remaining work

This is the to-do list for the repository lean-out and modularization effort
whose first half landed on branch `claude/nifty-ptolemy-uamoit`. It lists what
is still owed, in the order it should be done, with enough detail to pick any
item up cold. Delete this file when the list is empty.

Already done on the branch: build-info isolation and dependency cleanup,
hardened target-repository git, dead TUI views and KWP facades removed,
`worker_protocol.rs` split, unreferenced shims and public items deleted,
`bounty:import-har`/`bounty:import-burp` retired, the mockup parity suite
retired, and the repository/docs/scripts/CI cleanup. Retired names and their
successors are recorded in [migrations/lean-out.md](migrations/lean-out.md).

## Ground rules for every item

- One conventional commit per item, so each can be reverted alone.
- Before each commit: `cargo check --workspace --all-targets --locked`,
  `cargo clippy -D warnings` on touched crates, `cargo fmt --all`,
  `pnpm quality:architecture`, `pnpm quality:model-safety`, `pnpm check:docs`,
  `pnpm quality:crap-risk`, and the touched crates' test suites.
- Preserve `.kuzushi` on-disk formats, serde names, and every
  `<moduleId>:<action>` tool name that is not deliberately being retired.
- Every retired tool name gets a row in
  [migrations/lean-out.md](migrations/lean-out.md). Unknown names keep failing
  with an error that names the successor; never dispatch the successor
  automatically.
- Keep the `hunt`/`confirm` phase input aliases, `third-party/crossterm`,
  `kuzushi-bdd-tui`, `scripts/devex`, and the Prove/Fix scope
  (verify/patch/remediation/fuzz/sandbox). They were not approved for removal.

Known environment-only test failures (not regressions): two KWP tests need
Node 25 and three patch-validation tests need bubblewrap.

## 0. Verify the unfinished commit

Commit `194bed7 wip(core): retire the carlini-threat-hunt:run alias (in
progress)` was committed when the run was stopped. The workspace compiles at
that commit (`cargo check --workspace --all-targets --locked` passes), but
clippy and tests have not run.

- [ ] Run `cargo clippy --workspace --all-targets --locked -- -D warnings` and
      `cargo test -p kuzushi-core -p kuzushi-tui -p kuzushi-cli --locked`.
- [ ] Finish the retirement: about 11 references to `"carlini-threat-hunt:run"`
      remain under `crates/`. Decide which are history-reading code (keep) and
      which are dispatch, help, hints, or viz mappings (update).
- [ ] Add `carlini-threat-hunt:run` → `offense-review:threat-hunt` to
      `docs/migrations/lean-out.md`, and update `docs/carlini-threat-hunt-prompts.md`.
- [ ] Reword the commit as `refactor(core): retire the carlini-threat-hunt:run alias`
      (or follow it with a fix commit).

## 1. Finish alias retirement and delete `full_mode_multi` (R5)

Retire from the registry the tools the code marks as alias, compatibility, or
deprecated with a documented successor (see `docs/api-compatibility.md` and
`docs/module-maturity.md`). Skip any that turn out to be the sole
implementation of something, and report them.

- [ ] `taint-iris:hunt` → `taint-iris-next:hunt` (keep the `taint_iris` helper
      library code that `taint-iris-next` uses).
- [ ] `full-mode:hunt` and `agentic-sast` `strategy=chunked`: delete
      `capabilities/full_mode_multi` after moving `PrefilteredChunk` and
      anything `worklist`/`agent_router` still use to their proper owners.
- [ ] `x-ray:x-ray`, `randori:*`.
- [ ] The standalone `deep-audit:run` and `classifier-gate` tools (keep the
      `deep_auditor` and `classifier_gate` engines that `triage:run` strategies use).
- [ ] `catalog:*` aliases, `verify:exploit`, the two `shinsa` quick-check
      variants, `engagement:aim`, `campaign:plan`, `campaign:coverage`,
      `pack:suggest-shards`, `source-sink-trace`.
- [ ] Reduce `sast:scan`'s accepted engine/task spellings to the four
      canonical ones (plus any alias a doc explicitly promises for the current
      window).
- [ ] Update everything that names retired tools: registry test counts and
      descriptor/policy fingerprints, TUI hard-coded names (`scan_summary.rs`,
      `viz_data.rs`, hints, help, viz mappings), CLI routing, gates.
- [ ] Optionally add one shared retired-name → successor table that only
      improves the unknown-tool error message.

## 2. Remove off-mission and experimental modules (R6)

Owner-approved deletion; git history keeps them. One commit per module, each
leaving the tree compiling. Remove descriptors, executors, TUI references,
registry test expectations, and gate/script mentions, and append each removal
to `docs/migrations/lean-out.md`.

- [ ] `pwn`: all `pwn:*` tools, `crates/kuzushi-core/src/modules/pwn`, the TUI
      pwn screen/commands/view models, and `crates/kuzushi-mcp-revng` if pwn is
      its only consumer (remove it from workspace `members` **and**
      `default-members`, `scripts/native-runtime-contract.mjs`, and packaging
      scripts). Then delete `FEATURES.md` and `docs/pwn.md`, drop both from
      [README.md](README.md), and update `ROADMAP.md` P4.3/P4.4 and the
      "binary exploitation" bullet.
- [ ] `offense:chain` (keep `offense-review:threat-hunt`, one of `sast:scan`'s
      four engines).
- [ ] `chrome-rce` (and `tests/fixtures/chrome-rce` if only it uses them).
- [ ] `vendor-assessment`.
- [ ] `wasm-plugin` and `plugin_sandbox/wasm.rs`, removing the `wasmtime`
      dependency. Also delete the unreferenced
      `plugin_sandbox::run_plugin_invocation` if the rest of `plugin_sandbox`
      survives.
- [ ] `threat_leads` (including `build_threat_leads`) and `uaf_hunt`, only if
      nothing in the core journey (`sast:scan`, threat-model, campaign,
      findings) depends on them.

## 3. Consolidate duplicated core machinery (R7)

One commit per item.

- [ ] Low-level helpers: one SHA-256→hex helper (~10 copies); one UTF-8
      truncate (`text::truncate::utf8_prefix`, ~6 copies); one bounded
      source-tree walker in `workspace::inventory` (merge only where semantics
      match); one directory publish-with-backup (2–3 copies).
- [ ] Tool-input readers: one shared module replacing `optional_nonempty_string`
      (9 copies), `resolve_tool_target` (6), and ~15 small JSON field readers.
      Read the prepared canonical input instead of re-parsing raw JSON.
- [ ] Model-output → finding normalization: move the ~6 per-engine normalizers
      onto `normalize_agent_json_findings`, keeping engine-specific mapping as
      small adapters. Add a golden test per engine first.
- [ ] Also fold the four wrappers that only call `Severity::from_label`
      (agentic_sast static_validation, systems_hunt input_helpers, carlini
      threat_metrics, and full_mode_multi chunk_prompt if it still exists).
- [ ] SARIF: one canonical builder (the richer `workspace/application/export_sarif.rs`)
      used by `report/confirmed_sarif.rs` and `scan/domain/scan_reports.rs` with
      their filters. Capture before/after JSON in tests; record intentional
      output changes in `docs/migrations/lean-out.md`; stay SARIF 2.1.0 valid.
- [ ] Break the `threat_model` ↔ `agentic_sast` cycle by moving
      `render_threat_model_digest` and `collect_agentic_repo_inventory` to
      their owner; replace the 4-bool engine tuple in `sast:scan` task
      selection with an enum owned by `modules/application/sast_scan`.
- [ ] Fix the copy-pasted error text at
      `taint_iris_next/adapters/input.rs:397` ("sast:scan list inputs must be…").

## 4. Merge the tiny MCP server crates (R8)

- [ ] Merge `kuzushi-mcp-context`, `-entry-points`, `-findings`,
      `-threat-intel`, `-threat-model`, and `-x-ray` into one crate (for example
      `crates/kuzushi-mcp-artifacts`) that keeps the **same binary names** via
      multiple `[[bin]]` targets, with the loader/server boilerplate written
      once. Keep one test per server asserting its tool list.
- [ ] Update workspace members, dependents, `scripts/native-runtime-contract.mjs`,
      packaging/pack-contract scripts, CI, and docs.
- [ ] Drop `kuzushi-cli`'s dependency on `kuzushi-mcp-treesitter` (used only
      to print a language list in `doctor`) by moving that list somewhere lighter.

## 5. Shared test-support layer (R9)

- [ ] Add a real `ToolExecutionContext` constructor or small builder and
      replace the ~441 identical all-`None` struct literals in tests.
- [ ] Add a non-default `test-support` feature on `kuzushi-core` exposing a
      `ScriptedRuntime` builder (replacing ~123 duplicate mock runtimes), a
      `TestRepo` git helper (~37 copies), fake-binary presets (~17), and a
      `FindingBuilder`. Enable it from tui/cli `[dev-dependencies]`.
- [ ] Merge each crate's integration tests into one test binary per crate
      (core ~14, cli ~9); update scripts and `package.json` entries that pass
      `--test <name>`. Test counts must match before and after.

## 6. Restructure monolithic tests (R10)

- [ ] Split `crates/kuzushi-tui/src/app/tests.rs` (24k lines, 671 tests) into
      per-feature modules next to the code they protect; same for
      `renderer/tests.rs` (7.9k), core `capabilities/threat_model/tests.rs`
      (13.9k), `workspace/attack_surface/tests.rs` (9.3k), and the
      run_artifacts/modules/findings test monoliths. Pure moves; `--list`
      counts must match.
- [ ] Split `worker_protocol/tests.rs` (2.3k lines) per area, and replace the
      `use super::*` globs in the new `worker_protocol/` files with explicit
      imports.
- [ ] Table-drive the ~194 `deterministic_threat_model_*` and ~189
      `attack_surface_*` tests without dropping any distinct assertion.
- [ ] Delete the ~5 ignored live-experiment tests that need personal OAuth
      token files (~770 lines), unless a script under `experiments/` runs them.
- [ ] Delete unreferenced test fixtures (verify each).

## 7. Rust-native architecture lints (R11)

The `scripts/check-*.mjs` gates hard-code ~333 Rust paths and exact source
lines, which blocks moving code. Port each invariant to a Rust test, one gate
per commit, proving each catches a deliberate violation before deleting the JS
gate.

- [ ] Create `crates/kuzushi-arch-lints` (test-only, `publish = false`, uses
      `syn`) and merge the two duplicated `boundary_lints.rs` (tui and cli) into it.
- [ ] Port `check-ddd-boundaries`, `check-dispatch-boundary-contract`,
      `check-run-lifecycle-boundary`, `check-result-envelope-contract`,
      `check-env-discipline`, `check-workspace-state-writes`,
      `check-deferred-surface-contract`, and the artifact-contract family
      (`artifact-*.mjs`, `canonical-run-*.mjs`, `check-artifact-contract`).
- [ ] Move the Rust artifact-spec needles out of `scripts/check-port-contract.mjs`
      (lines ~41–93), leaving it to the upstream attribution and vendored-subtree rules.
- [ ] Update `package.json` `quality:architecture`, the
      `check:workspace-state-writes` alias, and `scripts/verify-repository.mjs`;
      drop `@cfworker/json-schema` once the artifact gates are gone.
- [ ] Keep `scripts/check-model-safety.mjs`.

## 8. Extract `kuzushi-platform` (R12)

- [ ] Replace `bounded_subprocess`'s dependency on `scan::ScanCancellation`
      with a generic cancellation token in the new crate, and make
      `sqlite_connection` take validated paths instead of depending on `workspace`.
- [ ] Move leaf modules with no upward dependencies (fs_atomic, file_lock,
      bounded_file, bounded_subprocess, content_store, event_log, identity,
      jsonl_tail, git helpers including `safe_git_command`, process_lookup,
      text truncation, sha helpers) into `crates/kuzushi-platform`, keeping
      `pub use` re-exports at the old paths.
- [ ] Report lines moved and the before/after largest-cycle size.

## 9. TUI modularization (R13)

- [ ] Extract `crates/kuzushi-tui/src/commands` into a new
      `kuzushi-tui-commands` crate, with re-exports in `kuzushi-tui`.
- [ ] Move `*_page_rows` / `*_max_scroll` / `primary_body_area` into a neutral
      layout module so `app` stops depending on `renderer` for scroll geometry.
- [ ] One scroll-state struct (6 copies), one `move_cursor` (16), one
      `string_field` (8).
- [ ] Derive footer key hints from the `ViewKeybinding` definitions so there
      is one source; verify with the renderer keybinding tests and
      `node scripts/check-devex-journey-keys.mjs`.
- [ ] Remove the crate-wide `#![allow(unused_imports)]` and fix what it hid.
- [ ] Make plain renderers consume the same view models as the Ratatui
      renderers where output stays identical (~7 pairs, for example
      `plain_config_model` vs `config_model`).
- [ ] Optionally move the `devex_phase_fixture` behind a non-default feature;
      this needs coordinated edits to `.claude/skills/tui-devex-audit/SKILL.md`,
      `.github/workflows/ci-full.yml`, and `package.json` build commands (ten
      journeys set `KUZUSHI_DEVEX_PHASE_FIXTURE`).
- [ ] Optionally make the shared `screen_status` compute ctx from the real
      context snapshot instead of hard-coding "not built" (changes snapshots).

## 10. Extract `kuzushi-kernel` and break the core cycle (R14)

- [ ] Create `crates/kuzushi-kernel` for plain serde value types that force
      cycles: runtime cost/failure types, a single `WorkflowPhase` (make
      `GuidedPhase` an alias and delete the TUI converter), `AutonomyPosture`,
      `ToolCallIdentity`, `PendingToolCallCompletion`, `SafeText`,
      `ThreatModelRef`, campaign ids, and model-spec parsing. Keep re-exports.
- [ ] Stop `findings` importing `capabilities::campaign` (~23 refs) and
      `findings/domain/from_semgrep.rs` importing `agentic_sast`.
- [ ] Serialized formats must stay byte-identical. Report before/after
      upward-reference counts and largest cycle size.

## 11. Reconcile docs and slim the agent guide

- [ ] Slim `AGENTS.md` (`CLAUDE.md` is a symlink; keep it) from ~890 lines to
      ~250: keep the essential agent rules condensed; move intentional-asymmetry
      details to `docs/assessments/mode-parity.md`, MCP server detail to
      `docs/architecture`, shell views/verbs/bug-bounty surfaces to
      `OPERATOR.md`, and Run Focus/auto-tracing producer guidance to
      `docs/modules.md`. Keep the title and the names
      `prepare_dispatch_input` and `dispatch_prepared_input_with_runtime`
      (`check-doc-command-drift.mjs` requires them).
- [ ] Fix known AGENTS.md inaccuracies: the duplicated "Target-local model
      steering" bullet, "three Rust MCP servers", and the crate list after this
      effort. Point the contract-change guardrail at `docs/migrations/` instead
      of `RELEASING.md`. Optionally add rules: new target git spawns use
      `git_command::safe_git_command`; new append-only ledgers use
      `append_file`/`jsonl_ledger`; libraries must not depend on
      `kuzushi-build-info`; never create dated per-change assessment files.
- [ ] Stale references to fix:
  - `docs/OPERATOR.md:920-922` and `docs/architecture/coverage-fleet-*.md`
    still describe the deleted `kuzushi-fleet` crate.
  - `docs/architecture/coverage-fleet-implementation-status.md:175,221` mention
    the retired parity suite needing `tsx`.
  - `docs/architecture/kwp-worker-protocol.md:61,689`,
    `mcp-composition-over-kwp.md:203,239`, and
    `agentic-fuzzing-hunt-phase.md:105` describe the deleted `CapabilityBroker`
    / `AuditSink`; `docs/modules.md:2813` points at the old
    `worker_protocol.rs` (now `worker_protocol/`).
  - `docs/architecture/rust-ddd-target.md:163,249,262` lists deleted crate-root shims.
  - `scripts/run-rust-mutations.sh:27-29` says build identity comes from
    `kuzushi-core/build.rs` (now `kuzushi-build-info`).
  - `CHANGELOG.md:1525` points at a nonexistent `docs/notes/`.
  - `design/PARITY_TARGET.md` and `design/PARITY_STATUS.md` describe the
    retired parity suite; mark retired or delete. About 30 TUI comments cite
    `design/mockups/*.jsx`; once reworded, `design/mockups/` and the
    `design/**` CI paths-ignore entry can go.
  - `docs/assessments/bounded-investigation-tools.json` (~300 citations) and
    `internal-investigation-tools.json` (~52) cite deleted dated assessments
    and contain `/private/tmp` paths; they are `include_str!` fixtures, so
    edit them together with `audit_matrix_contract_tests.rs`.
- [ ] Mention `default-members` (plain `cargo build`/`test` skip
      `kuzushi-bdd-tui` and `kuzushi-eval`) in `CONTRIBUTING.md` or
      `docs/build-disk.md`, and that cargo-hakari is the remaining fix for
      per-crate feature splits.
- [ ] Turn the plain-text `lean-out.md` cell in `docs/migrations/README.md`
      into a link, and keep [README.md](README.md) current as docs are deleted.
- [ ] Optional gate: require every `docs/**/*.md` to be listed in the docs
      index, and reject dated filenames outside `docs/migrations/`.

## 12. Review and verify

- [ ] Four review passes over the whole branch diff: public contracts,
      security, CLAUDE.md rules (CRAP < 7, no silent fallback, mode parity),
      and dangling references.
- [ ] Full verification: `pnpm verify:quick:summary`,
      `cargo clippy --workspace --all-targets --locked -- -D warnings`,
      `cargo test --workspace --locked`, and `cargo deny check` (not installed
      in the environment that did the first half; the removed tree-sitter-go
      skip needs confirming).

## Decisions for the owner (not started)

- Purge the deleted sensitive files from git history (`findings/**`,
  `reports/chromium-kuzushi-hunt-log.md`, `docs/fable-audit-prompts.md`, and
  earlier versions of the scrubbed files). Removing them from the tree does not
  remove them from history.
- Neutralize repository-local `diff.external`, `textconv`, and clean/smudge
  filters in the hardened git builder (changes `git diff`/`git status` output).
- Adopt cargo-hakari to unify the remaining per-crate dependency features.
- Move release workflows from Node 22 to the `.nvmrc` Node (changes the npm
  that packs and publishes).
- Replace lint-staged with `biome check --staged` (changes contributor hooks).
