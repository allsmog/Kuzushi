# Kuzushi documentation index

One line per document. Start with the [operator handbook](OPERATOR.md) to use
Kuzushi, the [module guide](modules.md) to extend it, and
[AGENTS.md](../AGENTS.md) before editing the repository as an agent. Add new
documents to this index; edit existing sections in place rather than adding
dated copies.

## Repository root

- [README.md](../README.md) — product overview, install, and quick start.
- [CONTRIBUTING.md](../CONTRIBUTING.md) — human contributor workflow, commit rules, and local gates.
- [AGENTS.md](../AGENTS.md) — agent guide for editing this repository (`CLAUDE.md` is a symlink to it).
- [CHANGELOG.md](../CHANGELOG.md) — notable changes per release.
- [RELEASING.md](../RELEASING.md) — release procedure: candidate, visibility gate, tagged publish, verification.
- [ROADMAP.md](../ROADMAP.md) — phased roadmap and what is explicitly out of scope.
- [VISION.md](../VISION.md) — product vision and positioning.
- [FEATURES.md](../FEATURES.md) — backlog material that is not the current product surface.
- [SECURITY.md](../SECURITY.md) — vulnerability reporting policy.
- [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) — community conduct.
- [UPSTREAM_CODEX.md](../UPSTREAM_CODEX.md) — relationship to the upstream agent-shell substrate.

## Guides

- [OPERATOR.md](OPERATOR.md) — operator handbook: execution modes, cockpit decks, keybindings, budgets, and packs.
- [operator-control-surfaces.md](operator-control-surfaces.md) — how tool options, CLI flags, config, and env vars combine, with precedence rules.
- [investigate.md](investigate.md) — `kuzushi investigate` profiles for evidence-backed repository investigations.
- [kuzushi-whitebox-static.md](kuzushi-whitebox-static.md) — the additive static-only `whitebox-static` analysis mode.
- [taint-iris-next.md](taint-iris-next.md) — the experimental agent-forward `taint-iris-next` taint hunting module.
- [x-ray.md](x-ray.md) — the `x-ray` repository analysis report module.
- [pwn.md](pwn.md) — the experimental `pwn` binary-exploitation workflow.
- [carlini-threat-hunt-prompts.md](carlini-threat-hunt-prompts.md) — prompt surface, data flow, and overrides for `carlini-threat-hunt`.
- [android-apk-bug-hunting.md](android-apk-bug-hunting.md) — walkthrough for bug-bounty work against an Android APK.
- [hackerone-scope-checklist.md](hackerone-scope-checklist.md) — per-session scope checklist for HackerOne programs.
- [tmux-copyfail-playbook.md](tmux-copyfail-playbook.md) — running the TUI under tmux for Linux kernel "Copy Fail" style hunting.
- [sandbox-backend.md](sandbox-backend.md) — preserved reference design for a remote sandbox executor backend.
- [build-disk.md](build-disk.md) — why local Rust build artifacts grow and how to reclaim disk.
- [deep-research-zip.md](deep-research-zip.md) — manifest for a lean source archive used in external deep research.

## Modules

- [modules.md](modules.md) — module and operator contract: descriptors, dispatch, KWP workers, producers, and troubleshooting.
- [module-maturity.md](module-maturity.md) — core, labs, and compatibility maturity tiers and catalog filtering.
- [api-compatibility.md](api-compatibility.md) — compatibility notes for CLI commands, tool names, MCP bridging, and the scan SSE endpoint.
- [mcp-server-requirements.md](mcp-server-requirements.md) — what an MCP server must implement to load under `--load 'mcp:<spec>'`.
- [agentic-prompt-hardening-design.md](agentic-prompt-hardening-design.md) — replacement prompt suite and design for hardening agent prompts.
- [reference-prompt-parity.md](reference-prompt-parity.md) — hunt and triage prompt fidelity compared with external reference prompts.

## Architecture

- [current-architecture.mmd](current-architecture.mmd) — Mermaid overview of the current Rust architecture.
- [architecture/kuzushi-boundaries.md](architecture/kuzushi-boundaries.md) — product boundary of the Rust-first security-agent app.
- [architecture/domain-boundaries.md](architecture/domain-boundaries.md) — light domain boundaries that keep security behavior explicit.
- [architecture/rust-ddd-target.md](architecture/rust-ddd-target.md) — migration contract for the bounded-context crate layout.
- [architecture/kuzushi-artifacts.md](architecture/kuzushi-artifacts.md) — replayable run artifacts under `.kuzushi/v3/runs/`.
- [architecture/v3-persistence.md](architecture/v3-persistence.md) — v3 durable truth versus read-convenience indexes.
- [architecture/v3-identity.md](architecture/v3-identity.md) — finding identity that survives line drift.
- [architecture/v3-plugin-sandbox.md](architecture/v3-plugin-sandbox.md) — capability-scoped v3 plugins and their sandbox.
- [architecture/kwp-worker-protocol.md](architecture/kwp-worker-protocol.md) — Kuzushi Worker Protocol v0.1 for local `file://` Node workers.
- [architecture/mcp-composition-over-kwp.md](architecture/mcp-composition-over-kwp.md) — KWP workers calling operator-configured MCP mounts.
- [architecture/session-transcripts.md](architecture/session-transcripts.md) — durable, operator-owned shell session transcripts.
- [architecture/agentic-fuzzing-hunt-phase.md](architecture/agentic-fuzzing-hunt-phase.md) — design for agentic fuzzing as a scan phase.
- [architecture/coverage-fleet-architecture.md](architecture/coverage-fleet-architecture.md) — proposed coverage, fidelity, and fleet design for multi-target scanning.
- [architecture/coverage-fleet-implementation-status.md](architecture/coverage-fleet-implementation-status.md) — implementation loop state for the coverage and fleet design.
- [architecture/decisions/README.md](architecture/decisions/README.md) — index of accepted architecture decision records:
  - [0001](architecture/decisions/0001-threat-model-lineages.md) — threat-model lineages, revisions, and activation.
  - [0002](architecture/decisions/0002-reproducible-scan-batches.md) — reproducible scan batches.
  - [0003](architecture/decisions/0003-basis-aware-finding-identity.md) — basis-aware finding identity.
  - [0004](architecture/decisions/0004-read-only-ask-authorization.md) — read-only auxiliary Ask authorization.

## Contracts and specifications

- [assessments/mode-parity.md](assessments/mode-parity.md) — scan, shell, and run parity matrix and intentional asymmetries.
- [assessments/onboarding.md](assessments/onboarding.md) — operator onboarding contract for the Rust CLI and TUI.
- [assessments/replay-trace-audit.md](assessments/replay-trace-audit.md) — replay and trace contract over shared run artifacts.
- [assessments/module-extension-points.md](assessments/module-extension-points.md) — historical SDK extension points and their KWP replacements.
- [design/terminal-cockpit-reference.md](design/terminal-cockpit-reference.md) — canonical Cockpit Spine terminal layout contract.
- [design/product-flow-design-spec.md](design/product-flow-design-spec.md) — canonical design for the Cockpit Spine product flow.
- [design/product-flow-control-room.html](design/product-flow-control-room.html) — static control-room rendering of the product flow design.
- [plans/product-flow-functional-spec.md](plans/product-flow-functional-spec.md) — functional implementation contract for the Cockpit Spine.
- [plans/product-flow-prd.md](plans/product-flow-prd.md) — product requirements for the control room over non-deterministic scans.
- [PORT_PLAN.md](PORT_PLAN.md) — current port contract for the Rust-native, v3-backed implementation.

## Plans and assessments

- [assessments/README.md](assessments/README.md) — index of current assessments, open audits, and the registry census data
  (`bounded-investigation-tools.json`, `internal-investigation-tools.json`).
- [assessments/phase-page-keys-2026-10-16.md](assessments/phase-page-keys-2026-10-16.md) — open note on phase-page navigation keys in DevEx journeys.
- [assessments/interaction-safety-audit.md](assessments/interaction-safety-audit.md) — historical approval-gate and cancellation audit.
- [assessments/silent-verdict-fallback-audit.md](assessments/silent-verdict-fallback-audit.md) — partly stale audit of silent verdict fallbacks.
- [assessments/product-vision-alignment-audit.md](assessments/product-vision-alignment-audit.md) — product-vision alignment decision input.
- [assessments/module-retirement-candidates.md](assessments/module-retirement-candidates.md) — evidence-backed module retirement candidates for review.
- [assessments/new-modules.md](assessments/new-modules.md) — assessment context for proposed built-in modules.
- [assessments/ts-runtime-island-retirement.md](assessments/ts-runtime-island-retirement.md) — closure record for retiring the TypeScript runtime island.
- [assessments/perf-baseline.md](assessments/perf-baseline.md) — store stress and fold performance baseline.
- [assessments/review-yield-e2e-test-plan.md](assessments/review-yield-e2e-test-plan.md) — end-to-end test plan for the review-yield chain.
- [plans/campaign-budget-evidence-guard.md](plans/campaign-budget-evidence-guard.md) — implementation contract for the campaign live-budget evidence guard.
- [plans/descriptor-executor-decoupling.md](plans/descriptor-executor-decoupling.md) — plan for decoupling tool descriptors from executors.
- [plans/exploitability-research-consolidated-plan.md](plans/exploitability-research-consolidated-plan.md) — consolidated exploitability research plan.
- [plans/cannon-port-plan.md](plans/cannon-port-plan.md) — proposal to port cannon into Kuzushi.

## Migrations

- [lean-out-remaining.md](lean-out-remaining.md) — to-do list for the unfinished lean-out and modularization work; delete when empty.
- [migrations/README.md](migrations/README.md) — index of migration notes for contract, format, and tool-surface changes, grouped by topic.

## Quality

- [quality/README.md](quality/README.md) — index of live quality policy and runbooks.
- [quality/crap-gate.md](quality/crap-gate.md) — the CRAP-risk proxy gate and its thresholds.
- [quality/hci-walkthrough-rubric.md](quality/hci-walkthrough-rubric.md) — the 5-minute no-manual human walkthrough rubric and plain-English copy gate.
- [quality/local-verify-receipt.md](quality/local-verify-receipt.md) — local merge-gate receipt policy.
- [quality/tui-reference-baseline.md](quality/tui-reference-baseline.md) — the TUI quality bar and current gaps.
- [quality/self-hosted-runner.md](quality/self-hosted-runner.md) — self-hosted CI runner setup and teardown.
- [quality/release-legs-self-hosted.md](quality/release-legs-self-hosted.md) — release legs on the self-hosted Mac.

## DevEx

- [devex/new-contributor-map.md](devex/new-contributor-map.md) — owner areas and focused checks to run before editing.
- [devex/05-conventions-assessment.md](devex/05-conventions-assessment.md) — rationale for the PR template, git hooks, and commit conventions.
- [devex/proof-loop-playbook.md](devex/proof-loop-playbook.md) — proof-loop playbook for agent-driven changes.
- [devex/tui-devex-audit-journeys.md](devex/tui-devex-audit-journeys.md) — catalog of tmux-driven TUI DevEx audit journeys.
- [devex/tui-devex-audit-kickoff-prompt.md](devex/tui-devex-audit-kickoff-prompt.md) — domain-neutral kickoff prompt for a TUI DevEx audit.

## Assets

- [offline-demo.gif](offline-demo.gif) — recording of the offline `kuzushi demo`.
- [social-preview.png](social-preview.png) — repository social preview image.
