# Assessments

This directory contains current execution contracts, open audit findings,
registry census data, and one migration closure record. Completed point-in-time
audits are deleted once their useful decisions have moved into code, tests, or
a live contract; git history is the archive. Do not add dated per-change
assessment files here — the commit or pull request is the change narrative.

## Current contracts and guides

- [`mode-parity.md`](./mode-parity.md) — scan, shell, and run-mode behavior.
- [`module-extension-points.md`](./module-extension-points.md) — third-party
  module SDK extension surface.
- [`onboarding.md`](./onboarding.md) — current Rust CLI/TUI onboarding.
- [`replay-trace-audit.md`](./replay-trace-audit.md) — shared run artifacts,
  replay, and trace behavior.
- [`perf-baseline.md`](./perf-baseline.md) — store stress and fold performance
  baseline, with the harness command that regenerates it.
- [`review-yield-e2e-test-plan.md`](./review-yield-e2e-test-plan.md) —
  end-to-end test plan for the review-yield chain.

## Registry census data

- [`bounded-investigation-tools.json`](./bounded-investigation-tools.json) —
  per-tool audit facts for every operator-visible action.
- [`internal-investigation-tools.json`](./internal-investigation-tools.json) —
  scope disposition for every action outside the operator catalog.

Both files are read by the registry audit-matrix contract tests, which fail
when declared descriptor facts drift from the live registry. Evidence prose in
them may cite assessments that now exist only in git history.

## Open decision and remediation inputs

- [`interaction-safety-audit.md`](./interaction-safety-audit.md) — approval,
  cancellation, and child-process teardown risks.
- [`silent-verdict-fallback-audit.md`](./silent-verdict-fallback-audit.md) —
  malformed model-output and verdict fallback risks.
- [`product-vision-alignment-audit.md`](./product-vision-alignment-audit.md) —
  owner decisions about product-surface cuts and folds.
- [`module-retirement-candidates.md`](./module-retirement-candidates.md) —
  evidence-backed candidates for future retirement review.
- [`new-modules.md`](./new-modules.md) — candidate built-ins and remaining
  module gaps.
- [`phase-page-keys-2026-10-16.md`](./phase-page-keys-2026-10-16.md) — the
  durable Prove and Fix readers have no route from an engagement resting at
  Review, and the journey keys that used to reach them.

## Closure record

- [`ts-runtime-island-retirement.md`](./ts-runtime-island-retirement.md) —
  rationale and enforcement for the retired TypeScript runtime subsystems.
