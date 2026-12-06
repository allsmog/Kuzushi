# Migration notes

Migration notes record what changed in a public module, manifest, persisted
`.kuzushi` artifact, or tool-surface contract, and what readers, operators, and
Rust callers must do about it. The release procedure itself lives in
[RELEASING.md](../../RELEASING.md); each release's `CHANGELOG.md` entry links to
the notes that apply to it.

Every note below applies to the unreleased `0.24.0-alpha.14` candidate unless
it names another version. Notes are grouped by topic; edit the matching section
in place rather than prepending a new one.

| File | Covers |
| --- | --- |
| [shell-and-tool-surface.md](shell-and-tool-surface.md) | Shell routes, retired tool aliases, the five-phase Cockpit Spine and patch-lifecycle migration |
| [context-and-architecture.md](context-and-architecture.md) | Saved Map context, architecture diagrams, threat-model and PASTA drafts, Map result identity |
| [scope-studies-and-investigations.md](scope-studies-and-investigations.md) | Scope proposals and review, studies, campaign history, investigation reports, assessment allowances |
| [scope-inventory-completeness.md](scope-inventory-completeness.md) | Scope inventory completeness and the additive notes recorded beneath it |
| [source-and-dependencies.md](source-and-dependencies.md) | Source identity, repository inventory, package boundaries, CycloneDX and SPDX references |
| [scanners-and-scan-coverage.md](scanners-and-scan-coverage.md) | Direct scanner settlement, scan coverage, scanner support, worklist ranking, Joern retirement |
| [findings-and-review.md](findings-and-review.md) | Finding paths and locations, evidence classification, review decisions, suppression, review sessions |
| [export-compatibility.md](export-compatibility.md) | Export compatibility, audit remediation compatibility, and the additive notes recorded beneath them |
| [runtime-and-run-lifecycle.md](runtime-and-run-lifecycle.md) | Producer identity, run status and lifecycle records, dynamic-module policy, trace cost, model-work admission |
| [phase-result-descriptors.md](phase-result-descriptors.md) | Phase-result descriptors and the additive notes recorded beneath them |
| `lean-out.md` | Retired compatibility aliases and modules removed by the repository lean-out (added with that work) |

## Adding a note

1. Pick the topic file that owns the changed contract. Add a new `##` section
   only when no existing section covers the change.
2. Say what changed, what stays readable, and what a reader or Rust caller must
   do. Link the live contract in `docs/modules.md` or the relevant guide rather
   than restating it.
3. Link the note from the release's `CHANGELOG.md` entry.
