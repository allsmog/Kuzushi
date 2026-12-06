# Scanners and scan coverage

Direct scanner settlement, scan coverage ledgers, scanner support, worklist ranking, and external report completion. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Historical baseline read limits and timestamp ties

Coverage ledger readers now enforce an 8 MiB aggregate retained-text limit in
addition to the existing 10,000-row limit. Oversized metadata returns an explicit
error without truncating or removing history. Ordinary histories need no
migration. Existing `.kuzushi/v3/coverage.sqlite3` schema version 1, findings,
context objects, run receipts and public options are unchanged. Back up and
archive oversized derived metadata deliberately before requesting history advice;
the reader performs no automatic cleanup. Restoring a valid saved ledger restores
inspection without altering finding decisions or source.

Equal baseline timestamps now select the last stored row across modes. This
tie-breaker describes database storage order, not finer completion time, Git
ancestry or a fixed finding.

## External report scan completion

The `vuln-findings` export retains its existing schema and boolean
`scan_completed` field. Previously that field was always `true`, including
workspace history and unfinished studies. It is now `true` only when an
authenticated selected study has nonzero planned work, all of it completed,
and no pending or failed jobs. Workspace-history exports use `false` because
they do not identify a finite scan plan.

Consumers must treat this flag as completion of the selected planned work,
not proof of complete repository coverage, vulnerability confirmation or a fix.
Use the companion investigation receipt for source, scope and partial-work
details. Re-export older reports to obtain the corrected flag; saved exports,
finding decisions, lessons, tool names and options remain unchanged.

## Bounded deep ranking and saved worklists

`worklist:rank` keeps its existing name, options and auxiliary Map role. Default
ranking still uses saved metadata. Explicit `deep=true` now uses one shared
bounded inventory, followed by at most 2,000 production source file attempts,
16 KiB per prefix and 16 MiB of prefixes. Inventory and prefix reads together
stay within 512 MiB. Symlinks are excluded, read capacity is reserved first,
and cancellation is checked while enumerating, reading and classifying.
Per-file retained classifier evidence is capped at 32 signals. No graph build,
model, finding observation or scan job is introduced. The advertised 1 through
500 row limit now works in deep ranking too.

Additive `systemsInspection` records bounds, read amounts, omissions and
truncation. Partial inspection degrades that contributor. Any degraded worklist
returns a usable partial result, including the default path with malformed
contributor input. Headless callers must handle partial exit 4 and retain its
result data. Complete advisory work does not establish complete source coverage
or vulnerability validity. Aggregate SQL workload remains separately unqualified.

Explicit `worklist` reading after restart can display the last retained ranking
from at most 100 run summaries. It uses bounded asynchronous artifact hydration,
checks the result target and shape, and labels current source/context equivalence
unverified. It never reranks or launches work. Missing, malformed and foreign
results offer receipt inspection instead of fabricated empty counts. The current
Map projection and context-based invalidation of live captures remain intact.
Legacy deep results disclose unrecorded inspection limits. Canonical result paths
and public gathering APIs remain compatible; no stored artifact is rewritten.

## JVM Joern retirement (unreleased)

The JVM Joern integration is deleted. CPG evidence now comes from the
in-process cpg-rs engine (git-pinned `oxidized-joern` crates) — no Java, no
2 GB Joern install, no `joern-parse` subprocess.

- `kuzushi-mcp-joern` is gone; `kuzushi-mcp-cpg` replaces it (`cpg.*` tools,
  joern-compatible input schemas). `kuzushi mcp serve|health joern` is now
  `kuzushi mcp serve|health cpg`.
- The `<target>/.kuzushi/cpg.bin` artifact is obsolete. Graphs live under
  `<target>/.kuzushi/cpg-rs/<lang>.v<shape>.cpg` and build implicitly in
  seconds; `cpg:build` prebuilds them and no longer accepts `heapMb`.
- `taint-iris-next` `backend=joern` is a retired alias: it redirects to
  `backend=cpg-rs` with a warning. Rename saved configs to `cpg-rs`.
- Retired env vars (now ignored): `KUZUSHI_JOERN_BIN`, `KUZUSHI_JOERN_CPG`,
  `KUZUSHI_JOERN_TIMEOUT_SECS`, `KUZUSHI_JOERN_PER_CWE_TIMEOUT_MS`,
  `KUZUSHI_JOERN_FLOW_SCRIPT`, `KUZUSHI_JOERN_DEBUG_LOG`, `JOERN_SERVER_URL`.
- Language coverage change: Kotlin, C#, PHP, Swift, and bytecode targets have
  no cpg-rs frontend yet and fall back to codeql/structural evidence. cpg-rs
  covers c, cpp, go, java, javascript, python, ruby, rust, scala, typescript.

## Go scanner output and support (unreleased)

The existing Go scanner parser now reads successive JSON values rather than
requiring one value per line. It accepts protocol v1.0.0, requires its initial
config, rejects invalid or unrecognized streams, and limits parsing to 16 MiB
and 100000 events. Unsupported versions fail explicitly.

Findings retain SignalOnly proof while distinguishing reported modules,
packages and symbols. The summary no longer labels every signal reachable.
Module-relative scanner paths remain unverified target citations.
Default discovery classifies the tool as Labs. Exact dispatch, scan aliases and
stored finding formats remain available. Re-run output inspection to apply the
new labels; historical findings are not rewritten. Installed execution, network
containment, scope coverage and operator-controlled subprocess limits remain
unqualified.

Filtered tool browsing now distinguishes matching Experimental or Compatibility
tools from an unknown-tool empty state and shows their exact settings command.
The reason and action appear before empty-result details in compact reading.
Discovery defaults and dispatch authorization remain unchanged.

## Support settings controls (unreleased)

An empty supported-tool filter with matching Experimental or Compatibility
tools now has a selectable settings reader. Arrows select every matching tool;
Enter opens its descriptor-backed settings without starting work. Selection is
stored by tool name and survives resize and return from settings.

Settings Escape returns to the same tools filter. Field Escape retains its
draft first. Support Escape restores composer input; drafts, cursor position,
warning dismissal and captured input keep their ownership. Matching tools still
require the ordinary dispatch and allowance policy before execution. No artifact
or public module migration is required. Mixed supported/experimental lists retain
their existing behavior.

## License rules in scan coverage (unreleased)

Scan engine receipts add optional `ruleIds`, the rules enabled for that engine.
Omission means unrecorded policy; an empty list means no enabled rules. Existing
receipts remain readable. Rust callers constructing `ScanStageEngine` literals
must add `rule_ids: None` for legacy or unspecified policy, or the recorded
enabled checks. Upgrade strict readers before opening newly written receipts.
Retain original history when rolling back.

Direct `license-scan:scan` results now include source-verified Scan coverage in
the existing `phaseStages` result and `phase-stages.jsonl` artifact. Coverage
uses the same persisted run identity and finding delta as the ledger. SAST
records the license engine's actual default policy. A later disabled rule or
legacy unrecorded license policy is `not_reassessed`. Enabled, completed work
can establish `not_observed`, which does not establish a fix. Post-scan source
failure persists partial work and cannot establish covered absence. Existing
finding identities, human decisions, tool names and descriptor options remain.

The additive `scan_reassessment_block_for_rule` helper is the supported
comparison API when a finding's rule is available. The earlier engine/path
helper remains available for compatibility. Other engines without recorded
rules retain their existing coverage semantics; this change does not certify
every scanner's rule or configuration parity.

## Scan coverage after source verification (unreleased)

Single-study, context-matrix and scope-study investigation receipts add
`reassessmentRequiredCount`, using the existing shared decision-source
comparison. A nonzero count appears beside Report review totals, with an
explanation that earlier decisions remain recorded. It counts findings whose
retained decisions need source reassessment separately from ordinary unreviewed
findings. Existing decisions, totals and historical artifacts are unchanged.
Readers must accept the additive field and treat its absence in older receipts
as unrecorded. No schema version bump or new tool option is required.

Semgrep execution explicitly excludes `**/.kuzushi/**` through its shared
command builder, including direct, whole-repository and exact-file paths.
This prevents generated source caches from appearing as duplicate findings on
unversioned targets where Git ignore policy is not applied. Inspection receipts
add `excludedPaths` to disclose the exclusion. Ordinary source and similarly
named directories remain eligible. Existing tool options and historical findings
are preserved; strict receipt readers should permit the additive field.

`sast:scan` now publishes its existing Scan receipt after final source
verification. A source mismatch downgrades Scan coverage and the saved run to
partial before absence reconciliation can run. Its output headline also says
partial. Per-engine completed work remains recorded, but does not establish
completed coverage over the changed source. Earlier observations and human
decisions remain available. Cancellation at publication refuses completed
coverage and uses the existing stopped-run persistence path.

Existing tool names, options, result paths and receipt schemas remain. Historical
receipts are not rewritten. This corrects shared SAST settlement; other direct
scanner adapters require separate qualification. No new jobs, model calls,
execution permission or finding verdicts follow from the change.

## Direct scanner settlement and observation artifacts (unreleased)

Direct `semgrep:scan` verifies its captured source before committing observations
and final run status. A source change preserves partial work in both result and
ledger, for empty and nonempty observations. Existing static-evidence options,
normalized finding fields, inspection receipts and persisted run references
remain. This changes settlement order through shared prepared dispatch; it adds
no option, model request or automatic follow-up work.

Direct `license-scan:scan` now lists its successfully published observation
snapshot in `scan.artifactDelta`, including empty `findings.json` snapshots.
The existing field uses the canonical run-relative artifact path. The phase
receipt itself is not listed recursively. No schema migration is needed;
historical receipts retain their original bytes. Other direct adapters and
configuration-equivalence guarantees require separate qualification.

## Source-bound outcomes and direct scan settlement (unreleased)

A failed final source check no longer replaces an existing failed or skipped
outcome with partial status or a different headline. The original errors and
unresolved spending metadata remain; the source problem is an additional
warning. Usable completed or partial work still becomes partial when its source
cannot be verified.

Source-bound result objects may add `data.sourceCheckCurrent`. True records a
successful final check against that operation's captured source content; false
records an unsuccessful check. Missing means unrecorded, not true. This is not
a coverage, finding-validity or standalone Git revision guarantee. Exact context
checks retain their additional recorded-revision checks and no longer infer
source currency from the tool outcome. Strict data readers should permit the
additive field. Historical results are not rewritten.

Direct `cargo-audit:scan` and `iac-scan:scan` now settle source verification
before committing findings and final run status. Positive and empty changed-source
results remain partial. Existing inspection limits, normalized observations,
selected-directory rebasing, tool ids and input options remain. The shared
prepared dispatch path applies the change in shell and headless execution.

Scan and Report now say scope is `not recorded` when a typed Scan coverage
receipt is unavailable. A workspace target alone does not establish the scope
that an earlier tool inspected. Typed receipts continue to supply their recorded
scope. Other adapters, persistence-fault timing and full coverage guarantees
require separate qualification. No model request, retry or follow-up job is added.

## Direct scanner scope and file coverage (unreleased)

Direct `iac-scan:scan` and `cargo-audit:scan` now publish their own typed Scan
receipts through authenticated correlated tool results. Both publish canonical
`findings.json` snapshots, including empty results, and measured finding deltas.
Requested paths stay workspace-relative. IaC records the selected directory,
enabled rule families and fully inspected files. Cargo records only the selected
`Cargo.lock`; nested lockfiles and source reachability remain outside its scope.

`ScanStageScope` adds optional `inspectedFiles`. Missing preserves the historical
path-only contract. An empty recorded set covers no files. A populated set
restricts path coverage to those exact files. Reconciliation and comparisons use
this membership; successful excluded-file scans cannot retire an earlier signal.
Rust callers constructing `ScanStageScope` literals must supply
`inspected_files: None` for legacy data or the recorded set for new evidence.
`IacScanReport` adds the same optional field. Upgrade strict readers before
opening newly written receipts. Stored historical results are not rewritten.

IaC and Cargo rule-aware comparisons require recorded rule policy. IaC records
its enabled rule identifiers. Cargo's advisory policy remains unrecorded, so an
absent later observation is not reassessed. Completed Cargo jobs retain that
limitation in Scan and Report. Report hydrates displayed Scan receipts directly,
without a prior visit to Scan. Relative paths and inspected-file counts precede
the workspace path in typed scope labels. Unknown resource cost remains unknown.

Direct selected-directory Cargo findings now rebind their file and structural
locator to the workspace, preserving separate identities for different
lockfiles. This agrees with the scoped adapter. Existing unqualified historical
identities are retained, not automatically merged or rewritten. Operators can
inspect source and scope before recording a reversible relationship. No absent
observation establishes a fix or changes a human verdict.

## Auxiliary scanner persistence and routing (unreleased)

Direct `govulncheck:scan` and `codeql:scan` authenticate source before committing
observations and final run status. They publish canonical `findings.json`,
including empty results, using the persisted run identity. Changed source keeps
work partial. CodeQL remains an auxiliary Labs action and cannot complete Scan.
Static indexing is omitted visibly when final source authentication fails.

Selected-directory Go identities become workspace-relative. Its unrecorded
advisory policy cannot establish reassessment from later absence. Historical
identities and human decisions are retained. The registered Go action now reaches
the native executor through shared prepared dispatch. Missing installations fail
actionably without reporting clean coverage or using a model.

Source-bound CodeQL failures name the requested operation while retaining their
original cause chain. Public tool names and input options remain compatible.
No installed-engine usefulness, configurable whole-operation resource ceiling or
module maturity promotion is claimed by these fixes.
