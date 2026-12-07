# Map context, architecture, and threat-model artifacts

Saved context, architecture diagrams, threat-model drafts, and Map result identity. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Setup context drafts after restart

Setup now captures supplied options through shared descriptor validation before
freezing context work. Stored global runtime-role settings remain in their
operator configuration instead of becoming unknown threat-model options after
restart. Canonical aliases, explicit overrides and workspace policy checks are
preserved. Shared context-study preparation applies its finite-action defaults
before approval. This repair selects no model, allowance or additional job.

## Literal diagram links and exact finding filters

On Unix, `findings:list` `filePaths` and shell `files:[...]` filters now keep
literal backslashes distinct from directory separators. A query for `src/a\b.rs`
no longer matches `src/a/b.rs`. Windows keeps native separator equivalence, and
leading `./` remains accepted. Existing findings and decisions are not rewritten.
Queries that relied on the former Unix alias must supply the intended recorded
path explicitly. No schema or option migration is required.

Diagram finding links and scoped planning now share lexical containment checks
and preserve the same native filename spelling. A path match can include saved
revisions; it does not establish current-source equivalence or a finding verdict.

## Boundary context reading order

Boundary-context detail now leads with the association and preparation state,
including at forty columns. Full names, notices, exact context/source receipts
and guidance remain readable below. This is presentation only; public options,
stored artifacts, approvals and accounting need no migration.

## Authenticated partial context recovery

Generated partial context can be inspected and handed to Map when its finished
typed run, tool call, recorded input and exact immutable revision authenticate.
A failed queue entry remains failed; recovery grants no retry, call or job.
`campaign:context-map` adds `data.mapOutcome` and preserves partial outcomes
requiring explicit acknowledgment. Unauthenticated historical jobs remain
unavailable rather than receiving guessed inputs or substitute context.

Recorded grounding leads the context readers. Diagram details show quoted
direct source files, and scoped actions consume those references through the
existing checked planning boundary. Public options and stored schemas need
no migration.

## Context catalog phase ownership

`threat-model:models`, `threat-model:revisions` and `threat-model:diff` now declare
`phase_result: false`. Their receipts cannot bypass fresh Setup or become a
selectable Map result. Recovery excludes known catalog-only phase attempts from
the phase projection and preserves raw history. Actual context artifacts still
support investigation resume. Tool names, inputs, outputs and persisted schemas
are compatible. Frozen work bound to an older descriptor digest must be prepared
and approved again before execution; completed receipts and spending remain.

## Bounded general context filename input

General context builds reuse the canonical bounded inventory and add
`provenance.repositoryInventory` schema 1 plus tool-data `repositoryInventory`.
The base-synthesis receipt records the exact filename list, its digest, limits
and exclusions separately from inspected source. Refine retains a historical
synthesis receipt and does not claim a new filename input. Existing contexts and
public options need no migration. Complete enumeration can include bounded
content-prefix inspections; incomplete enumeration still blocks source selection.

The explicit Map control opens an authenticated already recorded result without
another tool run, including when Activity auto-open is disabled. Background
completions retain focus ownership and Map acceptance remains explicit.

## Complete large diagrams

The TUI no longer drops nodes or flows after the first 64 valid elements of a
saved context. Existing context storage limits remain in place. Selected nodes
and boundaries bring their connected flow endpoints into the visible zone pages,
and stacked arrows preserve source-to-destination direction when selection
changes zone order. Existing artifacts, public tools and schema need no migration.

## Local architecture corrections

`threat-model:revise` retains its exact-reference and pointer/text contract and
adds operator edits for component names, roles and trust zones, flow descriptions
and existing-component endpoints, and boundary names and descriptions. IDs,
evidence, scope and source provenance remain protected. New values must satisfy
the shared field constraints; ambiguous or unsupported endpoint IDs are not
offered. Model text regeneration keeps its narrower allowlist.

The TUI offers local role and endpoint choices, complete-value details and an
explicit apply action before review and saving. Browsing, paste and Ctrl+S in a
choice view cannot apply a value or start work. Names use one-line input. Saving
still creates a separate inactive context, with explicit inspection and study
selection afterward. Existing context and checkpoint artifacts need no migration.
Reprepare unstarted revision-edit jobs when their recorded descriptor differs.

## Generated context roles and operator Report choices

New model-generated DFD nodes require a recognized `process`, `external-entity`
or `data-store` role before compatibility normalization. Known spelling aliases
remain accepted. Missing or unsupported roles fail acceptance; legacy imports
and saved contexts retain their existing readers. This validates role vocabulary,
not architecture or finding verdicts. Reprepare unstarted jobs whose descriptor
digest changes with the clarified builder description. No stored artifact
migration is needed.

File-group structured-output rejection preserves the original cause and observed
cost without attempting a repair call. Retained diagnostics remain opt-in and
unaccepted. The failure page names its current state and exposes local inspection.

Saving operator Report choices no longer initializes target Git tracking policy
at the operator home. Containment, no-follow checks, schema version 1 and existing
paths remain unchanged. Existing choices need no migration; no ignore file is
changed.

The Report footer keeps paging visible at 80 columns and labels export readiness
using the same cached-read guard as dispatch. An export declined during refresh
remains visible after loading completes and requires an explicit retry. Nothing
is queued by a declined click. Existing export artifacts and choices need no
migration.

## Complete saved-context comparison

`threat-model:diff` additively returns `data.contextStructure` with schema version
1: complete changed values, exact before/after JSON pointers, matching method,
collection order changes and recognized saved source claims on both sides.
Existing fields, selectors, module names and stored context artifacts retain
their contracts. No artifact migration is required. Reprepare unstarted jobs
whose descriptor digest changes with the updated tool description.

Unique literal IDs match across collection order. Duplicate IDs use explicitly
ambiguous positional comparison; missing IDs remain positional. Added and removed
rows retain complete objects. Missing fields remain distinct from explicit JSON
`null`. Other arrays retain their stored order. Matching context or source claims
does not establish current source, semantic equivalence or finding verdicts.

The study context reader adds Text, Graph, Source and Other comparison views.
Arrows choose a change, paging reads its complete values, and Tab preserves each
view's selection and scroll. Source distinguishes context object references from
recorded source identities. `a` uses the candidate for that study only after a
successful parent read. Comparison and retry make no model requests.

## Evidence-bound architecture context

`threat-model:build` adds `sourcePaths` (`source_paths` alias) for 1 to 256
literal repository-relative files and an exact, non-null `inheritedContextRef`.
This is an inactive, source-only single-synthesis context build through
`campaign:context-study`. It excludes `scanScopeRef` and legacy scope/build
selectors. It neither accepts discovery boundaries nor starts scans. Context
and source must still match their recorded SHA, contents and dirty state.

The additive `provenance.fileContext.receipt` records selected files, actual
excerpts, omissions, inheritance, source identity, model and run. Existing
accepted-group `scopeContext` receipts retain their format. Later selected-text
regeneration of a file context keeps its recorded membership. No artifact
migration is required. Reprepare unstarted jobs if the added descriptor option
changes their recorded descriptor digest; earlier results remain readable.

The diagram `g` action now opens this plan for the displayed immutable context.
Approval and launch remain separate. Unsaved choices require an explicit Stay
or Discard decision before leaving. Job navigation and Back preserve the parent
study and diagram within the session; restart recovers the durable job and
result through campaign history, without restoring spending authorization for
different work.

Exact-file context now reuses the source-bound scope inventory cache. Known
selected members remain usable when enumeration is partial; absent members,
unknown legacy extent and cancellation are still refused. Plans add optional
`sourceInventory`, and file-context results retain `receipt.inventory`.
These additive fields preserve JSON schema version 1 and legacy readers.
Rust callers constructing `ContextStudyReceipt` must initialize
`source_inventory`, using `None` when no extent was recorded. Selected-text
regeneration adds optional inventory evidence without changing its file group.
Source-index persistence now groups at most 128 individual journal events per
sync and projection transaction. Partial projected membership must match its
recorded tree before incremental updates; otherwise full bounded capture is
used. No event or database schema changes are required. The
actual-cap context follow-up
records successful import, approval, generation and restart, with broader UX
qualification still open. Approval also authenticates recorded inventory
metadata against the current receipt.

Evidence-context planning now puts scope, call limits, protected Review capacity,
model and unknown dollar cost on the first narrow-terminal screen. Frozen
evidence and model labels remain tied to the prepared receipt. Draft model
labels respect explicit input precedence. Literal DFD paths are quoted and
inventory byte limits use exact readable units.

Inspected study context now uses the full reader area, with architecture and
source status before longer metadata. Context checks remain visible at compact
and medium widths. Catalog loading preserves the exact revision identity, and
failed checks clear the compact source-match status. Existing context, scanner
projection and artifact formats remain readable without migration.

## Bounded experimental threat-to-code hints

The retained `threat-leads:build` and `threat-leads:read` actions are Labs and
auxiliary. They cannot complete Map or create scan jobs or findings. Their
unused X-Ray dependency metadata is removed; DAG metadata still establishes no
execution ordering.

Build uses the shared bounded repository inventory, then indexes at most 6,000
source files and 16 MiB of prefixes, with at most 256 KiB per file. Inventory and
indexing together stay within the existing 512 MiB inspection ceiling. Read
capacity is reserved before file IO; failed reads retain their conservative
reservation. At most 256 source threats produce hint cards per build. Larger
inputs remain in the original context and are disclosed as unprocessed.

Existing names, paths, card fields and schema version remain readable. Additive
`sourceCoverage` version 1 records bounds, omissions and truncation with path
previews capped at 128 entries. `sources.threatModelSha256` identifies the exact
consumed legacy document. The retained `sources.xRay` array is empty because
this executor does not read those artifacts. Keyword confidence describes
overlap only. Current source equivalence and accepted context are not verified.

Legacy saved cards with no inspection receipt read as partial and unverified.
Headless `run` uses its existing partial-result exit code 4 for these outcomes;
scripts should inspect the recorded status and data. Terminal resource amounts
use KiB/MiB while JSON retains exact bytes.
Malformed or contradictory cards fail explicitly. Invalid inputs and cancellation
before publication preserve prior artifacts. JSON and Markdown use separate
atomic writes; a mismatch after interruption is disclosed and explicitly repairable.
No provider calls are introduced.

Derived context now borrows at most 2,048 DFD rows per kind, inspects at most 32
references per field, and copies at most 4,096 UTF-8 bytes per text field.
Identifiers over 1,024 bytes are omitted, not shortened. Retained cards are
limited to 128 KiB each and 4 MiB together. Additive `contextProjection` receipts
record omissions, duplicate identities and shortened projections. These make
inspection partial; original context and finding decisions stay unchanged.

JSON is the publication commit point. Readers disclose missing, stale or
unreadable Markdown and exclude it from the artifact list. The build descriptor
adds `repairSummary` with default false. Set it explicitly to regenerate only
Markdown from checked saved JSON, even when current context is missing.
This performs no inventory or model work and preserves saved JSON. A Markdown
write failure after JSON commit returns partial with that distinction. The two
files are still separate atomic writes. Passive hint context uses checked JSON
and consumes Markdown only when it matches. No schema version, path or tool
name is removed. Earlier readers can still consume unmatched Markdown; upgrade
producer and consumer together.

## Map source receipt compatibility (unreleased)

`entry-points:extract` and `module-recommender:recommend` add
`data.snapshotHash` and `data.treeHash` to successful results. Both use registered
source snapshots and reject source changes detected during execution. Existing
result fields, module names, options, and the manifest contract are preserved.

Older completed Map attempts may lack a verifiable identity for one or more
referenced runs. The shell now keeps those unresolved results inspectable and
offers a fresh run instead of accepting a result that cannot advance the journey.
Already recorded dispositions remain historical records. Rerun Map against the
current source to create a usable receipt; do not backfill or rewrite old run
identities. See [the module contract](../modules.md#map-result-source-identity).

## Recorded component Map display (unreleased)

Map Summary and DFD now display a recorded named component even when its context
contains no data flows. The display states that relationships remain unknown.
Generated repository-scope placeholders remain empty. Map completion, context
verification and acceptance rules are unchanged; display availability does not
establish complete architecture coverage.

The project context receipt distinguishes document availability from accepted,
awaiting-review and historical status labels. It labels a zero-flow DFD
`components only`. Accepted context remains bound to its exact revision when
another context is activated, including restart.

At 12 rows or fewer, idle Map navigation reserves document space and shows short
reading controls. Draft input, active work and pending decisions retain their
normal controls. No stored artifact, descriptor option or public module contract
changes. No migration is required.

## PASTA draft artifact contracts (unreleased)

- `randori:pasta` now defaults to preserving existing draft files and honors
  `emitFindings=false` for unsolicited bridge findings. To replace a previous
  output directory, explicitly pass `preserveUserEdits=false`; use a new
  directory to retain both drafts. It is an auxiliary Labs Map action with
  Context accounting. Generation does not activate or accept context.
  Declared `maxElements` inputs must be 5 through 500 and `maxThreats` inputs
  1 through 500. Invalid values refuse before model work; these remain prompt
  targets rather than guaranteed output counts.
- `randori:threat-model` remains dispatch-compatible as an auxiliary
  Compatibility reader. Prefer `threat-model:read` with the same `outputDir`
  and `methodology=pasta`. Directory names retain literal whitespace. Additive
  `artifactRead` metadata reports bounded file reads and unverified source
  identity. Bad optional files produce partial output; an unusable primary
  refuses fallback. The legacy model option is explicitly ignored.

### Tracked inventory symlinks

Unix inventory now records known tracked symlinks and non-regular leaves as
visible exclusions, matching the filesystem enumeration policy. Missing or
unsafe paths still produce partial results. Other platforms retain their
strict partial-result behavior. No artifact schema or public tool changes.

### Partial context import and reporting

Current authenticated partial catalogs can support observed-row verification.
The additive verification values `verdict=partial` and
`groundingSource=partial-catalog` retain their reason in `groundingDegraded`.
Complete-set consumers still reject partial catalogs. Partial imports require
`activate=false` and explicit acknowledgment during Map selection.

Investigation receipts add `scope.contextEvidence` with `schemaVersion=1`;
context matrices also add `scope.caseContextEvidence`. Existing fields and
historical receipts are retained. Readers should treat partial verification as
requiring attention, and absent historical verification as unrecorded. No model,
provider, runtime, scan work or allowance is substituted.

Model generation can now use authenticated partial catalog observations with
`activate=false`. Its bounded source projection retains `snapshotCoverage`,
and generated catalog receipts add `status=partial`. Counts describe recorded
observations. Older receipt readers must recognize the new status while
preserving authentication; unsupported readers should refuse it. Complete-set
consumers retain their strict guard. Generated context remains inactive and
requires explicit partial Map acknowledgment.

### Generated-context source receipts in Report

Version-one investigation `contextEvidence` additively includes `sourceContext`
with `schemaVersion=1`, `projection=metadata-only` and `sourceTextIncluded=false`.
Its `scopeContext` and `fileContext` entries retain known source-input receipt
metadata from the exact selected revision. Captured source lines retain their
references but omit text. Missing entries are null; malformed or unsupported
receipts are unavailable. Existing fields and public tool inputs are unchanged.
Readers may ignore the additive field and must not infer complete coverage from
it.


### Fixed-study accounting in jobs

Fixed-study jobs retain the exact plan identity from bounded history and display
shared investigation calls, protected Review capacity and cost availability.
Jobs cost labels identify the plan subtotal. Loading, unavailable and unapproved
accounting remain explicit. The additive read-only Rust
`campaign::load_fixed_study_allowance` API requires the saved plan digest;
existing tool inputs and persisted ledger formats are unchanged. Approval-plan
reads now reject symlinked paths using the existing bounded containment reader.
