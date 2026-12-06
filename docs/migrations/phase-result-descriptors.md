# Phase-result descriptors and accumulated notes

The phase-result descriptor migration and the additive notes that accumulated beneath it. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Phase-result descriptor migration

`ToolDescriptor` adds `phase_result`, defaulting to `true`. The default is
omitted from serialized descriptors, preserving the identity of unchanged
tools. Rust callers using struct literals must initialize the field; descriptor
builders can use `without_phase_result()` for supporting-evidence tools.
`trace:expand` opts out. Its Prove authorization phase, workspace-write effect,
model requirement and normal JSON output remain intact.

New workflow writers reject known supporting-evidence-only attempts and their
selection. Recovery removes those attempts from the selectable phase projection
while retaining raw v1/v2 events and canonical run history. Unknown historical
tools retain existing validation and visibility. This migration does not accept,
discard, delete or rewrite old attempts and does not select another proof.
The package/file module manifest schema is unchanged.

### Revision comparison disclosure

Run comparison adds `baseSource`, `compareSource`, and `absenceCoverage` to CLI
JSON. Existing classification fields remain compatible. Source metadata includes
the complete recorded Git SHA, branch, dirty state, and available indexed-content
and snapshot hashes. Legacy hashes remain unknown; a dirty flag alone does not
identify a working tree. Hash equality does not establish complete scan coverage.

The shell and CLI use the same coverage check to separate absent findings covered
by a completed engine receipt from findings that were not reassessed. Missing or
partial receipts, missing finding snapshots, and out-of-scope paths cannot prove
absence. Nondeterministic absence never changes a finding's verdict or establishes
a fix. Existing deterministic reconciliation remains a separate compatibility
classification; this change does not add a human-confirmed fix workflow.

### Investigation briefs (unreleased)

`campaign:brief` adds bounded read/save of operator intent through the shared
prepared-dispatch boundary. It is operational, runtime-free, auxiliary and
workspace-scoped. Existing `engagement:aim` compatibility behavior is unchanged.

Accepted brief revisions use existing content-addressed blobs and immutable
target-local revision references. A small head pointer selects the current
revision for inspection. Text is limited to 8192 UTF-8 bytes; serialized
documents to 16 KiB. Saves require the current revision, acquire a cancellable
per-brief lock and refuse overwriting existing revision ordinals. Reading an
exact revision does not require changing an active threat model.

`campaign:study` and `campaign:context-study` add optional `briefRef`. Single,
scope and context-matrix plans retain the authenticated full revision in
`investigationBrief`, covered by the existing plan digest and approval. Plan
reads authenticate this metadata against the immutable object and published
reference. Later edits do not change frozen jobs. Brief selection alone inserts
no text into scanner/model prompts and changes no finding verdict.

`campaign:context-study` adds `useBriefGuidance` (default false). Explicit true
requires `briefRef` and supports inactive repository/file-group context builds.
The declared child option `threat-model:build operatorBriefRef` supplies the
exact reviewed text as priorities/questions and requires a fixed approved
investigation work item at shared dispatch. Whole text remains bounded to
8192 bytes. Context provenance adds `operatorIntent` with its actual reference,
byte count and non-evidence purpose. Source, model, scope, scan conditions and
finding decisions are unchanged. Existing receipts gain optional
`briefGuidance` only when selected; old JSON remains compatible. Rust callers
constructing `ContextStudyReceipt` must initialize the new optional field.

Study, scope and matrix report receipts add optional `investigationBrief`,
omitted when absent. Existing JSON without briefs remains unchanged. Rust
callers constructing report structs directly must initialize the new optional
field; summary struct literals additionally initialize the borrowed optional
reference. Public manifest and module naming contracts remain unchanged.

Context readers add the auxiliary `data.goalState` receipt. It authenticates a
recorded immutable goal reference and text, while retaining
`modelUseVerified=false`. This read cannot independently prove producer model
use, including for imported provenance. Missing guidance leaves the original
context readable. Reports add auxiliary `scope.contextGuidance` and matrix
`scope.caseContextGuidance` fields, with one exact context receipt per case.
No Rust report struct field, dispatch option or stored context format changes
are required. Historical unbound inputs and explicit context omission remain
distinct and never read the current active context.

New root-context matrices add optional `omissionScopeSha256` to
`FrozenContextCase`. It records the comparable discovery scope for explicit
context omission. Shared approval authenticates this projection against the
selected context's root lineage and current scope. Existing condition keys,
job inputs and single/scope-study plans are unchanged. Historical cases without
the field retain their previous comparison behavior; no frozen plan is
rewritten. A root/omission experiment without that receipt needs a new approved
matrix. Rust callers constructing `FrozenContextCase` initialize the optional
field. Scoped or stale context lineages cannot acquire a root projection.

### Bounded secret inspection (unreleased)

`secret-scan:scan` adds `maxEntries`/`max_entries` and
`maxTotalBytes`/`max_total_bytes`, defaulting and capped at 100,000 entries and
512 MiB. Traversal is iterative and cancellable. Reads are contained and reserve
their conservative upper bound, including a growth-detection byte. Finding,
entry, content and per-file caps now produce partial receipts with explicit
coverage gaps; retained findings and mid-scan observations are not discarded.
The existing Scan adapters forward those gaps and share aggregate ceilings.
The tool remains a signal detector with no credential-validation request.

`SecretScanOptions` gains `max_entries` and `max_total_bytes` fields. Rust
callers can use the existing default update syntax. `SecretScanReport` gains
optional `inspection`; direct constructors initialize it. Its additive
`SecretScanInspection` records version 1 limits, traversal count, conservative
content reservations and exclusions. Old serialized reports without this
field still deserialize. Module names, finding identities, raw observations,
manifest schema and public compatibility aliases are unchanged.

### Native secret settings in finite scans (unreleased)

`sast:scan` adds four optional limits: `secretScanMaxEntries`,
`secretScanMaxTotalBytes`, `secretScanMaxFileBytes` and
`secretScanMaxFindings`, each with a snake-case alias. Preparation rejects
these settings when secret scanning is not selected. Existing native per-file
and finding defaults remain unchanged. A prepared job now shares entry,
content-read and finding limits across its roots instead of resetting them
for each root. Separate approved passes still receive separate job limits.

The SAST result adds `data.nativeInspections` and readable inspection receipts.
Each record retains original configured limits and cumulative consumption;
missing accounting stays unavailable. Existing result fields remain intact.
`ScanEngine::inspection_receipts` has an empty compatibility default, so
existing external implementations need no change. The unit
`SecretScanScanner` constructor remains available. Its findings-only interface
now refuses an empty result with coverage gaps, consistent with the aggregate
interface's existing honest-coverage contract.

Finite studies whose every attempt is partial now produce a reviewable partial
Scan result when persisted run receipts agree. Retry-exhausted queue jobs remain
failed and completion counts remain zero. The operator must explicitly
acknowledge partial coverage before Review. Unreadable receipts cannot supply
partial acceptance. Existing selected results and raw observations are retained.

### Stored architecture reader (unreleased)

`x-ray:read` retains its report fields and four artifact references, adds a
declared `target` option and opts out of phase results. Reading stored reports
cannot create accepted Map evidence. Direct library calls without a target or
workspace now fail instead of substituting the process working directory.

All four files are contained regular artifacts with an 8 MiB limit per file;
oversized architecture SVGs now refuse the read. Markdown decoding remains
strict UTF-8. The reader does not assess graph semantics or source freshness.
Cancellation is checked before and after bundle IO; this is not a guarantee of
interruptible individual filesystem reads.

`data.readProvenance` adds explicit unknown generation spend, producer runtime,
model and context, unassessed source freshness and zero reader provider calls.
`data.costUsdExact` is false for stored-report reads. The compatible numeric
zero does not establish the original generation cost. The separate current
reader operation still reports its known zero provider cost. Original tier and
count fields remain recorded report claims, with readable labels and warnings.
No finding decision, severity or confidence is changed by a report read.

### Fleet observation history (unreleased)

Fleet ingestion adds a separate derived observation-history projection. Current
`fleet:findings` rows keep their existing schema and latest-finding behavior;
authoritative per-target findings stores and observations are unchanged. Rebuild
an older corpus with `fleet:ingest` before requesting revision comparisons. An
older corpus remains readable through `fleet:findings` but cannot establish
recorded observation history. A skipped target cannot be compared.

`fleet:diff-findings` reads only the selected target and two recorded SHAs. The
new `maxRows` option defaults to 10,000 and accepts 1 through 10,000. Larger
comparisons or more than 8 MiB of comparison payload fail without returning a
truncated comparison. Ingestion refuses an individual target with more than
10,000 observations or 8 MiB of observation payload; other readable targets can
still be ingested, with a partial outcome and explicit skipped-target warnings.
These are per-target limits, not a global Fleet resource guarantee.

Legacy JSON `lead` values `branch-delta`, `backport-gap` and `both` remain.
Entries add `presence` (`head-only`, `base-only`, `both`),
`matchBasis: source-proximity-group` and `fixStatus: unassessed`. Nearby source
locations are uncertain matches. Observation presence does not establish
introduction, repair, complete coverage or equivalence of scan conditions.
SHA-only Fleet comparisons do not distinguish dirty content or context changes;
the investigation run comparison remains the detailed provenance surface.

All five Fleet tools are operational auxiliary actions with `phase_result`
false. Their execution does not produce accepted Map evidence. Exact tool names,
public aliases, headless dispatch and the compatible `allowanceRef` input remain.
`fleet:findings` now validates its row limit as 1 through 10,000. Scorecards say
critical/high records; legacy JSON count names remain compatible and do not
represent actionability decisions.

### Guided investigation navigation

The default shell journey now stops at Review and offers Report once all ledger
findings have decisions. Normal phase navigation presents Map, Scan, Review,
and the separate Report surface; Report is reachable with Navigate `r` or
`Shift+Tab` from Review. `Esc` restores the exact origin, including a focused
finding's zoom, scroll, and composer draft. `workbench.report` supports keymap
overrides. The Review planner's right arrow uses the same Report entry.

The persisted `WorkflowPhase` enum and its legacy aliases/order are unchanged.
The added `INVESTIGATION_ORDER` defines only supported guided progression.
Historical Prove/Fix attempts remain stored and available through explicit
compatibility views but no longer redirect the default journey. `BuildReport`
is retained for saved-plan decoding and removed from offered phase tasks because
its executor declares the separate Report surface. Module/manifest and artifact
schemas are unchanged. Review queue guidance no longer suggests patch work from
a finding's proof level.


The scope edit union additionally accepts `include-path` with `path`, which
removes exactly one recorded exclusion rule. The whole-repository edit now
preserves explicit exclusions and their reasons. Integrations that intentionally
restore omitted files should use explicit inclusion and accept the resulting
revision. Older version-1 scope records remain unchanged and readable. Rust
callers with exhaustive `ScanScopeEdit` matches must handle the new variant.

The scope edit union additionally accepts `exclude-path` with `path` and `reason`.
It uses the same inventory validation and acknowledgement contract as scope
exclusion. The shell adds `scopes`; existing tool dispatch and scope artifacts
retain version 1. Scope review and acceptance do not compile or start scan jobs.


`pack:scopes operation=latest` is additive and returns `data.review` (saved review
or null). Existing operations and version-1 scope/tree/snapshot formats remain
compatible. Source hashing and blob indexing replace recursive traversal with
one guarded iterative walker and add a 1,000,000-entry ceiling. The producing and
verifying walks retain identical source membership and hash serialization.
Targets beyond a safety ceiling fail without claiming a complete identity.
Source reads use bounded cancellable chunks and aggregate byte limits apply to
actual captured bytes, including growth during a read. Public per-file identity
observer callbacks retain their existing frequency.

The shell study form adds **Discovery engines** before Source and context.
Existing keyboard automation selecting later rows must account for this new
row. The picker edits a study-local `taskMode`/`tasks` draft through the shared
scope capability check. No tool names, options or persisted formats change.
Applying identical choices keeps the saved plan; changed choices require a new
plan while retaining investigation accounting. Unsupported saved choices remain
removable, and exact source/dependency/allowance admission remains in prepared
dispatch. This surface does not establish scanner usefulness or complete the
multi-scope/model-backed monorepo workflow.

The same picker offers an explicit local repair when stored `paths` conflict
with an accepted `scanScopeRef`. `x` clears filters in the draft, `a` applies and
Esc cancels. An empty local `paths` list overrides the old stored value without
changing global settings. Applying this change invalidates the study plan while
retaining source/context identity and investigation accounting. No new option or
persisted format is introduced.

OAuth client construction now rejects expired or malformed stored expiry after
a failed refresh. Credential files keep their existing shape; the `expires`
field already required by Rust readiness checks is now enforced by the bridge.
No fallback model, provider or API-key client is selected. `maxOutputTokens`
keeps its option name and default; its description and the context planning
surface distinguish the request from an enforceable output-token ceiling.

Campaign snapshots retain an explicit dispatcher reason first. When absent,
terminal job failures may project a bounded, redacted error from the matching
run metadata. Unrelated tools and live runs cannot supply this reason, and
reading it does not repair or rewrite metadata. Finding-count reads now use the
shared bounded artifact reader and reject escaped run references. Snapshot
fields and stored queue/run formats remain compatible.

Repository-index chrome now names its artifact separately from accepted
threat-model context and retains stale/unverified states. Summary preserves
reading space in small terminals, sizes wide descriptions from wrapped content,
and pages using shared reading geometry. Session-cost copy distinguishes the
current shell's dollar cap from prior investigation usage. No persisted format
or public tool input changes accompany these presentation fixes.

### Findings page queries

`findings:list` adds descriptor-backed `cursor`, `anchor`, and `order` options.
The default order remains `ledger`; `confidence` orders the complete matching
set before selecting a page. Each returned page is capped at 500 rows. Existing
`data.count` and `data.findings` remain available, with additive `data.page`
metadata containing offset, loaded/total counts, order, ledger watermark,
next/previous cursors and parallel finding anchors. Machine offsets are zero
based; interactive ranges are one based.

Cursors are opaque, versioned continuation values bound to the target, query,
policy, ledger revision, matching identities and relevant run metadata. Reuse
the same options with a returned cursor. Changes require a fresh first-page
request rather than silent continuation. Anchors identify a finding in the
active workspace and allow an updated query to keep that finding in view.
Supplying both a cursor and anchor is an error. Existing report/artifact formats
and `FindingListReport` stay compatible; the page API is additive.

### Campaign Stop and interrupted source receipts

The Campaign deck's `K` action now requests Stop from the dispatcher launched
by this shell. It retains the child handle while supervised jobs settle and
partial work is saved. Repeated requests are bound to one dispatcher session;
old requests cannot stop a later launch. Reservations remain in the shared
allowance and incomplete provider charges stay unknown.

New SAST runs persist a call-scoped `source-start-<itemId>.json` artifact before
model work. The updated lifecycle reader accepts this specific source artifact
from its running SAST producer while retaining terminal-only rules for other
artifacts and canonical results. Interruption recovery authenticates the host's
result against the root call. Nested engine results remain absent when they
were never produced. Source reuse verifies the start reference and indexed
content-store objects; changed artifacts fail closed.

Use the updated reader for these new lifecycle records. Existing records keep
their original meaning. Historical interrupted runs without authenticated
start-source or result references are not retroactively rebound or declared
current; inspect them as historical evidence and prepare a fresh plan when
current-source acceptance is needed.

### Reversible finding relationships

`triage:dedupe` now records proposed duplicate relationships by default. It
preserves finding identities, raw observations and finding verdicts. Consumers
should use the additive `relationshipsProposed` and `relationshipIds` fields;
`linked` and `verdictsRecorded` stay zero for this path. `dryRun=true` records
neither proposals nor decisions. The explicit advanced `legacyRekey=true`
option retains the old rekey and duplicate-verdict behavior for compatibility.
Existing historical rekeys keep their meaning and are not undone by this API.

`findings:relationships` reads bounded pages. `findings:relationship` records
`accepted`, `rejected` or `removed` with a required reason and exact
`expectedRevision`. Decisions append versioned `finding-relationship-v1`
metadata through the existing audit ledger. Old readers retain these generic
audit events. Updated readers expose endpoint identities and recorded runs;
human review does not rebind a relationship to later source.

JSON, JSONL, SARIF properties and Markdown bundle manifests add relationship
metadata separately from finding verdicts. CSV columns and external scanner
exports remain compatible and declare that relationships are omitted. The TUI
`relationships` reader, also reachable with `L` from Review, offers proposal
acceptance, keeping observations separate and unlinking with a reason. Its
editor preserves the shell composer and returns failed saves to the note draft.

### Atomic relationship review batches

`findings:relationship-batch` adds a bounded operator review action for one to
fifty exact relationship objects returned by the reader. `relationships`,
`state` and a required `note` use shared prepared dispatch. Full captured
records and revisions are checked again under the existing writer lock.
Acceptance additionally requires the recorded observation endpoints to remain
current. Explicit rejection and unlinking can retain historical endpoints.

Each batch is one `diagnostic-recorded` envelope with subject
`finding-relationship-batch-v1` and versioned `details.records`. Existing
single-relationship events remain unchanged. Readers combine both namespaces;
projection replay restores the entire batch. No finding identity, observation,
verdict or phase-completion field changes.

Migration: upgrade all ledger readers and writers together before using the
new batch action. Builds without this action ignore the batch namespace and
cannot accurately review its relationships. Existing events need no rewrite;
the single-relationship tool remains supported. Keep an upgraded reader when
exporting or continuing a ledger that contains batch decisions.

The TUI uses Space to select, `*` to select the current page, `c` to clear and
`A` to review a captured selection. Pair review, the reason editor and final
confirmation have separate input ownership. A stale selection requires explicit
refresh and review; it never silently rebinds.
Pair review also opens either endpoint's exact finding generation. `G` restores
the captured selection, pair, source side, scroll and shell draft after inspection.

### Source-bound finding group reader

`findings:groups` adds bounded group and member pages over accepted duplicate
relationships. Filters and selected `runIds` apply before grouping. `groupId`
or a nonzero `offset` requires the returned string `expectedRevision`.
The revision binds the target and grouping data; unrelated read receipts do
not invalidate it. `ledgerWatermark` remains an informational receipt. Changed
observations or relationships require a fresh first page. Variants and uncertain
matches remain separate, and group count is independent from finding count.

The additive `selectedRunIds` page field records the selected parent and engine
references. Each member's `matchingRunIds` names its recorded observations in
that selection, while `runId` continues to name the displayed current ledger
observation. Run selection filters history; it does not choose a historical
source snapshot or carry a finding verdict to another revision. Older readers
can ignore these fields, and missing fields deserialize as empty lists.

The shell `groups` command and Review `G` open the existing relationship surface
in group mode. Opening a member and returning preserves its page and selection.
Existing individual Review, artifact formats and verdict contracts remain.
`generation:<positive-id>` is an additive exact observation lookup accepted by
shared finding reference services. It preserves that generation's recorded run;
ordinary fingerprint, prefix and positional alias references keep their meaning.

### Bounded pack inspection and legacy scope discovery

`pack:lint` adds descriptor options `maxWalkEntries` (default/ceiling 100000),
`maxBytesPerFile` (default/ceiling 8388608) and `maxReadBytes` (default 67108864,
ceiling 536870912). Values must be positive. Document reads and iterative
pack/target walks share their respective allowances. Symlink and unavailable
entries are omitted explicitly; failed reads retain conservative reservations.
The additive `data.coverage` receipt distinguishes complete inspection from
partial work and never asserts repository scan coverage. Missing active targets
leave shard existence/count checks partial. Schema errors still fail the tool.

Migration: ordinary pack and shard formats, option aliases and public
`lint_pack` remain unchanged. Oversized documents previously accepted by
unbounded reads now fail; split those documents or use an explicit supported
allowance. Consumers should preserve partial receipts and their limitations.
`pack:suggest-shards` is Compatibility in default discovery, with exact dispatch
and legacy optional scope materialization preserved. Modern reviewed proposals
use `pack:scopes`. Both lint and legacy suggestion retain Map classification
but no longer own phase-completion results.

### Recorded import phase ownership (unreleased)

`recon:import`, `bounty:import-har` and `bounty:import-burp` now declare
`phase_result=false`. Their Scan classification, authorization, exact tool
names, input aliases and existing output/storage formats remain intact. They
supply recorded evidence for inspection and cannot establish local discovery
coverage or a selectable Scan result. Existing phase-result recovery retains
raw historical attempts while filtering known supporting-only tools.

The shared imported-evidence predicate adds canonical HAR/Burp UUID run IDs
to the existing reserved ledger-import namespace. Completed historical import
receipts also respect descriptor result ownership, even when labeled Scan.
Imported observations remain Review-readable but cannot supply the legacy
local-discovery checkpoint. The
existing `is_ledger_import_run_id` public helper is preserved.

Literal import paths retain leading/trailing filename spaces; whitespace-only
paths still refuse. JSONL imports check cancellation before reading and between
records. Record-processing failures disclose that earlier saved evidence may remain and preserve
the cause. Import is not atomic, and these checks do not interrupt an ongoing
bounded file read or SQLite operation. HAR/Burp and XML cancellation remain
unqualified. No active network request is introduced.
