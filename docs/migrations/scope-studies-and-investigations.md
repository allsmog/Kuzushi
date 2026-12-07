# Scope proposals, studies, campaigns, and investigation reports

Scope review and acceptance, study and campaign readers, investigation report fields, and assessment allowances. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Recorded scan settings in investigation reports

Study, context-matrix and scope-study reports add optional `scanSelection`.
Each record contains an optional `caseId` and a `parameters` object copied
from the authenticated plan. The recorded subset is `taskMode`, `tasks`,
`semgrepConfig`, `semgrepBinary`, `semgrepJobs` and `semgrepTimeoutMs`.
Every matrix or scope case retains its own values. Missing fields and explicit
nulls stay distinct. Reports never substitute current tool settings or reread
rule-source files. Rule-source contents and the full enabled-rule policy are
not established by these requested settings; completed engine receipts remain
separate evidence of actual work.

Existing plans, digests, approvals and jobs are unchanged. Empty selection
arrays are omitted for compatibility. Rust consumers constructing
`InvestigationReportReceipt`, `ContextMatrixInvestigationReceipt` or
`ScopeStudyInvestigationReceipt` literals must initialize `scan_selection`,
using an empty vector when no recorded selection is available. The borrowed
report summary adds the corresponding slice. Reading or exporting settings
starts no job or provider request.

## Exact observation links in study results

Occurrence rows add optional `representativeObservationRef`, an opaque
`generation:<id>` string scoped to the original workspace. It identifies the
same recorded observation used for the row's representative evidence, even
when another pass or case later reports the same fingerprint. It does not
change recurrence, severity, evidence confidence or a human decision.

Old artifacts are not rewritten. Readers should tolerate the additive field;
when absent, refresh the recorded study results before opening an exact
observation. Do not substitute the latest fingerprint match. Rust consumers
constructing `BatchOccurrenceRow` literals must initialize
`representative_observation_ref`, using `None` when no exact observation is
known. No request option, database migration, plan approval or provider call
is added. Context results offer an explicit findings picker and return from
Review with the selected case and reading position intact.

## Bounded campaign history readers

`campaign:status` adds `data.historyCoverage` version 1. Omitting `campaignId`
now browses a bounded subset instead of promising every saved campaign. Its
limits are 1,000 examined directory entries plus one lookahead, 100 loaded
campaigns and 32 MiB of accounted metadata. Plans and queues are limited to
4 MiB each, optional run metadata to 256 KiB and snapshots to 1,000 jobs.
Existing artifact bytes and job identities are not rewritten.

Consumers must check `historyCoverage.complete`. Omissions, unreadable documents
or limits produce the existing `partial` result and CLI exit 4. Workspace
spending is then a lower bound with `trend.providerSpendUnresolved: true`.
A named plan retains its own charge fields. An unreadable
requested campaign remains an error. Use its exact `campaignId` to inspect an
investigation outside the browse subset. The requested plan digest comes from
that same bounded snapshot.

The TUI shares these limits, keeps partial-history disclosure while inspecting
jobs, and distinguishes an unreadable history directory from an empty workspace.
Unsupported large or malformed documents stay unavailable rather than supplying
truncated job counts. Archived JSON remains intact for external inspection.
No stored-format conversion, plan reapproval or model request is required.

Terminal history and phase projections load through the existing bounded reader
pool. Newer refreshes cancel earlier reads; completion preserves input, selected
job identity and current navigation. Work controls wait for current metadata.
Failed reads retain prior records and qualify spending. CLI and nonterminal
reads retain synchronous behavior. This scheduling change adds no scan worker,
provider request, configuration field or artifact migration.

## Historical supporting source for lesson drafts

`findings:lesson-generate` adds optional `sourceEvidenceFiles`, with at most 16
exact relative paths, and `sourceEvidenceRef`, supplied by study preparation.
The cited file and supporting files share `maxSourceBytes`. All text comes from
the exact confirmed observation's retained snapshot. A changed checkout never
fills missing historical source. Legacy observations that retained only their
cited file disclose unavailable supporting membership.

Prepared studies bind the selection, source omissions and bytes to an
authenticated `lesson-source:` bundle. Changing files, order, origin or the
byte limit requires another plan. Existing studies without supporting files
retain their prior input and approval behavior. Generation receipts add an
optional `sourceEvidenceRef`; old receipts deserialize without it and are not
rewritten. Downstream Rust struct literals must initialize the new optional
field. Lesson state, finding verdicts and explicit context reuse are unchanged.
Reading new supporting-source generation receipts requires this release;
earlier strict readers reject the added field. Existing receipts remain readable
without migration.

The TUI offers `f` for the supporting-file basket before preparation and `v`
for a read-only frozen-source view afterward. The basket identifies the current
path list as a browsing aid. Missing historical paths can be entered exactly.


## Frozen filename selection for scope proposals

`pack:suggest-scopes` adds optional `fileSelection` with `prefix-v1` and
`root-balanced-v1` choices. Omission preserves the earlier prefix sample and
its serialized filename sample. New scope context-study plans explicitly freeze
`root-balanced-v1`; an explicit legacy choice remains available. Existing plans
and approvals are not rewritten.

The new policy selects loose root files first, then balances filename examples
across structural directory groups. It retains the 512-name, 16 KiB filename
and 64 KiB total-input limits. Counts disclose root names and directory groups
that did not fit. Selection reuses the saved inventory and adds no model call,
source read, scan boundary or job. Coverage review still includes omitted names.

The TUI shows the frozen policy and exact option before work approval, and names
the earlier policy when reading old plans. Tool names, stored artifact versions,
module maturity and one-request proposal limits remain unchanged.

## Recorded context in scope review

Generated scope drafts now show their recorded proposal-context revision
separately from context for future scans. The detail retains its full model id
and content digest. A missing historical reference remains unrecorded; reading
the draft does not activate context or accept Map. Stored scope formats and
dispatch options are unchanged.

## Rejected scope diagnostics and manual correction

`pack:suggest-scopes` adds optional `saveRejectedOutput` with alias
`save_rejected_output`. Omission preserves the earlier no-retention behavior;
there is no injected descriptor default. New `campaign:context-study` scope
plans explicitly choose retention unless the operator sets false, and include
that choice in the frozen input. Existing plans are not rewritten.

Retained `rejected-scope-output.json` has schema version 1, at most 16 KiB of
candidate text, an original byte count, completeness and a bounded failure
reason. Partial output remains readable but cannot enter the recovery action.
The file can contain sensitive text and stays separate from valid revisions.

`pack:scopes` adds `operation=recover` and optional `recoveryRef`. Together with
`draft`, these authenticate one failed campaign's retained output, current scope
head and source before saving an unaccepted revision. This starts no model
request and preserves the failed job and consumed allowance. Exclusions and
shared discovery must match the original draft.
Subsequent scope-backed study planning retains the failed producer's original
investigation and spending through authenticated run accounting, including after
acceptance or boundary edits. Missing or foreign accounting is an error, not a
new allowance.

Scope revisions add optional `correction` metadata, omitted when absent. It
records the failed output reference, model/context and corrected-draft SHA-256;
the retained artifact hash remains its existing typed content hash. Old records
remain readable without conversion. No old rejected response can be recovered
unless its text was retained.

Older binaries that reject unknown revision fields cannot read new correction
records. Upgrade readers before using recovery; the original revisions remain
unchanged for historical reading. This does not rewrite a saved old plan.

## Recorded execution status in investigation reports

Investigation attempt receipts add optional `runStatus`, read from the saved run
metadata without repair. It remains separate from `scan`, which is the engine's
phase receipt. Cancellation can be known even when no engine outcome exists.
TUI attempt history now names recorded cancellation, interruption or failure
rather than presenting those executions as missing outcomes or successful scans.
Missing or malformed run metadata remains unknown; names never imply a status.

JSON, JSONL, SARIF and Markdown investigation receipts include this additive field
when recorded; schema version 1 remains. Old receipts and unknown status values
remain readable. Consumers constructing the public Rust
`InvestigationAttemptReceipt` must initialize `run_status`, using `None` when no
recorded metadata is available. Re-export to obtain recorded statuses in new
reports. Stored historical exports are preserved.

## Bounded duplicate proposal inputs

`triage:dedupe` keeps its name, existing result fields and reversible proposal
behavior. Five additive advanced options govern ledger preparation and supplied
source: `maxLedgerObservations` (10,000), `maxLedgerBytes` (8 MiB),
`maxLedgerReadMs` (10,000), `maxJudgePromptBytes` (128 KiB) and
`maxConfirmationBytes` (256 KiB). Matching snake-case aliases are supported.

Excess ledger or metadata prompt input now refuses before inference instead of
materializing the entire history. No observation is removed or silently omitted
from that read. A successful candidate selection discloses whole-file buckets
omitted by `maxCandidates`. Confirmation source reads share one invocation-local
allowance, reject symlinks, retain literal paths and report current-file digests.
Unavailable source, missing citations or oversized confirmation prompts drop the
proposal without a confirmation request. Failed source reads conservatively
retain their allowance; unknown bytes remain unknown.

`maxCandidates` values below two now select no complete duplicate bucket; the old implicit increase to two is removed.

New JSONL imports also preserve literal file aliases in findings and evidence.
Previously imported rows are retained as recorded. Replaying a completed import
keeps its old run; it cannot recover stripped characters. If original payloads
exist, use a separately reviewed import with a distinct tool label to record
corrected observations, and review their relationships explicitly.

Ordinary ledgers need no schema migration. Existing exports and full-history
readers are unchanged. Automatic dedupe prepasses use conservative defaults;
revise these limits through a separately reviewed `triage:dedupe` action.
Previously frozen work may need a fresh plan because declared defaults are part
of prepared input. Existing approvals do not authorize revised work or spending. Malformed model output fails without an automatic repair request.


## Architecture input in scope proposals

Scope proposals now include the selected context's canonical `systemContext`
overview alongside the existing legacy overview, DFD and entry-point projection.
The architecture projection remains bounded to 8 KiB and the complete proposal
input to 64 KiB. Saved limitations distinguish omitted context from selected
sections omitted by size. No global active-context substitution is introduced.

Scope review puts recorded input facts before long membership and source
receipts. Drafts advertise acceptance, and multiline Map summaries keep their
paragraphs. Public options and persisted schemas are compatible; historical
proposals retain their original limits and prompt hashes.

## Study outcome wording and refreshed receipts

Human study summaries distinguish completed work, an optional severity cutoff
and proof. An unconfigured cutoff no longer says security is disabled. Findings
precede equivalence metadata; requested SARIF export status remains visible.
Stored gate schema, status values and exit behavior are preserved.

The in-process `FindingPageSnapshot` adds `study_gate_error`. Consumers should
surface it when an optional severity receipt cannot be authenticated. Finding
membership and its cursor remain usable; a stale assessment is not reused.
The TUI warns while retaining triage, and background refresh retains valid
receipts. Strict standalone batch reads keep rejecting invalid receipts. Existing
artifacts need no migration.

## Investigation reader footers

Lesson, relationship, diagram, comparison, saved-result and Activity readers,
plus fixed-study views, use the existing investigation footer. Source warnings,
operator ceiling, attention, conflicts, scope, work, cancellation and allowance
remain; shell routing and notification diagnostics stay on their configuration
and diagnostic surfaces. Secondary readers retain phase orientation. Legacy
campaigns keep their existing footer. No artifact or option migration is needed.

## Study reads during startup

Batch and finding-page readers distinguish an unpublished current-attempt receipt
from malformed or unauthenticated evidence. Required artifact errors add the
typed `run_artifacts::RunArtifactMissing` without changing their display text.
Study readers add `findings::BatchReceiptPending` for the bounded startup case.
Existing successful results and artifact formats remain unchanged.

The TUI preserves loaded findings and drafts while showing pending receipts. It
waits for a later store update or explicit refresh without polling the same read,
and never credits completed work without its receipts. Existing plans and saved
artifacts need no migration.

## Scope context provenance in reports

Scope-study investigation receipts add `scopeProposalRef`,
`inheritedThreatModelRef` and `contextSelections`. These fields retain the exact
accepted scope revision and the operator's common, local and omitted context
choices from the existing frozen study. Existing fields and saved study formats
remain unchanged. Re-export older reports to include the added provenance.
Rust callers constructing `ScopeStudyInvestigationReceipt` must initialize the
three new fields from the authenticated scope-study receipt.

## Literal scope paths

Explicit `StringList` JSON arrays and quoted operator entries now preserve
leading and trailing spaces in each string. Empty strings remain invalid.
Comma-separated shorthand retains its existing trimming behavior. Use arrays
or quoted entries for filenames with spaces at either end or literal commas.

Scope forms, scanner path resolution, accepted-scope dispatch and full-mode
scope-file lines preserve those names too. Blank scope-file lines are skipped;
nonempty lines are literal paths. Tool names, aliases and artifact schemas are
unchanged. Reprepare and approve a new plan if the updated path option
description changes a recorded descriptor digest. Failed jobs from an older
plan remain failed until an operator approves new work.

## Optional assessment allowances and discovery tiers

The four model-backed `shinsa` assessment actions now require an approved
Discovery `allowanceRef`, or a matching inherited Discovery binding, through
shared prepared dispatch. An artifact-write approval alone grants no model
capacity. Requests use the selected model, supplied bounded snippets and no
agent tools. The Rust executor retains its explicitly authorized report writes.
Assessment and framework-list actions remain auxiliary and create no Scan
checkpoint. Findings and report artifacts retain their existing paths.
Action names, existing options and artifact paths remain compatible; callers
must supply the additive allowance reference before model work.

The optional `shinsa`, `tob`, `vuln-scout` and `prompt-armor` families remain Labs
when configured. Configuration establishes availability, not Core readiness.
Use `tools --all` or `modules --all` to inspect their maturity. Exact dispatch is
retained. `deep-audit:run` is a hidden Compatibility action with an independent
executor, rather than an equivalent alias for the supported Review path.
