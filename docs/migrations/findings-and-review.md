# Findings, evidence, and Review

Finding paths and locations, evidence classification, review decisions, suppression, and review-session recording. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Literal whitespace in terminal evidence

Logs now wraps each message once, preserving printable path whitespace and
complete graphemes across timestamp and continuation widths. Plain output also
preserves internal spaces when wrapping long rows; repeated spaces alone no
longer cause a row to be treated as a column heading and truncated. Existing
control stripping and right-padding cleanup in plain output remain.

Long human-readable rows can therefore occupy additional lines. Structured JSON
results, source identities and persisted artifacts retain their contracts.

## Current review counts across scan passes

Campaign status, the TUI trend, shared confirmed SARIF and the CLI gate now read
recorded decisions against current canonical findings. A carried confirmation
survives a new observation row; a later human FP replaces that confirmation once.
Human priority and exact-row decision scope follow the shared review resolver.
Filtering or paging the Review list does not change workspace trend totals.

Field names and legacy observation-row selection APIs remain compatible.
Previously saved trend-history points may contain observation-based counts and
are preserved. Re-run a current status or export to obtain corrected totals;
old snapshots are not rewritten. Exact zero no longer displays as a negative
spend, and unknown-spend flags remain unchanged.

## Evidence origin classification in reports

Generic `reasoning` evidence now displays as `reasoning assertion`. Explicit
`model-claim-unscored` evidence retains its model-generated classification and
stays excluded from observed-code and capture counts, including when it carries
a filepath or capture reference. The TUI and export projections share the
findings-domain classification. Existing stored observations and human decisions
are preserved.

Workspace JSON/JSONL evidence summaries add `reasoningAssertionCount`.
Its presence identifies the corrected classification in v2 exports.
`modelGeneratedReasoningCount` and its presence flag now describe explicit model
claims; generic reasoning no longer establishes automated analysis. A record
with only generic reasoning uses evidence state `reasoning_assertion`. Treat
this state as an unverified assertion. Strict state consumers must accept the
new value. Existing v2 export markers and finding-store formats are retained.

CSV appends `reasoning_assertion_count` after all existing columns. SARIF adds
`kuzushiReasoningAssertionCount`; Markdown bundle manifests add the matching
camel-case count and their detail text shows the shared origin labels. Rust
consumers constructing `WorkspaceEvidenceExportSummary` with a struct literal
must supply `reasoning_assertion_count` or use `..Default::default()`. Historical
exports keep their recorded counts; inspect original evidence kinds before
interpreting older model-origin or observed-evidence totals.

## Report recurrence and recorded source comparison

The context matrix Report recap shares the case reader's literal location and
severity presentation. Source and allowance precede recurrence; `p` details add
complete observation references. Run comparison derives matching, differing or
unverified content notes from recorded artifacts. Missing content never becomes
known merely because Git SHAs match. Plain output preserves the same meaning.
These are presentation changes; no persisted artifact or public tool migration
is needed.

## Literal finding paths and context matrix evidence

Agentic and generic finding adapters preserve path whitespace. Agentic merging
and prior-identity reuse preserve case and native path semantics. Ordinary v3
producer fingerprints stay stable. New producer and structural identity keys
encode paths changed by legacy normalization with the reserved
`kuzushi-literal-path-v1:` component; real filenames beginning with that tag are
escaped too. Fingerprint and persisted artifact schemas remain unchanged.

Existing records and human decisions are not rewritten. A new observation for an
affected literal path may have a different identity. Do not automatically migrate
an old verdict, repair historical paths by guessing, or treat absence as a fix.
Inspect the exact source and record a fresh observation instead.

Matrix results now show claims and locations before exact case/source and
observation receipts. Narrow paging and End/PageUp retain all evidence; plain
output includes every case. These presentation changes need no artifact migration.

## Review decision write receipts

`WorkspaceReviewDecisionReceipt` adds optional `committedSeq`, the exact event
sequence of the successful decision write. The receipt retains this value even
when reading its source details fails. Its schema version remains 1; JSON
consumers must allow the additive field. Rust callers constructing the receipt
must initialize `committed_seq`, using `None` when an exact sequence is unavailable.
The existing decision-recording helpers still return the same decision IDs.

The TUI acknowledges only that saved write for the same selected generation and
submitted read version. It does not adopt a later projection version. Consecutive
manual decisions can proceed after the operator's own save, while intervening
external decisions and observations still require a fresh read. Historical
observations and prior decisions remain unchanged.

## Literal finding locations

Finding labels quote paths containing whitespace, control characters, colons,
backslashes or quotes. Line numbers remain outside the quotes. Raw finding
paths, identities and exported location fields keep their existing bytes.
Run comparison preserves literal paths in its labels, fallback keys and
possible-match comparisons rather than trimming or collapsing them. Tool
names, options and stored finding schemas are unchanged.

## Discovery retains rediscovered observations

`agentic-sast:scan` no longer attaches the prior-findings MCP server or tells
discovery to suppress known findings. A pass can emit a supported rediscovery;
the existing ledger retains the raw observation and consolidates its identity.
Human decisions remain separate. Explicitly supplied reviewed lessons and the
same run's bounded review context remain available.

The tool description changes with this behavior, so a recorded descriptor-set
condition may differ from an older study. Prepare and explicitly approve a new
fixed plan when the existing plan reports that mismatch. Historical plans,
spending and observations are retained. Tool names, options and artifact
formats are unchanged. Other modules can still use findings tools for their
declared review or history work. This does not change the selected runtime,
provider or model.

## Exact-file finding queries

`findings:list` adds the `filePaths` option, with
`file_paths` as an alias. JSON array entries are literal paths, so commas and
spaces inside a filename remain intact. `filePath` retains its existing
case-insensitive substring behavior. The new exact filter matches any supplied
path, preserves case, and normalizes path separators and leading `./`.

The shared expression grammar adds `files:["src/a b.rs","src/a,b.rs"]`.
Existing CSV tokens and literal bracket values for other keys are unchanged.
Tool filter expressions and typed shell commands preserve literal case and
repeated whitespace inside exact paths.
DFD navigation uses this exact-file query and preserves each observation's own
source history and decisions.

Rust consumers constructing `FindingListFilter` explicitly must initialize its
new `file_paths: Vec<String>` field, or use `..Default::default()`. Existing
stored findings, observations, decisions and report formats need no migration.
Page cursors bind the complete filter. Reload the first page after upgrading;
an earlier cursor is refused rather than reused for a changed query.

## Suppression primitive migration (unreleased)

A unified `SuppressionRule` primitive now backs all muting concepts. Notes:

- New durable store `<target>/.kuzushi/v3/suppressions.toml`. Absent file is a
  no-op, so existing workspaces are unaffected.
- The legacy `<target>/.kuzushi/v3/whitebox-suppressions.json` store is retained
  and compiled into the unified pipeline. `kuzushi suppress` now writes both.
  A later release may migrate whitebox records into `suppressions.toml` and drop
  the JSON store; no data loss in this release.
- No event-log or projection migration: the `SuppressionAdded` /
  `SuppressionExpired` / `SuppressionRemoved` event kinds and the
  `stable_findings.current_status` projection already existed. New payload fields
  are additive and ignored by old readers.
- `Finding.suppressed` is now hydrated from the projection (additive over any
  value stored in finding JSON). This lights up the pre-existing
  `status:suppressed` / `verdict:suppressed` filter tokens and the export
  `suppressed` column/SARIF `result.suppressions[]`.

## Review-session recording (unreleased)

Prospective review sessions are recorded so a later evaluation can ask whether
a trained model would have helped. All three changes are additive; a workspace
that never sets `--review-yield-shadow-model` produces none of them.

- New event kind `review-session-started`. Old readers ignore unknown kinds, so
  a log containing it replays unchanged on an earlier build; a build that has
  the kind but no `review_sessions` table simply projects nothing.
- New projection table `review_sessions`, created by
  `create_projection_schema` on every open (`create table if not exists`), so
  legacy databases gain it without a `migrate_*` step. Projection is keyed by
  `event_hash` and is replay-idempotent.
- New additive column `review_decisions.review_session_id`, added by
  `migrate_review_decision_session_column`. Deliberately **not** backfilled:
  decisions taken before sessions existed genuinely have none, and inventing a
  link would fabricate the measurement the column exists to make.
- `DecisionWrite` gains `review_session_id: Option<String>`, emitted as
  `reviewSessionId` in the `triage-decided` payload. Existing projectors read
  named keys, so old and new events coexist.
- `--review-yield-model <path>` and `--review-yield-mode <shadow|visible>` are
  an interim operator mechanism and a stopgap. They replace the earlier
  `--review-yield-shadow-model`, which was never released; there is no
  compatibility alias, because a flag that implied a mode is exactly the
  guess this pair exists to refuse. Both are shell-only, both are required
  together, and both will be replaced by a `[review_yield]` config section
  with no compatibility shim.
- `--review-yield-mode visible` adds one advisory section to the finding
  detail. It changes no ordering, no filter, no stored artifact, and no other
  displayed value; `shadow` remains silent.


## Exact observation references in Review (unreleased)

Review actions display an existing `open generation:<id>` command for persisted
observations. It reopens the recorded generation within the current workspace,
even after positional aliases change as findings arrive. Unsaved observations
do not receive this action. Later source generations retain separate references
and decision-source disclosures. Public reference syntax, stored artifacts and
alias behavior remain compatible. This does not establish that a finding was
fixed or authorize a new scan.
