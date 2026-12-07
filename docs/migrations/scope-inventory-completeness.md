# Scope inventory completeness and accumulated notes

The scope inventory completeness clarification and the additive notes that accumulated beneath it. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Scope inventory completeness clarification

`pack:scopes` derives `coverage.enumerationComplete` from the inventory's recorded
enumeration receipt. Content prefixes can coexist with complete file enumeration;
they still set `inventoryLimited` and require explicit inventory-limit
acknowledgement before new acceptance. Missing legacy completeness fields mean
unrecorded enumeration, not complete coverage. Such inventories remain readable
and require the existing acknowledgement for new acceptance. Earlier acceptance
records retain their recorded state; source and membership gates remain in force.
No tool option or artifact schema changes. Clients must keep enumeration and
content-inspection limits separate.

- Findings add accepted-scope filters: `scopeId` (`scope`, `scope_id`) and
  `scopeRecord` (`scope_record`), with `scope:` and `scope-record:` expressions.
  CLI `findings` adds `--scope` and `--scope-record`. Scope-filtered JSON adds
  `page.scopeFilter`; unfiltered CLI JSON is unchanged. The accepted-scope
  browser opens this historical view with `v` or its searchable action menu.
- Membership uses authenticated recorded requests and exact accepted records,
  including older matching observations behind current consolidated rows.
  Missing metadata is partial, not zero history. Scope, run, study and source
  constraints apply to the same observation run. The reader refuses more than
  4096 candidate runs; narrow with `run:` or `batch:`. No discovery starts.
- Existing ledger, scope, plan and allowance artifacts are unchanged. Reload
  the first findings page after upgrading because continuation cursors bind the
  extended query. Rust exhaustive `FindingListFilter` and page metadata literals
  must initialize the additive scope fields or use constructors and `Default`.

- Newly prepared scanner context includes the selected system overview, capped
  at 200 Unicode characters with exact truncation notices in its preview.
  Existing frozen projections and approved jobs retain their recorded bytes.
  Prepare and approve a replacement plan to include the overview in future work.
  Artifact formats are unchanged.

- Scope-study receipt reconstruction preserves a frozen scanner projection only
  when its context reference matches the restored common selection. Changing an
  override back to inheritance can prepare a new plan without changing prior
  jobs, approvals or accounting. Artifact formats are unchanged; no migration is
  required.

Report retains a labeled previous read during refresh, requires current data
for export, and keeps repeated metadata in `p details`. Its
qualification has 212 focused passes,
a workspace build, ten passing gates and J121 with 170 machine passes, zero
failures and 108 capture pairs. Twelve final terminal-cell replays were
inspected; eighteen human judgments remain open. All broad milestones stay
open. Publication stays a draft on main, with no new live model request.

- Scan and Report scope labels reflect the viewed page instead of a pinned
  Review finding. Screen context binds viewed run groups and discloses prompt
  truncation. Report uses the same OAuth selector as approval while retaining
  the stored identity in details. Persisted formats are unchanged. The existing
  attempt-receipt type is available through the workspace facade.

- Source-qualified human review retains the cited location and captured
  commit/content identity through verdict, reason and confirmation, including
  narrow terminals. Plain output keeps full location metadata. Missing Git or
  dirty state remains explicit. Decision artifacts and save-time source guards
  are unchanged; no migration is required.

- Map/Scan/Review chrome shows shared investigation call consumption across
  background workers and resumed sessions. The asynchronous reader authenticates
  viewed run bindings and rejects conflicting investigations. A narrow footer
  keeps the call counter visible; the wide rail and plain output retain protected
  Review, unsettled calls and qualified dollars. No persisted format changes or
  migrations are required.

- Partial Scan separates distinct findings from observations when a canceled
  parent has no completed stage. Count labels retain their units when wrapping.
  Selected Scan receipts and findings stay visible across terminal resize;
  pending decisions keep priority. Public artifacts and finding decisions are
  unchanged.

- UAF compiler selection now reaches navigation through a bounded private copy.
  `compileCommandsPath` keeps workspace-read semantics. New
  `externalCompileCommandsPath` (`external_compile_commands_path`) is an explicit
  external read, forbidden in workspace-stored options. The two options are
  mutually exclusive. Source and prepared JSON each have an 8 MiB ceiling and
  at most 100000 commands. Invalid configurations fail before model work.
- Matching helper API and health are checked before model requests. Rebuild or
  install the complete matching binary bundle. MCP navigation/metadata schemas
  add optional `compileCommandsPath`; old direct requests retain default lookup.
  Explicit selection disables repository config and driver probing while
  retaining the read-only process sandbox.
- UAF output adds optional `compileDatabase` identity and a compiler receipt in
  Replay Inputs. Source/prepared hashes identify distinct byte sequences;
  command contents and the model prompt are omitted. Old JSON defaults the
  receipt to absent. Rust `UafHuntReport` literals add `compile_database: None`
  for legacy data. Ordinary teardown removes private copies; crash reclamation
  and full restartable compiler input remain unqualified.

- `uaf-hunt:hunt` is auxiliary Labs Scan work and cannot complete Scan. Its
  exact name, JSON pair controls and artifact paths remain. Local helper I/O
  now enforces the selected deadline and cancellation, fixed frame/reply bounds
  and bounded cleanup. Repository errors and missing navigation return partial
  outcomes, with matching partial finding-run history. There is no automatic
  helper restart after transport failure.
- UAF options now declare their actual defaults and ranges: `maxAgentSteps`
  1..400 (120), `clangTimeoutSecs` 1..300 (60) and `maxFindings` 1..500.
  `max_agent_steps` and `clang_timeout_secs` are declared aliases. Shared dispatch
  refuses out-of-range values instead of silently clamping them. Existing
  requests using larger values must choose an explicit supported limit.
- UAF output adds `repoToolCalls`, optional `firstRepoError`, `maxAgentSteps`,
  `clangTimeoutSecs` and `localIoLimits`. Old serialized reports load defaults;
  Rust callers constructing `UafHuntReport` must initialize `repo_tool_calls`,
  `first_repo_error`, `max_agent_steps` and `clang_timeout_secs`. Summary copy is
  compact; `data.target` retains target identity. Explicit compiler-database
  input recovery and full source grounding remain unqualified. These controls
  do not qualify the experimental detector.

- Shared bounded source prefixes retain exact UTF-8. An incomplete code point
  at a truncated prefix boundary is omitted without inserting replacement
  characters; invalid UTF-8 source is excluded explicitly. Raw inspected bytes
  still consume the budget. Files ending exactly at the read limit are no
  longer falsely labeled truncated. Version 1 coverage adds
  `includedSourceTextBytes` and `incompleteUtf8PrefixBytes`; existing fields
  and complete-coverage semantics remain unchanged.
- Standalone invariant context accepts the gatherer's `data` up to 4 MiB,
  replacing the 128 KiB envelope limit that rejected normal default output.
  Frozen model input contains selected `id`, `filePath` and `startLine` anchors
  plus separately captured source. Lexical annotations, packs and caller
  coverage metadata are omitted explicitly. The 80 KiB prompt limit, request
  count, source limits and approval requirements are unchanged. Consumers of
  `frozenInput.surfaces` must use anchor fields; the original gatherer output
  remains unchanged and retains its complete bounded annotations.

- Investigation receipts add `reviewDecisionCounts`, separating confirmed,
  historical `toFix`, rejected FP, suppressed, deferred and accepted-risk
  decisions. Counts reuse effective decision and source-applicability checks;
  decisions needing reassessment remain pending. Existing `reviewedCount`,
  `confirmedCount`, finding rows, decisions and severity fields are retained.
  This is additive to version 1 report outputs; historical artifacts are not
  rewritten. Rust callers constructing `InvestigationReportReceipt`,
  `InvestigationReportEvidence` or `InvestigationReportSummary` must initialize
  `review_decision_counts`. `WorkspaceReviewCompletion` adds `decisions`.
  Report's header and footer use the selected study or workspace-history
  projection, with explicit loading/unavailable states and FP/deferred totals.
  `load_workspace_review_summary` reads full workspace export membership on a
  read-only ledger snapshot, separate from the selected Scan and list filters.
  A missing ledger is empty without creation; damaged ledgers remain errors.
  Report `r` refreshes its reads and preserves choices.
  Reads carry the last observed ledger watermark. Missing or older known
  ledgers fail without creation; an unknown fresh ledger may still be empty.


- Standalone systems stages are no longer expanded into the bundled systems
  engine through `sast:scan tasks`. The deprecated values
  `systems-hunt:systems-context-gatherer`, `systems-hunt:systems-invariant-extract`,
  `systems-hunt:systems-trigger-synth`, `deep-semantic`, `deep-semantic-hunt` and
  `systems-hunt:deep-semantic-hunt` now fail before admission with exact-action
  planning guidance. Standalone tool names remain. Existing plans are not
  rewritten or widened. Canonical legacy bundle names remain explicit opt-ins;
  the trigger-generating workflow is outside this source-only investigation.

- `chrome-rce:review-trigger` now produces auxiliary Labs Map review hints
  from committed path changes. It no longer inserts vulnerability findings or
  completes Scan. The action name, `diffBase` alias, `count`, `changedFiles`,
  empty `findings` and nullable `persisted` fields remain; consumers that used
  path-derived findings must read `reviewHints` instead. `countKind` identifies
  the hint count. Existing historical findings and decisions are unchanged.
  The shared descriptor adds `maxChangedFiles`, `maxGitOutputBytes` and
  `gitTimeoutMs`. Comparison records the requested base commit, actual merge
  base and HEAD separately. Dirty, staged and untracked content stays excluded.
  The prior implicit scanner prerequisite is removed. Git work has one deadline,
  cancellation, explicit capture limits, NUL framing and selected-target paths.


- Hidden `taint-iris-next:hunt` is now auxiliary Labs Scan work, matching the
  experimental decomposed discovery action. Exact dispatch, options, default
  mode and legacy data status strings remain available. Neither deterministic
  planning nor model candidate output can complete Scan. Invalid model output
  remains a failed result and failed finding run even when the operator opts
  into retaining deterministic review candidates. Candidates, errors, retry
  counts and cost uncertainty remain visible. Historical receipts are unchanged.


- Narrow Replay results lead with saved output rather than repeating the
  summary before it. The complete saved summary remains below the output;
  recorded bytes, wide receipts and plain output are unchanged. Cost labels
  keep exact, estimated, lower-bound and unavailable states. Requested scope
  is explicitly labeled `Scope` in compact and rail summaries.
  Large submitted commands fold in Logs. `z` opens the reader and `c`
  explicitly shows or folds command text, with independent reading positions.
  Normal typing, durable command history and plain output remain complete.

- Standalone `systems-hunt:systems-invariant-extract` now drafts unverified
  safety assumptions as hidden auxiliary Labs Map work under Context allowance.
  It requires explicit `context` data from `systems-hunt:systems-context-gatherer`;
  implicit collection is removed. The tool name and `data.invariants` fields
  remain compatible. `maxInvariants` and `maxSourceBytes` are additive limits.
  Legacy pipeline controls remain declared for compatibility but explicit or
  stored values fail with migration guidance. The standalone path uses one
  tool-free request, retains selected reasoning when no override is supplied,
  validates literal source quotes and never repairs malformed model output.
  Result and authenticated supplied Inputs are separate Replay documents.
  Drafts accept no context, import no findings and complete no phase. Bundled
  research paths remain unqualified and are not covered by this migration.

- Observed model-backed nested dispatch retains optional version 1
  `inherited-allowance.json` after checking ledger identity and before admission.
  It records the offered grant reference, accounting run and work category;
  original `input.json` is unchanged. Retention grants no work or provider call.
  Replay labels inherited grants separately and attributes counts to the
  accounting run rather than claiming isolated child charges. Missing legacy
  metadata remains not recorded; damaged or missing retained bytes are
  unavailable, with no fallback to cached grant data. `RunRequestContext` adds
  `allowance_origin: RecordedAllowanceOrigin`; Rust callers constructing that
  reader value must set its origin. Existing artifacts remain readable.
  The new optional leaf reserves label `Inherited accounting context` and kind
  `json` in the manifest contract. Custom artifact producers should use their
  own filenames for unrelated data.

- Internal `taint-iris-next:codeql-db` now requires an approved Context
  allowance before model-backed preparation. Its existing explicit repository
  execution consent is separate: neither approval substitutes for the other.
  It is auxiliary Labs Map work and cannot complete Map or Scan. The action
  operates on the whole bound target; accepted discovery membership is not
  supported. Its exact name, prompt override and existing options remain;
  canonical `allowanceRef` is additive. Existing results remain readable.
  Deterministic `codeql:create-db` retains its separate runtime-free contract.
  Options now includes the shared descriptor purpose in scrollable detail and
  plain output, keeping the selected option value first.

- Model-backed nested dispatch now requires the child's work category to match
  its inherited allowance binding for read and workspace-write actions too.
  Context or discovery work cannot consume a parent's protected Review capacity.
  Correctly categorized nested work keeps the existing runtime wrapper, with no
  additional reservation until a provider request. Model-free work is unchanged.
  Callers that relied on borrowing another category must plan and approve the
  child work explicitly. Tool names, option schemas, stored artifacts and models
  are unchanged.

- Deep discovery retains `prepared-model-input.json` before runtime entry.
  Its version 1 envelope records `runId`, `tool` and the existing input data,
  with a 1 MiB encoded limit. Failed and canceled receipts and recovered
  interruptions expose its authenticated document in Replay Inputs. Retention
  does not prove provider delivery, cost or completed discovery. Retention
  errors stop the request; a new request needs a new run identity. Existing
  results and public tool/manifest contracts remain compatible. Other tools
  do not acquire prepared-input retention implicitly.

- Deep discovery now binds stored observations to the original authenticated
  workspace snapshot and retained full cited-file bytes. Insertion uses captured
  bytes for evidence, grounding and identity hints; later working-file edits
  cannot replace them. The additive `publicationSource` receipt reports the
  captured source and byte limit. New descriptor option `maxSnapshotBytes`
  defaults to 16 MiB, with a 512 MiB aggregate ceiling and 64 MiB per-file safety
  ceiling. This limit is separate from model input prefixes. Capture failure
  withholds candidates, retains the paid request and starts no retry. Legacy
  insertion remains available for other adapters; those paths are not yet
  migrated. Shared grounding preserves literal filename whitespace at entry.

- `systems-hunt:deep-semantic-hunt` is Labs source-only Scan work under Discovery
  allowance. Explicit selected `cwes` replace implicit model class selection.
  Existing aliases remain; new `maxSourceBytes`, `scanScopeRef` and `scanContextRef`
  use canonical preparation. Effective source defaults remain 80 files and 2048
  bytes/file, now with an explicit 160-KiB total limit. `maxFindings` defaults to
  ten and excessive output fails without repair. Unsupported stage-only settings
  remain declared but refuse explicit or stored values; remove them before use.
  Missing ledger, model or matching active target fails before inference.
  Exact scope/context, frozen input, unknown cost and publication state are
  retained. Legacy threat context requires import or explicit omission.
  Report fields remain compatible. Inert artifacts now use a run subdirectory
  under `artifactDir`; consume returned artifact paths. Their additive
  `verificationStatus` is `unverified-source-only`; legacy `corroborationStatus`
  remains an engine label and does not establish independent verification.
  Structured evidence uses additive `model-claim-unscored` and
  `source-citation-unscored` kinds. Their legacy confidence value is a zero
  placeholder; readers should label them unscored. Existing kinds retain their
  confidence semantics. Model claims are excluded from source-citation trust.
  Literal source filenames retain whitespace rather than binding another path.
  Detected source drift retains unpublished candidates in the result instead of
  importing them against changed source. No tool, source execution, exploit,
  reproducer, patch or follow-up job is generated.

- `systems-hunt:deep-semantic-cwe-select` is auxiliary Labs Map planning under
  Scope allowance, with optional findings storage and no phase result. It honors
  declared source limits through shared bounded inventory. Defaults are 80 files,
  2048 bytes/file and 160 KiB total. New `maxSourceBytes` follows shared
  preparation; existing `thinkingLevel` keeps the selected runtime setting
  when omitted. Selected discovery scopes are unsupported.
  One tool-free model turn is requested with no output repair. Malformed,
  excessive or duplicate classes fail honestly. Frozen inputs, source checks and
  coverage are retained. Unused legacy options remain declared but reject
  explicit or stored values; remove them before standalone proposal work.
  `data.cwes` retains its shape. Unknown `data.costUsd` is omitted by shared normalization; use
  `observedCostUsd` for the observed subtotal and `costUsdExact` for completeness.
  The exported `DeepSemanticCweOutput` Rust fields are unchanged. Its legacy
  numeric cost remains an observed subtotal, qualified by `cost_usd_exact`.
  No model fallback, scan job, finding, module removal or manifest change is added.

Replay keeps its heading and row position visible during scrolling. Narrow
footers retain Tab, paging, Escape and the current interrupt control, including
active cancellation and notice dismissal. Exact saved diagnostic duplicates
are folded only in the focused presentation. Plain receipt ordering, source
artifacts and dispatch behavior remain unchanged.

- Replay adds a focused saved-output view for healthy, single matching results.
  Tab returns to the full receipt with separate retained scroll positions.
  Compound work, missing metadata and unavailable correlated evidence retain
  their fuller presentation. Reading starts no jobs or provider requests.
  The selected artifact is hydrated asynchronously and authenticated against
  its producing item, digest, declared byte/line counts and status. Oversized
  or unreadable output is explicit. Limits are 4 MiB encoded, 512 KiB per text
  field, 10,000 safe rows per text field, 256 messages per diagnostic list
  and 4 MiB of safe display text overall. Existing semantic
  projections keep their twelve-line limit. New additive Rust APIs are
  `run_artifacts::{RunResultDocument, single_result_artifact,
  decode_correlated_result_document, load_correlated_result_document}` and
  `SafeText::document_lines`.
  Terminal display retains whitespace and long Unicode text while applying
  existing redaction and escaped controls. One authenticated document is shared
  in memory; reopening retries a failed read without running the tool.
  Stored results are unchanged.
  Older notices yield to a new confirmation without deletion; newer alerts
  stay visible, and cancel restores the earlier notice. Catalog draft results
  add `data.baseCatalogDigestRef` and readable source/sink/count labels without
  changing catalog JSON, tool names or module manifests.

- Saved results may add `data.inputDocument = {"schemaVersion": 1, "text": "..."}`
  for historical supplied input. Deep discovery moves its readable frozen-input
  text from the primary `output` into this document. Existing `data.frozenInput`,
  `data.systemPrompt`, raw output and source references retain their formats.
  Older saved results remain readable without an Inputs page. New documents
  cycle through Result, Inputs and Receipt, with independent scroll positions;
  Shift+Tab reverses the order. Plain Replay includes both saved documents.
  All readers retain artifact authentication, redaction and existing size limits.
  Invalid or excessive input text is an explicit Inputs error and does not hide
  a valid primary result. The Rust presentation DTO `RunResultDocument` adds
  `supplied_input`; Rust callers constructing a literal should set it to `None`
  for results without this document. No module manifest or dispatch option changes.

- `taint-iris-next:catalog` now creates an immutable, source-grounded draft
  under Context allowance. It is auxiliary Labs Map work with one model turn,
  no tools and no output-repair request. It never replaces the active catalog.
  New Core actions `taint-iris-next:catalog-read` and
  `taint-iris-next:catalog-accept` provide historical inspection and explicit
  acceptance. Partial inputs need `acknowledgePartial=true`; changed source
  refuses acceptance. An intervening active edit requires its reviewed
  `expectedActiveDigest`, or `absent`, before replacement. Existing catalog
  bytes and accepted versions are retained in the content store.
  Saved-catalog consumers, including `sast:scan`, now require an exact
  `catalogDigestRef`; inspect the active catalog to obtain it. Explicit
  `catalogDigestRef=static` selects built-in rules. With no saved catalog,
  built-in selection remains available. A draft reference cannot substitute
  for an accepted catalog digest. Shell prerequisite handling no longer
  generates a catalog automatically. Existing catalog JSON, tool names and
  option aliases remain readable; Rust `TaintIrisNextInput` literals need
  `catalog_digest_ref: None` for the old unsaved-catalog behavior.

- Standalone `systems-hunt:systems-context-gatherer` now returns auxiliary Map
  context and cannot complete a phase. It uses bounded inventory and source
  prefixes without starting a code index, authenticating CodeQL or executing
  source. `maxSourceBytes` adds an aggregate source allowance. Existing file,
  prefix and surface options now enforce positive upper bounds. Pipeline-only
  options retain their names and aliases but fail explicitly when supplied to
  this standalone action; remove unused model, prompt, handoff and artifact
  settings. Bundled hunt and trigger behavior is unchanged and unqualified.
  `SystemsContextMetadata` adds optional `inspection`, preserving legacy JSON
  without that field. Rust struct-literal callers should add `inspection: None`.
  Existing surfaces, packs, tool names and published manifests remain readable.

- The shell adds `findings refresh`, which retries the current findings read
  while preserving filters, selected study, cursor and view. Existing
  `findings` and `findings filter clear` reset behavior stays available. Failed
  study reads show an unavailable state with retry and explicit workspace
  history controls, rather than zero matches. The additive core
  `findings::read_finding_page_snapshot` API returns the exact study report used
  for membership and cursor binding; `read_finding_page` keeps its signature
  and result shape. No stored artifact or module manifest migration is needed.
  Rust callers matching the public shell command enum exhaustively must add
  `ShellCommand::FindingsRefresh`.

- `findings:list` adds optional `batchId` with `batch_id` and `batch` aliases;
  filter expressions accept `batch:<id>`. Study membership is applied before
  paging while preserving global aliases and current decisions. Retained
  cancelled and superseded observations establish membership without adding
  completed-pass recurrence. Missing or unreadable study metadata does not
  widen the query. Plan, queue and gate reads now enforce a 4 MiB bound per
  document and reject linked paths. Historical documents above this limit need
  inspection before migration; no automatic truncation is performed.
  `FindingListFilter` adds `batch_id: Option<String>`. Rust literal callers
  should use `batch_id: None` or `..Default::default()` for the old behavior.
  Raw store filter readers reject study selectors because they lack workspace
  context; use the shared workspace finding-page reader. Opaque page cursors
  from older filter signatures may require reloading the first page. Module
  names, ledger artifacts and finding identities are unchanged.

- `classifier-gate:score` is an auxiliary Labs Review opinion over finding
  metadata. It cannot complete Review, change saved finding decisions or start
  follow-up work. Missing, malformed and out-of-range scores return partial
  unscored results without training history. Explicit zero remains zero;
  legacy boolean-only responses no longer manufacture numeric values. Existing
  result fields and completed history remain readable, with additive limitation
  and follow-up fields. Model requests use no tools, one turn, a 64 KiB prompt
  limit and a requested 512 output tokens. The adapter may not enforce output
  tokens or dollars; approved provider-call limits remain mandatory.
  Percentiles must be finite and strictly between zero and one. New state keys
  separate percentile histories. Matching legacy state remains readable and
  preserved; changing percentile does not silently reuse another threshold.
  Malformed, oversized or invalid state fails without reset. Persistence
  failure cannot report a saved sample. Historical thresholds remain
  uncalibrated across models and source revisions. Exact tool names, module
  manifests and public classifier types remain available.

- Vendor document tools now declare auxiliary results. Scope, attachment and
  packet work cannot complete repository Map or Scan. Assessment is an
  experimental Review opinion with an explicit Review allowance; pending jobs
  bound to Discovery need a new reviewed plan. Completed history remains readable.
  Scope inspection preserves saved bytes and profile. `clear` is declared only
  for `vendor-assessment:scope`; it clears the current draft while retaining
  earlier packets and reports. Conflicting clear/update input fails.
  Attachment receipts add capture sizes, truncation and a local source digest
  at capture time. Existing document fields and IDs remain readable. URLs stay
  unfetched references with unknown source size. Target-local option storage
  cannot supply any evidence source alias. Local input is capped at 32 MiB,
  text capture at 256000 bytes, saved scope at 8 MiB and assessment context at
  512 KiB. Missing parsed text and excessive context refuse before a model call.
  Assessment permits one turn per request and no agent tools; structured-output
  repair still requires capacity from the approved allowance. Public tool names
  and artifact paths remain unchanged.

- Chunked source planning reuses the bounded repository inventory and streams
  large files into bounded line-aligned windows. Whole-repository planning now
  follows the shared inventory's Git-tracked selection when a Git index exists;
  explicit scopes retain literal membership, including untracked and vendor
  files. Review a fresh plan because chunk membership and IDs can change.
  Planning is limited to 100000 entries/files and 512 MiB of selected source.
  Inventory inspection retains its separate 512 MiB total and 256 KiB file caps.
  Source omissions, cancellation and incomplete enumeration produce partial
  planning receipts and block execution. No scope or allowance expands.
  `FullModePlan.coverage` and `InventoryInspection.enumeration_complete` are
  additive optional fields. Legacy receipts deserialize with unknown coverage;
  completed history stays readable, and execution always requires fresh planning.
  Rust consumers constructing these structs directly must add `coverage: None`
  and `enumeration_complete: None` to legacy struct literals. Partial planning
  headlines now identify an omitted source, cancellation or incomplete inventory
  before detailed geometry. Public tool names and module manifests are unchanged.

- Scan, Report and the empty-findings view now share declared result ownership
  when reading legacy run summaries. A later auxiliary planning result cannot
  hide a blocked primary Scan or imply a clean scan, including after restart.
  Engine results referenced by an explicit scan attempt remain visible, and
  unknown historical scan summaries keep their compatibility reader.

- Chunked `agentic-sast:scan` now rejects supplied standard-only filters,
  inspection/finding/turn limits, modes and prompts, even when their values
  equal a standard default. Supplied aliases and stored values use the same
  check. Unused standard defaults are omitted from chunked prepared input, so
  preparing supported input again remains stable. Standard-only target prompt
  files are not loaded for chunked work. Pending legacy chunked plans carrying
  these settings require a fresh plan and explicit review; completed history
  remains readable. No model, strategy, allowance or work is substituted.

- Incomplete Replay readers with a healthy typed receipt and recorded issue
  open on a summary. Tab switches to the full receipt, preserving each scroll
  position. A prompt draft retains Tab; Navigate can switch without changing
  it. New runs reset the reading choice. Plain output always includes the full
  unscrolled receipt. Stored artifacts and public module contracts are unchanged.

- Standard `agentic-sast:scan` now rejects all chunked-only settings, including
  `dryRun`, `scopeFile`, retry selection and `budgetUsd`. Previously these could
  be accepted without affecting standard discovery. Clear the named stored
  setting or explicitly review a separate chunked job. The strategy is never
  switched automatically. Accepted scope and immutable context still require
  standard discovery. Tool names and stored history remain compatible.

- Chunked retry input declares JSON and accepts the advertised arrays while
  preserving stored/direct CSV strings. Empty or unknown IDs and explicit empty
  scope files now fail instead of widening or reporting empty success. The
  generic settings browser now reads structured retry selection as workflow
  input; supply it through `run` JSON. Stored CSV values remain readable. Empty
  or missing scopes require explicit correction. Missing
  explicitly selected `since.txt` also fails; only an absent implicit default
  leaves whole-repository planning available. Source-list members must be
  contained regular files without symlink components. Missing files fail.
  Regenerate and review stale retry/scope selections before new execution.
  `reuseCachedChunks` becomes a declared boolean; its legacy default stays true.
  False opts into fresh calls under a separately approved allowance. Chunked
  requests reject accepted scope/context and multiple passes; use standard
  discovery for those contracts. The hidden `full-mode:hunt` alias is auxiliary
  Compatibility. Existing history remains readable. Planning adds selection,
  execution, cache and uncertainty fields without granting work. Existing dollar
  bands remain heuristics.

- `OptionSpec` adds optional `editableJson`, default false and omitted when
  false. Legacy structured options remain workflow supplied in shell settings.
  Descriptor authors may use `.editable_json()` for operator-authored JSON;
  this enables strict JSON text editing and grants no dispatch or spending
  authorization. Typed values remain exact; legacy JSON coercion is unchanged.
  Rust callers constructing `OptionSpec` literals must add `editable_json:
  false` to preserve legacy behavior. Older readers ignore this presentation
  flag, so structured settings require an upgraded shell to edit visibly.
  The two allocation/free arrays for `uaf-hunt:hunt` now declare it. The hidden
  Chromium heuristic is Labs and preserves partial work when its positive
  finding limit is reached. Public tool names and existing findings remain.

- Investigation allowances now accept explicit zero provider calls with zero
  protected Review calls. This grants no model capacity; finite local jobs,
  human triage and stored reports remain available. Tool names, version 1
  formats, positive defaults and existing accounting remain unchanged. Upgrade
  before approving zero limits or recovering zero-limit study drafts; older
  validators enforce a positive minimum. Future increases require a new explicit
  revision, and reducing a limit cannot erase committed or unresolved calls.

- Scope sources add optional `enumerationHash`, binding the captured Git path
  list and inspected membership separately from working-file content. Staging
  an existing untracked file now invalidates inventory reuse and current-use
  approval even when SHA and content hashes are unchanged. Cache paths include
  this binding. Historical records without the field remain readable, but
  edits, acceptance, study preparation and execution require a newly built and
  accepted membership-bound scope. Existing findings, spending and completed
  history are preserved; no jobs or allowances are automatically approved.
  Rust callers constructing `ScanScopeSource` literals must add
  `enumeration_hash: None` for legacy data or the recorded binding for new data.
  Older strict readers do not understand the added field; upgrade readers
  before opening new records and retain original history when rolling back.

- Scope review compares its recorded revision with asynchronously observed
  repository facts. A differing SHA shows `SHA DIFFERS`; matching SHAs leave
  file content explicitly unchecked. `r reload` refreshes saved scope history
  and repository facts, preserving boundary approval as a recorded decision.
  This presentation hint does not authorize work or replace shared source
  validation during preparation and execution. No artifact formats change.

- Scope coverage and acceptance now name recorded omitted paths and their
  reasons, prefix-limited files, and the inspection bounds. Each path category
  previews at most 128 entries and discloses additional recorded entries.
  Existing scope references and artifact formats are unchanged. Acknowledging
  inspection limits still approves boundaries only, never scans or spending.

- Review navigation keeps `G` for finding groups and uses `O` for goal relevance.
  This removes the duplicate default `G` assignment. Both readers remain usable
  with a retained composer draft; opening them preserves its text and cursor.
  Typed `groups` and `goals` commands and configured action identities stay
  unchanged.

- Campaign status adds `dispatches`, the lifetime attempt count. Existing
  `attempts` keeps its current retry-counter meaning. Missing or contradictory
  lifetime totals serialize as null and are disclosed in the shell. Rust callers
  constructing `CampaignJobSnapshot` literals must add `dispatches: None` for
  unknown history, or the recorded total when available. Existing queue formats
  remain readable. Derived recurrence now uses each completed pass's final run;
  canceled and superseded observations remain visible with zero recurrence when
  later attempts miss them. Raw observations and human decisions are unchanged.
  Occurrence-row run references now identify actual observation sources rather
  than every run in the logical pass. The shell adds explicit `o observations`
  access to the batch Review scope; `batch clear` restores workspace history.

- Completed study acceptance now references each trial's final successful run.
  Canceled and superseded attempts remain in the original queue, findings ledger
  and investigation exports. Partial acceptance retains all attempt references.
  Report readers accept both the exact final-run set and the legacy exact full
  attempt set; arbitrary subsets remain invalid. Existing artifact formats and
  historical phase receipts remain readable.

- Goal relevance adds `findings:goals`, `findings:goal-assess` and a shell
  browser without changing finding truth or guided phase completion. Version-1
  `finding-goal-relevance-v1` diagnostic audit records retain exact published
  brief references, reviewed goal text, finding generation, observation event,
  run and snapshot identity. Revision-checked replacements and clears append
  history through the existing writer. Older tools and finding records retain
  their contracts. Exports add optional `goalAssessments` history; SARIF uses
  `kuzushiGoalAssessments` and external finding rows use `goal_assessments`.
  CSV reports the omitted history explicitly. Unsaved assessment forms stay
  session-only and are named in Quit without revealing their text. No new
  work, model selection or allowance authority is introduced.
  Rust callers constructing `WorkspaceFindingExportRecord` literals must add
  `goal_assessments: vec![]` or initialize remaining fields with `..Default::default()`.

- Private study checkpoints now cover changed ordinary discovery settings and
  unaccepted goal text as well as context cases. The additive optional
  `briefDraft` field preserves the exact prior revision, text, cursor and mode.
  Interrupted saves return to review without replay. Earlier version-1 records
  remain readable. Untouched forms create no checkpoint. Recovery starts no
  jobs or approval; stale goal saves require explicit reload and review. Failed
  local writes retain settings until Stay or explicit Discard, and Quit hides
  private goal text. Other workflow kinds keep their existing recovery paths.

- Unprepared context-case studies now checkpoint operator choices in private
  version-1 `.kuzushi/v3/study-drafts` files beside session transcripts.
  Reopening `scan batch` offers an explicit saved-draft choice. Recovery retains
  names, partial fields and cursors, baseline, passes, exact context references,
  discovery options and the original investigation identity. Recorded spending
  is read from the existing ledger. It restores no plan, work authorization or
  model runtime. Prepare and approve a fresh finite plan before execution.
  Explicit clearing or successful plan preparation resolves only adopted draft
  hashes; independent edits remain recoverable. Pending or failed writes are
  disclosed. Existing public artifacts remain unchanged; older versions ignore
  the additive private files. Recording-disabled editing stays session-only.

- Manual context-copy editors now checkpoint private text, selected fields and
  cursors while durable shell session recording is available. Version-1 files
  live in the operator's `.kuzushi/v3/context-drafts`, outside transcript and
  target artifact enumeration. Recovery requires the same canonical target and
  inspected immutable context revision; multiple sessions offer an explicit
  choice. Checkpoints carry no runtime, model selection, work or allowance
  authority. Explicit save/discard resolves adopted record hashes without
  erasing another session's later edit. Pending or failed IO remains visible.
  Disabling session recording keeps editing session-only. Existing module,
  manifest, context revision, findings and session transcript formats remain
  readable. Older versions ignore these additive private files. Context-case
  study forms also retain their existing prepared-plan recovery path.

- Repository inventory now opens a trusted root once on Unix and reads directories
  and files relative to its retained handles. Symlinked, missing and nonregular
  tracked members are omitted before membership or content accounting. Safe
  members remain in a partial inventory; replacing the root aborts publication.
  Directory collection reports progress and checks cancellation between entries.
  File inspection uses metadata and a byte-limited reader on the same opened
  handle, preventing a growing file or binary sniff from exceeding its reservation.
  Unix regular-file opens use nonblocking mode so a FIFO cannot stall inspection.
  Existing artifact fields and inventory limits remain unchanged. The dependency
  lock adds an existing filesystem library as a direct Unix dependency, with no
  version upgrade. Other platforms retain their existing contained-read adapters.
  `context:build` now returns partial, with CLI exit 4 and a recorded warning,
  when repository enumeration or inspection is incomplete. Ordinary bounded
  samples retain their existing contract. Earlier receipts remain unchanged;
  explicit later rebuilds may produce complete receipts after the source is fixed.

- Free-form `/plan <goal>` and prose submitted through Map, Scan or Review now
  prepare a fixed, budgeted `planner:propose` study. This additive Labs tool uses
  one request with no tools, delegation or output-repair loop. Prepare, approve,
  launch and review remain separate actions. `/plan` reopens a kept session draft.
  Historical proposal readers remain compatible; the unused private interactive
  planner worker is removed. Proposal actions require the original target, source,
  selected model and capability contract. Malformed or oversized output retains
  a partial receipt and cost disclosure without creating replacement work.
  Questions and proposals cannot complete Map. No exploit, reproducer or
  vulnerability patch work is introduced. Unknown dollar consumption and
  adapter-dependent output-token enforcement remain explicit.

- Finding presence or a stored scan ID alone no longer completes guided Map
  and Scan. Partial and auxiliary observations cannot bypass explicit phase
  acceptance after restart. Existing findings remain readable in Review, and
  compatible completed historical scan receipts retain their reading path.
  Phase-attempt records and public artifact formats are unchanged.

- CodeQL database and scan modules become Labs. Exact names remain, with
  auxiliary Map/Scan behavior. Database creation keeps repository-execution
  consent and additive sourceCommit/targetScope receipt fields. Successful query
  observations now return partial with explicit coverage/review limitations;
  prior finding, SARIF and error fields remain. Historical receipts retain their
  original status. Explicit dbPath must identify an authenticated managed
  database below the target's .kuzushi directory. Raw/unpromoted or stale paths
  are refused before analysis; rebuild with codeql:create-db, including its
  outputPath option for a custom managed destination. Existing provenance and
  operator promotion receipts remain required. Automatic language detection
  uses bounded inventory and fails on truncation/cancellation; pass language
  explicitly when appropriate. timeoutMs accepts one to 86,400,000 per command
  and is now descriptor-checked for both actions. Selected scan timeouts reach
  language resolution. threads defaults to one and threads/ram require one to
  4,294,967,295, without silent clamping. RAM remains a requested CLI allocation.
  No model/runtime fallback or automatic new job is added. Unused private raw-DB
  language/shape helpers are removed after all callers moved to authenticated
  managed handles; no public module or tool is retired. Whole-job bounds,
  source-authentication cancellation, live engine usefulness and UX parity
  remain unqualified.

- The Android APK module becomes Labs. `android-apk:scan` keeps its exact name,
  target-write consent and existing stage/finding fields, while becoming
  auxiliary Scan. Successful parent receipts are partial, including deliberate
  skips. Additive inputReceipt, inputRecheck, sourceVerified and coverage fields
  identify supplied archive bytes and disclose unqualified derived-source
  accuracy. Stage records retain status and code-engine errors. timeoutMs now
  reaches preparation and bundled code scanning, accepts one to 86,400,000 and
  defaults to 600,000 per process. Revise stored zero/out-of-range values.
  Parent options add jadxBin, apktoolBin, unzipBin, semgrepBin and includeLibraries;
  the executable paths keep snake-case aliases. maxApkBytes, alias max_apk_bytes,
  accepts one byte to four GiB, default 512 MiB, before extraction. Increase it
  explicitly for a larger archive. There can be three full digest reads in a
  successful pipeline; this is not a total IO or whole-operation deadline.
  Changed archive bytes during preparation refuse publication; a later input
  recheck failure retains partial observations and the initial successful
  receipt. Cancellation prevents subsequent stages from starting. Exact hidden
  tools and historical artifacts remain. Full generation isolation, original
  digest retention for failed preparation, parser/traversal bounds, real
  decompiler quality and whole-operation recovery remain unqualified.

- `recon:nmap`, `recon:subdomain` and `recon:http-fingerprint` become Labs and
  auxiliary Map. Exact names, explicit external consent, import behavior and
  existing observation fields remain. Successful active-action receipts now
  return `partial` with additive source/coverage limitations. Historical
  receipts remain readable. Passive names use `unknown` instead of `alive`,
  with historical-name and untested-liveness metadata. No database migration
  is required. `timeoutSeconds`, alias `timeout_seconds`, must be one to 300;
  revise stored zero/unbounded values before dispatch. nmap adds this option
  with default 60; subdomain and HTTP retain defaults 20 and 10. The supervisor
  bounds each process even when the executable ignores transport flags, and
  waits for bounded output drainage. Multi-source and redirect work can run
  several processes. nmap rejects flag-like targets and invalid numeric port
  lists/ranges; the port string is capped at 4,096 bytes. Domains require valid
  ASCII DNS labels, at most 253 bytes; use punycode for international names.
  Missing executable errors include the requested path. Cancellation is checked
  before storage. Live probing, CIDR fanout, aggregate row/memory bounds and
  atomic partial storage/recovery remain unqualified.

- Advisory research and harvesting keep their exact names and external-action
  authorization. They are now Labs, auxiliary Map with Learning allowance.
  Existing model-backed invocations need allowanceRef or a matching inherited
  Learning binding. Nested extraction preserves the selected parent model and
  query limits. maxCves accepts one to 32, default eight; harvest rejects more
  than 32 supplied rows before work and deduplicates exact case aliases.
  Research's former maximum of 100 and default of 20 are reduced; revise stored
  values before dispatch. Shared extraction options declare offline fixtures,
  metadata/source/context bounds, reasoning, requested tokens and model turns.
  Research adds osvFixtures, with osv_fixtures as an alias. Missing supplied OSV
  responses are failed lookups and do not fall back to live retrieval. Successful
  parent receipts are partial and add unaccepted/coverage fields, per-advisory
  extraction receipts and deferred counts. Completed catalog drafts survive a
  later allowance limit or cancellation; remaining IDs are explicitly deferred.
  Existing catalog schema and entry identifiers remain readable. New provenance
  labels source claims unverified. Reading or drafting a catalog accepts no
  lesson and starts no hunt. Live retrieval, complete scope, useful detectors,
  append deduplication and whole-operation recovery remain unqualified.

- `ndiff` is Labs throughout; exact tool names remain registered. Extraction
  keeps Map and external-action authorization but cannot own a Map checkpoint.
  `ndiff:extract-fix-pattern` now requires Learning allowance before model work.
  Tagged external actions use the same shared reservation boundary and cannot
  inherit a parent Review category. Untagged external actions retain their
  previous contract. Supply an approved allowanceRef or a matching inherited
  Learning binding; existing invocations without either now fail before a request.
  Optional reasoning inherits the selected runtime instead of forcing high.
  The declared patchPath option now reads a bounded regular file within the
  target, excluding symlinked path components. patchText remains the first
  source when both are supplied. Source and prompt limits are additive options:
  maxMetadataBytes (1 to 8 MiB, default 64 KiB), maxPatchBytes (1 to 8 MiB,
  default 256 KiB), maxSourceBytes (256 to 128 KiB, default 18,000) and
  maxContextBytes (1 to 512 KiB, default 64 KiB). The minimum context bound is
  1,024 bytes. maxOutputTokens is requested (256 to 32,768, default 4,096);
  maxModelTurns allows one to four, default one, including each repair request.
  Token enforcement depends on the provider; no strict dollar ceiling is claimed.
  Missing or malformed required output shapes reject the draft. Additive draft,
  accepted, contextActivated and versioned sourceReceipt fields distinguish
  unreviewed context from a lesson or finding. Excerpted input produces partial
  output with exact omissions. The receipt uses a full-content SHA-256 digest;
  it does not authenticate advisory claims. Cancellation stops final publication
  at stage checks. No active context or finding decisions change automatically.
  Live retrieval, full-operation bounds and useful pattern quality remain open.

- `ndiff:hunt-variants` keeps its exact name and legacy result fields. Its
  declared phase moves from Map to Scan, requiring Scan posture and Discovery
  allowance. It is Labs and cannot complete a phase. Historical receipts remain
  readable. `pattern` is now required; fixShape and vulnerableShape must be
  nonblank text of at most 4,096 bytes, with snake-case shape aliases retained.
  `maxFindings` accepts one to 100, with the descriptor default remaining 25.
  `thinkingLevel` is an optional low/medium/high/xhigh override; omission inherits
  runtime reasoning. New `includeVendored`, `maxOutputTokens` (256 to 32,768,
  default 4,096) and `maxModelTurns` (1 to 16, default four) declare previously
  implicit guidance and query limits. Snake-case aliases and maxTokens are
  accepted by prepared dispatch. Output tokens are requested, not a strict
  provider or dollar ceiling. Successful responses are partial with additive
  coverage, verification, pattern-acceptance and host source-identity fields.
  Cancellation prevents final publication at the stage check. Empty output
  does not resolve findings. Scope and useful detection remain unqualified.

- `offense-review:threat-hunt` becomes Labs, displayed as **Discover actor-guided
  observations**. It and `carlini-threat-hunt:run` keep exact names, legacy data
  fields and Scan authorization while remaining auxiliary. Successful responses
  are partial with additive coverage and verification fields. `thinkingLevel`
  is optional and inherits runtime reasoning, with thinking_level,
  reasoningEffort and effort aliases. `maxOutputTokens` (256 to 32,768, default
  4,096) and `maxModelTurns` (1 to 16, default four) apply to each initial,
  truncation-retry and repair request. Compatibility token/turn aliases remain.
  The truncation retry no longer doubles output allowance. maxActors now accepts
  one to eight and runsPerActor one to three; defaults stay five and one.
  maxFindings accepts one to 500. Lower stored values above these limits before
  dispatch. Invalid direct-capability values fail instead of being clamped.
  Cancellation is checked before work and publication. Historical receipts and
  finding decisions remain unchanged. Scope, useful output and paid partial
  publication still need qualification; no strict dollar ceiling is claimed.

- `trace:expand` keeps its name, options, Prove authorization and existing
  result fields. It is now Labs, displayed as **Draft data-flow claims**, and
  remains auxiliary. Discovery allowance is required before model work and
  cannot borrow protected Review capacity. Successful responses are `partial`,
  with additive `sourceReferencesVerified: false`, `dataflowVerified: false`
  and `coverage.complete: false`. Historical receipts retain their statuses.
  Cancellation prevents publication at explicit stage checks. Trace now shows
  only the last authenticated result's steps, questions, notes and source status;
  earlier graph rows and receipts remain stored. Legacy graph-only history
  discloses missing per-run source binding. Labels distinguish recorded claims
  from verified data flow. Review adds a `t` source-trace reader with its own
  paging surface, plain output and exact focus restoration on back. Reading
  and command drafting start no work. No persisted format, finding decision or guided
  phase order changes. Scope, citation accuracy and useful tracing remain open.

- `triage:chain-hunt` keeps its exact name, Review authorization and legacy
  output fields. It is now Labs, displayed as **Propose finding relationships**,
  and cannot complete Review. Optional synthesis uses Discovery allowance and
  preserves protected Review capacity. `maxChains` now accepts one to 32; callers
  with larger stored values must lower them. Additive `maxCandidates` (2 to 200),
  `maxPriorChains` (0 to 64), `maxContextBytes` (1,024 to 524,288) and
  `maxOutputTokens` (256 to 16,384) options retain snake-case aliases. Every member
  must resolve exactly; unknown, duplicate or nontext references reject the whole
  proposal. More than 128 proposals fails the structured contract. Additive
  `hypotheses`, `relationshipsVerified`, `sourceRevisionVerified` and
  `inputCoverage` fields disclose unreviewed metadata synthesis and omitted
  inputs. Rejected or omitted work is partial. The legacy `attack_path` field
  contains high-level source questions. The request has no source tools and
  inherits selected reasoning. Cancellation and changed member confirmation
  prevent publication at stage checks. Existing receipts and member decisions
  remain unchanged. Source-version isolation and useful detection remain open.

At 40x12, idle Review with an empty composer now keeps its selected observation
visible beside a dismissible notice. The compact reading layout applies in
Prompt and Navigate modes without switching input ownership. Full notice text
remains in logs, and Escape still dismisses warnings before navigation. Drafts,
running work, approvals, spending halts and taller viewports retain their
existing controls. Map keeps its navigation-only compact gallery contract.

Ordinary investigation views now say unknown for unmetered zero subtotals.
The Workbench header preserves typed cost receipts, including estimates,
instead of projecting a scalar and completeness flag. Cost, rail, contextual
strips and Run Focus use qualified labels; unmetered budget shares stay unknown.
Exact zero and positive observed lower bounds remain distinct. Tiny positive
amounts retain a nonzero label. Unknown spend takes precedence over optional
idle chrome in compact Workbench headers. Accounting, approved work, caps,
model selection, stored artifacts and historical free-form labels are unchanged.

- `variant:hunt` keeps its exact dispatch and existing variants, scope,
  originalFinding and persisted fields. It is now Labs, displayed as **Search
  related observations**, and cannot complete Scan. Successful results are
  `partial`, including an empty valid array, with additive coverage fields and
  warnings. An arbitrary object no longer becomes a clean search; every row
  requires nonblank file, severity and confidence, and an optional line must
  fit a positive u32. Existing path/line aliases remain. Optional thinkingLevel
  inherits selected reasoning instead of forcing high. Cancellation prevents
  publication before work and after a response. Existing receipts remain
  unchanged. Scope guidance, path/source authentication and useful detection
  remain unqualified. An empty result never resolves the original finding.

- `variant:lift-pattern` keeps its exact name and existing fingerprint,
  signature and finding fields. It is now Labs, displayed as **Draft source
  pattern**, and cannot publish a Scan checkpoint. Model calls use Learning
  accounting and cannot borrow protected Review capacity. Current effective
  confirmation is required; human rejection overrides automated triage.
  Known signature fields require bounded, nonblank values. The legacy
  `missing_guard` field remains readable. Additive draft, accepted and
  contextActivated flags identify the unaccepted result. Optional
  `thinkingLevel`, with `thinking_level` alias, inherits selected runtime
  reasoning when omitted instead of forcing high. Existing receipts remain
  unchanged. Reviewed context reuse uses `findings:lesson-generate` and explicit
  acceptance. Useful pattern quality and source-version isolation remain open.

- `taint-iris-next:finding-review` remains registered with its existing options,
  prompt paths and outputs. It now appears as Labs and **Discover taint
  candidates**, accurately naming its fresh discovery behavior. It does not
  own a Scan checkpoint; scope, coverage and useful outcomes remain unqualified.
  Cancellation blocks further work and publication at explicit stage checks,
  without claiming interruption inside backend work or a publication batch.
  Typed missing-model refusals retain their blocked, pre-execution status
  without being relabeled as exhausted allowances. Real allowance refusals
  retain their admission class. No historical receipts or decisions are rewritten.

- `ndiff:fetch-cve` remains available by exact name and now appears as Labs.
  It is auxiliary Map work and cannot publish a Map checkpoint. Supplied
  `record` and `fixtures` must be objects; a selected record must match the
  requested advisory id, case-insensitively. Malformed or mismatched metadata
  fails before online fallback. `maxMetadataBytes` limits their combined encoded
  size from 1 byte to 8 MiB, defaulting to 8 MiB. The shared advisory reader
  applies the default ceiling to its other callers too. Existing `data.record`
  and `primaryPatchUrl` remain, with additive `data.retrieval` fields for
  requested id, retrieval mode, unverified source and metadata-only meaning.
  Supplied claims are explicitly labeled unverified. Historical receipts are
  unchanged. Live retrieval and source applicability remain unqualified.

X-Ray generation is now experimental in default discovery. `x-ray:run` and
hidden `x-ray:x-ray` remain registered for exact dispatch and retain their
report paths and formats, but their results cannot complete Map. The bounded
reader remains Core. Existing reports stay readable as unassessed claims.
Generation explicitly opts into Context accounting through `allowanceRef`;
that allowance does not grant target-write authorization or permit borrowing
protected Review capacity. Effort now reaches the runtime, cancellation blocks
publication after a request, and unreported provider spend displays as unknown.
No stored reports or historical phase events are rewritten. Use an accepted
source-bound threat model for the supported Map workflow.

The canonical changelog lives in [CHANGELOG.md](../../CHANGELOG.md). Update it as
part of every release commit.
