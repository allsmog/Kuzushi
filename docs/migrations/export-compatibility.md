# Export compatibility and accumulated notes

Export compatibility notes, audit remediation compatibility, and the additive notes that accumulated beneath them. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Export compatibility notes

- `taint-iris-next:dataflow-plan` is Labs and auxiliary Scan preparation.
  `taint-iris-next:source-sink-trace` is a Compatibility alias of that same
  planner, with its existing name, options and payload retained. Neither can
  produce a selectable Scan checkpoint. Source traversal is iterative with
  the existing file, entry and byte limits; `.cxx` is now included as the
  declared C++ extension. Partition advice counts captured source membership
  instead of traversing again. Source-scope enforcement, in-progress
  cancellation and useful engine results remain unqualified.
  Missing-context receipts now lead with their cause, retaining full target
  paths in data. A focused module whose primary is experimental requires an
  exact tool choice; `run .` does not choose another tool or global SAST in its
  place. Existing supported primary actions retain their shorthand.

- `threat-intel:apply` is Labs and auxiliary Map work. Exact dispatch and the
  default `dryRun=true` remain available; a dry preview no longer requires a
  model or runtime. Explicit live dispatch still requires them and remains
  outside accepted scope studies. Preview output adds `planned`,
  `dispatchRequests` and `partial` counts. The legacy `dispatched` count still
  includes planned entries in dry runs. Failed child envelopes and transport
  errors now produce failed or partial parent outcomes, with child results
  retained. Skipped children are no longer counted as dispatched work.
  Historical receipts are not rewritten. The tool cannot own a Map result.
  A complete small history containing only auxiliary receipts no longer
  bypasses Setup; real source artifacts/findings and primary or unknown runs
  retain the existing resume behavior. Larger or uninspectable history remains
  conservative. Use finite campaign studies for the supported scan workflow.

- `taint-iris-next:import-sinks` retains its public name, aliases and catalog
  payload. `sinksPath` is now explicitly required. The result adds canonical
  completed/partial status and skipped-row warnings while preserving the clean
  nested `imported` label. Default merge refuses unusable saved catalogs;
  explicit `merge=false` remains available. Input caps are 64 MiB and 100,000
  nonempty lines; publication must fit the existing 8 MiB reader limit. The
  auxiliary action now declares `phase_result: false` and cannot complete Scan.
  Existing receipts and stored catalogs remain readable.

- The shell command `threats regen` now opens saved-context selection. Inspect
  a revision, press `e` to choose a text field, then `g` to prepare its bounded
  regeneration. The existing context-study flow reviews model, guidance and
  allowance before a separate launch. Results are inactive copies with their
  original parent preserved. The command no longer creates a pending context
  patch for `threats apply`; that command still handles already-pending changes.
  Existing tool names, options, context objects and saved campaigns remain
  readable. An open study draft is preserved and must be continued or closed
  before starting separate regeneration.

- `fuzz:status` and `fuzz:import` remain Labs readers with their existing names
  and aliases. Both now declare `phase_result: false`: stored engine history
  cannot complete a new Scan. Skipped malformed index rows return `partial`
  with warnings. Result data adds `verificationAuthority` and
  `localReproductionPerformed`; existing result fields remain available.
  Status adds malformed-row counts and inspection limits. It fails explicitly
  on unreadable, nonregular, oversized or linked index paths instead of calling
  them missing. `workspaceRoot` and `dataRoot` now carry external-read path
  metadata; existing string values and snake-case aliases remain accepted.
  Historical receipts remain unchanged. These changes do not qualify engine
  execution or establish original-source attribution for imported findings.

- `threat-intel:discover` moves to Labs in default discovery. Exact dispatch,
  candidate paths and existing fields remain available. Successful extraction
  now reports `partial` even with nonempty candidates because repository
  coverage is unverified. Results and newly written candidate files add
  `coverage`; existing files remain readable. Callers should retain partial
  candidates and their limitations rather than interpret them as complete
  dependency inventories. Use `sbom-scan:scan` for the inventory workflow.
  Both discovery and catalog reading now declare `phase_result: false`.
  Existing receipt files remain intact and cannot establish Map completion.

- Cargo audit now invokes the selected standalone executable and feeds a
  bounded lockfile snapshot on stdin from an isolated working directory.
  Target-local Cargo/toolchain configuration cannot silently change that
  invocation. `cargo-audit:scan` adds `binary`, `advisoryDb`, `offline`,
  `allowStale`, `timeoutMs` and `maxLockfileBytes`, with corresponding
  `cargoAudit*` options on `sast:scan`. Offline mode disables database updates
  and yanked-package checks. Network-enabled behavior remains the default;
  approval discloses it. Limits default to 600000 ms per job across captures
  and roots and 16 MiB per lockfile. Source authentication is separate.
  Direct tools now fail on a missing lockfile instead of returning a clean
  result. The legacy public unit scanner retains its empty missing-file
  behavior. Child directory scans no longer require a workspace-root lockfile;
  exact membership remains unsupported. Root finding identity is preserved,
  while independent scoped lockfiles now have distinct structural identities.
  Existing findings and report fields remain; `nativeInspections` adds snapshot
  hashes, limits, network policy and coverage disclosure.

- Shell options now open a selectable browser with an inline field editor.
  Existing `show`, `set`, `setg`, `unset` and `unsetg` commands, descriptor
  coercion, option precedence and persistent store formats remain unchanged.
  Structured workflow inputs are disclosed but edited through their owning
  plan/context surfaces. Session drafts retain their text and cursor through
  navigation and resize; they are discarded on process exit with a warning.
  Enter/Ctrl+S saves the displayed scope, and Ctrl+G explicitly chooses global
  persistence. No settings action approves work or changes frozen run inputs.

- Shared dispatch now requires an approved `allowanceRef` for model-backed
  investigation tools, including direct shell/run invocations. Explicit
  deterministic work remains available without model accounting. Guided Context,
  Scan and Review forms prepare and approve their existing finite campaign plans;
  saved unbound model commands need an approved reference before execution.
  `AgentRuntime::allowance_binding()` is an additive default-none inspection
  method for transparent wrappers and nested dispatch. Metered adapters should
  return their existing host binding; wrappers forward it. Nested work validates
  the same workspace ledger, investigation/work, revision, selected model and
  remaining capacity. It cannot replace inherited accounting. Provider attempts
  still reserve atomically at the adapter boundary. This change does not add an
  unmetered compatibility switch or approve additional jobs.

- Triage receipts add `data.unappliedOpinions` and per-result `decisionApplied`
  and `applicationStatus`. A model classification that storage policy declines
  is retained as an unapplied opinion rather than a failed persistence write.
  Existing human decisions and observation history stay authoritative. Consumers
  must not use `decisionApplied=false` opinions to remove findings or inherit
  verdicts. Legacy results without the field retain their previous interpretation.
  Genuine storage errors and missing durable identities still produce degraded
  receipts. Historical failed receipts are never rewritten by this upgrade.
  Review preflight uses its approved work category, including protected Review
  calls. Parked fixed studies resume their existing plan; ended fixed studies
  require a new approved plan for additional work.

- Semgrep now declares `jobs` (1 through 256, default 1), with `semgrepJobs`
  on the selected SAST task. This is separate from study concurrency. Legacy
  direct methods use one worker without changing the public scanner fields.
  Exact-file batches retain ordered literal membership and now allow up to
  1024 files within 12288 encoded argument bytes, including fixed arguments.
  Earlier returned batches survive later failures; there is no automatic retry
  or work expansion. Native receipts add worker and batching limits. Saved
  descriptor-bound plans need re-preparation and explicit approval. Scanner
  output limits and job deadlines remain enforced.

- Semgrep subprocess work now has a 30-minute default deadline. Shared
  `semgrep:scan` dispatch accepts `timeoutMs` (`timeout_ms` alias), and
  `sast:scan` accepts `semgrepTimeoutMs` (`semgrep_timeout_ms` alias) for the
  selected Semgrep task. Limits are positive and at most 86400000 ms. One
  prepared engine shares its allowance across job roots and exact-file batches;
  a deadline kills and reaps the process tree. Earlier completed batches remain
  partial when later work cannot complete. Native time receipts are additive,
  and approval displays the frozen allowance before execution. Source
  authentication remains separate. Existing `SemgrepScanner` fields and
  methods remain available, with the default deadline per direct invocation.
  Reprepare saved plans whose descriptor digest changed, then approve their
  exact terms. There is no automatic deadline increase. Positive remainders
  below one millisecond round up in failure text; clock enforcement is unchanged.
  Shell list input now accepts JSON arrays of strings and quoted single entries;
  unquoted comma-separated text remains available. An unquoted list entry that
  begins with `[` must use complete array syntax, a quoted single entry, or a
  literal path prefix such as `./`. Structured JSON tool input keeps its existing
  coercion contract. Malformed arrays refuse before option storage. Setting-value
  completion uses descriptor choices and never offers another option key there.

- `context:build`, `context-lite:index` and `entry-points:extract` now declare
  `phase_result: false`. They prepare source artifacts for Map and Scan;
  they cannot replace an accepted threat-model context or publish a selectable
  Map checkpoint. Execution authorization, options, output schemas and exact
  dispatch remain compatible. Reprepare frozen work whose descriptor digest
  changed. Historical preparation-only attempts remain in their original run
  and event files but are excluded from phase selection. Genuine Map attempts
  containing a primary context producer remain available. Single-tool shell
  receipts now name the tool and its actual outcome before generic run totals.

- Source-review captures add optional `citedFile` metadata. New captures can
  retain one complete text file in the existing content store, with a declared
  `maxCitedSourceBytes` limit from 1 to 262144. Legacy captures deserialize with
  no cited code. Rust `ReviewSourceCapture` literals must add `cited_file: None`
  when no code is captured; existing capture helper signatures remain available.
  Reads authenticate frozen bytes and never substitute current checkout text.
  The Review header now opens a capture/code/verdict/reason/save form. Composer
  state and source identity remain separate, and every save still uses shared
  prepared dispatch. Existing raw tool options and result fields remain.

- `findings:review-source` adds explicit capture, read and human decide actions
  through shared prepared dispatch. Captures bind target, finding generation,
  ledger cutoff, Git state and source content identity. Source or ledger drift
  refuses a save. Capture makes no finding observation or model request.
  JSON/JSONL finding exports add optional `reviewedSource`; SARIF adds
  `kuzushiReviewedSource`, and Markdown includes the human-selected capture.
  Existing `reviewDecisionBasis` retains its observation-derived meaning.
  The new `DecisionCommand::ReviewDecisionOnSource` variant preserves existing
  `DecisionWrite` literals; exhaustive enum consumers must add an arm.
  Projected decision ids can change on rebuild; event hashes retain identity.
  No database-column migration, automatic fix conclusion or source execution
  is introduced. Existing decisions and observations remain unchanged.

- `decision --json` adds version-1 `sourceReceipt` and
  `currentCheckoutApplicability=not_assessed`. Existing result fields retain
  their meaning. CLI and shell save receipts name the observation and available
  source identity behind the exact committed decision. Missing legacy source
  stays unavailable. A failed source read after commit reports a saved decision
  with unavailable source, so it does not invite a duplicate write. No decision
  is rewritten or automatically approved for another checkout.

- `runs diff` plain output reports recorded observation presence instead of
  "Resolved" or "carry forward" claims. JSON adds `observationSchemaVersion=1`,
  `observationCounts` and `observationPresence`, with finding identity, title,
  source path, tool, coverage reason and `fixStatus=not_assessed`. The statuses
  are `newly_observed`, `seen_again`, `not_observed`, `not_reassessed` and
  `unknown`. Existing JSON fields, counts and legacy Rust comparison classes
  remain unchanged; `legacyClassifications.fixEvidence=false` names their
  compatibility role. `decisionSummary.carryForward` remains a legacy counter
  and gains `sourceApplicability=not_assessed` and
  `carryForwardIsSourceApproval=false`. Clients should read neutral presence
  fields and review source-qualified decisions before reuse. CLI/TUI summaries
  display recorded decisions and differing snapshot verdicts without granting
  reuse permission. No stored finding or decision is rewritten.

- Shell `full [target]` and `pipeline [target]` now enter aggregate Setup,
  including shared finite Map planning and allowance review, instead of the
  legacy question wizard. Active target requirements and explicit path
  selection remain; failed activation and busy work still refuse entry.
  Merely opening Setup starts no work and accepts no result. Exact tool
  dispatch, CLI scan behavior and stored artifacts remain compatible.
  Legacy wizard helpers retain transition regression coverage.

- Allowance review leads with the matching immutable work receipt and keeps
  technical identities after the terms. Scan, Review, context work and scope
  or context experiments retain distinct workload descriptions. Mismatches and
  unknown records remain explicit; bounded path previews disclose omissions.
  The same paged document supplies TTY/plain output and approval availability.
  Picker phase cycling and automatic Map advancement now open finite Scan.
  Study cancellation restores the previous phase and Map selection/cursor.
  Intentional entry clears old transient notices while retaining their logs.
  Existing public module contracts and persisted artifact formats remain.

- Guided Scan navigation now opens the existing finite-study form. `plan scan`
  and an unreached `scan` offer three passes, one worker, canonical SAST engine
  options, explicit context selection and shared allowance review before work.
  The phase rail uses the same route. Completed or pending Scan results retain
  their durable reading behavior. Existing individual-tool dispatch and internal
  compatibility pickers remain available without rewriting saved selections.
  Canceling allowance review preserves the draft; leaving the form restores its
  origin. A retained notice no longer implies preparation is still running after
  cancellation. Public module names and artifact formats do not change.

- IaC scanning adds descriptor-backed `maxEntries` and `maxTotalBytes` limits,
  iterative depth-bounded traversal, actual read accounting and explicit partial
  coverage. `maxFileBytes` now rejects invalid values instead of clamping them.
  SAST adds `iacScanMaxEntries`, `iacScanMaxTotalBytes` and
  `iacScanMaxFileBytes`, with snake-case aliases, and shares their limits across
  one prepared job's roots. JSON and terminal output retain cumulative receipts.
  Direct child-directory findings now use workspace-relative paths and source
  bindings. Exact-file scopes remain unsupported and fail before discovery.
  These are configuration signals, with no target execution or model call.
  `IacScanOptions` gains `max_entries` and `max_total_bytes`; Rust callers can
  retain defaults through `..Default::default()`. `IacScanReport` gains a defaulted
  `inspection: IacInspection` field. Direct literals initialize it; old serialized
  reports remain readable, with zero/default accounting meaning unavailable
  historical inspection evidence. Existing tool names and finding fields remain.
  Re-run affected scans for source-bound, partial-aware receipts; old artifacts
  cannot retroactively prove full coverage.
  `ScanEngine::rebind_scoped_finding` adds a default path-only compatibility
  hook. IaC overrides it to retain its line or structural identity when a
  directory scope becomes a workspace path. Direct and SAST findings now share
  that identity. Other engines retain their previous behavior. Existing split
  observations are preserved; no historical merge or human decision is changed
  automatically.

- Live watcher handling now checks staged Git membership, modes, object ids and
  merge stages before treating an index write as inventory staleness. Cache-only
  index rewrites preserve known inventory. The metadata probe runs off the TUI
  thread with a two-second deadline and 16 MiB output ceiling; an unavailable or
  limited read retains the warning. Other source events remain unchanged.
  Public watcher classification and persisted artifacts retain their contracts.
  Workspace staleness precedes routing details in the full footer. Compact
  chrome keeps its warning with the operator ceiling and finding count.

- The Semgrep descriptor publishes its existing default `binary` value.
  Existing names, executable path semantics and `scannerBin` aliases remain.
  CodeQL's optional binary retains its adapter resolution instead of acquiring
  a new default. Shared dependency inspection reads canonical options without invoking commands;
  the capability picker performs it in the background and offers `r` to recheck.
  Unix presence checks reject files without execute permissions. Semgrep preflight
  consumes the same lookup, preserving structured missing-dependency failures.
  Presence is a preparation hint, not a supported-output or version guarantee.
  Semgrep preserves exact executable filenames, including trailing spaces,
  so presence inspection and execution refer to the same selected file.
  Shell text/path options now accept complete double-quoted JSON strings,
  preserving spaces and escapes inside the delimiters. Malformed quoting is an
  error. Unquoted text keeps its prior trimming behavior; typed JSON inputs and
  previously stored values keep their literal-string contract. Literal outer
  quotes can be escaped inside a quoted string.
  Stored findings and public module manifests require no schema migration.

- Finding exports add optional `provenance.sourceHistory` in JSON and JSONL,
  `kuzushiSourceHistory` in SARIF result properties, and `sourceHistory` in each
  Markdown bundle manifest entry. These preserve recorded source summaries,
  including their first/latest run references and recorded dates. They are not
  a complete observation log or evidence of applicability at another commit.
  Markdown displays up to eight summaries and preserves the rest in its manifest.
  CSV discloses omission through `provenance.sourceHistory`; the external scanner
  format continues to omit provenance. Report shows this format tradeoff before
  export. Repeated producer/signature records count as one distinct source,
  separately from confidence and human decisions.
  Rust callers constructing `WorkspaceFindingProvenanceSummary` literals should
  initialize `source_history` with an empty vector when no summaries are recorded.
  Existing stored observations, finding identity and tool options are unchanged.

- `campaign:review-study` adds a versioned Review draft in the existing campaign
  format. It freezes 1 to 100 exact observation generations, the effective
  strategy, context, source and selected model into one job and one attempt.
  Existing allowance approval preserves consumption and protects Review calls;
  approval starts no work. Generic approval can read workspace findings when
  its optional handle is absent. Legacy `triage:run` inputs remain compatible.
  Review stage receipts now add `stageKind=model-review` and a readable
  `stageLabel`, retaining `stage=haiku` as a deprecated compatibility alias.
  Consumers should select the model stage by kind and read its `model` field.
  Classification cost fields move from the incorrectly annotated dedupe row to
  that model stage. Array order and run totals remain unchanged. Historical
  receipts are preserved; use their run total rather than the old dedupe cost.
  Standard Review adds optional `sourceEvidence`, `maxSourceEvidenceBytes` and
  `sourceEvidenceRef` inputs. Cited preparation stores an immutable version 1
  source-evidence document and adds optional `sourceEvidence` to
  `ReviewStudyReceipt`. Older plans omit it and retain their existing behavior.
  Optional `sourceEvidenceFiles` selects up to 16 explicit supporting paths.
  Nonempty selections use evidence version 2 with optional `supportingFiles`
  on each observation; empty selections retain version 1. Rust callers building
  `ReviewSourceObservation` literals must initialize `supporting_files` with an
  empty vector when absent. Supporting files share the existing whole-batch
  source byte cap. New readers retain version 1 support. Older binaries reject
  version 2 or its new options rather than silently omitting supporting input.
  Evidence metadata reads are bounded to 16 MiB to accommodate path receipts;
  the raw source text maximum stays 256 KiB. There is no new queue, allowance,
  finding or job schema, and no automatic dependency expansion.
  Rust callers constructing receipt literals should set `source_evidence: None`
  when absent. No finding, campaign queue or allowance schema changes are needed.
  Saved evidence is read historically without replacing its bytes with the live
  checkout; new execution still requires matching source and exact approval.
  The Review picker prepares the bounded form before authentication, preserving
  explicit options and other paused choices. Draft completion restores the form
  without treating deferred choices as active continuation.
  New drafts add optional `observationSources`, recording each generation's
  original run commit separately from the planned Review source. Missing or
  unreadable metadata stays unknown. Older version 1 drafts remain readable;
  their absent source records are disclosed.
  Rust callers constructing `ReviewStudyReceipt` literals should initialize
  `observation_sources` with an empty vector when no recorded metadata exists.
  Broad selections now freeze raw-generation data before approval; older drafts
  containing consolidated rows can require explicit regeneration. Their stored
  plans are retained. Source aggregation follows ledger order, and repeat runs
  retain provenance without inflating distinct-source corroboration. Stored raw
  observations, decisions and source formats are unchanged.

- Standard triage reuse now requires a captured source snapshot, the complete
  review request and runtime attestation. `AgentRuntime` adds optional
  `triage_semantic_cache_identity`, defaulting to `None`; existing adapters
  execute live until they attest this specific path. Tracing and runtime handles
  preserve attestations. Failed or incomplete runs discard entries for their
  snapshot. Explicit retriage stays fresh. Persisted findings, decisions and tool
  inputs remain compatible; no provider or model fallback is added.

- Explicit generation references open pinned finding readers without requesting
  a current folded-page anchor. Earlier observations stay readable beside the
  current list, with existing selection disclosures and decision/source guards.
  No finding identity or stored format changes.

- Terminal input uses a pinned local crossterm 0.29.0 patch with its original
  archive and license retained. The two Unix parsers preserve repeated Escape
  presses and Escape followed by navigation; typed and pasted sequence-looking
  text stays literal. Legacy Alt-navigation double prefixes are interpreted as
  Escape then navigation; explicit encoded modifiers remain supported. Windows
  input and persisted investigation/module contracts are unchanged. The risk
  gate authenticates copied upstream code and scores every changed local function.

- Collapsed paste exposes inspection, clear, interrupt and undo at compact
  widths. Ctrl+Y can inspect the nearest paste block after appended text;
  inspection leaves the draft and cursor unchanged. Expansion and deletion keep
  their existing cursor targeting. Inspector controls fit at 40×12 and Map
  gallery paging replaces generic paging guidance. No persisted formats change.

- Foreground completion retains composer focus over newer drafts, including
  Unicode cursor position and collapsed multiline paste. Empty returns and
  background focus keep their existing behavior. Result shortcuts require an
  empty composer, including remapped keys. Result hints and footer use the same
  availability check and name the configured prompt-focus action for a held
  Navigate draft. Stored phase, finding, context and allowance formats are unchanged.

- `dep-hygiene:check` now inspects recognized manifests in nested directories
  through one bounded file inventory. Symlinks, repository state, installed
  dependencies and build output are excluded. Structured document failures keep
  other policy signals and return partial results with `data.inspection` counts,
  limits, exclusions and gaps. Source hashes bind the result to its inspected
  target. These checks inspect version constraints, without advisory lookup.
  The public `DepHygieneReport` shape and scanner unit struct remain unchanged;
  legacy APIs without a coverage channel now return an error for incomplete
  inspection. Directory scopes remain supported; accepted exact-file scopes
  still refuse before discovery. SAST readable output now includes recorded
  reasons for partial engine outcomes, matching its existing structured warnings.

- `cpg:build` moves to Labs and auxiliary Map work. Exact tool names, options,
  aliases and graph paths remain available. Completed graphs cannot publish a
  Map checkpoint. A later language failure returns a partial receipt with saved
  graphs and its stop reason. Build output adds the actual `sourceRoot` and
  `stopReason`; import adds `currentCheckoutApplicability: "not_assessed"`.
  Import now refuses `languages`, `subdir` and `maxSourceFiles` instead of ignoring
  them. Remove those stored/inline build options before importing. Graph formats
  remain unchanged. Collection bounds and mid-operation cancellation remain
  experimental; the file cap is a frontend construction limit.

- Report keeps a short source-status notice visible while reading earlier-source
  studies, explicitly selected studies and workspace history. Paging uses the
  remaining reader height. Shared structured export metadata adds
  `currentCheckoutApplicability: "not_assessed"`; recorded finding source and
  decision applicability keep their existing meanings. No current-checkout
  reassessment runs during export, and no persisted investigation format changes.

- Idle compact Review navigation reclaims passive status and repeated workflow
  guidance for the finding. Source drift, local paging/back keys and the composer
  remain visible; decision gates, active work and typing keep ordinary chrome.
  The shared rendered geometry also sets PageDown distance. Compact prompt copy
  follows configured and unbound keys. No persisted format or dispatch changes.

- `sast:scan` adds optional `agenticMaxModelTurns`, with the
  `agentic_max_model_turns` alias and range 1 through 40. It requires the agentic
  task, reaches its existing per-query limit, and leaves omitted defaults intact.
  Canonical prepared input, frozen plans and Settings retain it. Internal repairs
  and retries still share the investigation allowance; no dollar ceiling is added.

- Coverage recommendations no longer infer saturation or force gap-fill from
  historical record counts. Parent/engine records cannot establish comparable
  passes or diminishing returns. Existing `Saturated` and `all_baselines` public
  contracts remain for compatibility; new recommendations do not use them.

- Allowance approval and inspection receipts now state the calls available for
  context, scope, scans and lessons after protecting Review/Report capacity.
  The value uses the shared snapshot domain calculation. This adds a public
  `AllowanceSnapshot::non_review_remaining` helper and additive receipt text;
  serialized allowance formats, approval limits and admission remain unchanged.
  Available call capacity does not approve additional work or a dollar ceiling.

- Campaign overview wraps the complete campaign identity, worker configuration,
  reported cost, limit explanations and action list before paging. Narrow
  layouts group summary fields; wide layouts retain a compact summary when it
  fits. Empty occurrence guidance wraps too. Shared section dividers measure
  Unicode terminal columns. The summary has one presentation owner; approved
  work, dispatch, spending and persisted formats retain their contracts.

- Campaign navigation uses the full frame at 18 rows or fewer, with pinned
  recovery and action controls. Paging and selected-job positioning use the
  same actual reader area. Composer and palette controls use the configured
  key labels; returning preserves the draft and reading position. Questions,
  confirmations and study editors keep priority. Taller layouts, plain output,
  approved jobs, spending and persisted formats retain their existing contracts.

- Setup adds a read-only `Tab` detail reader with paging, per-row reading
  position and `Tab`/`Esc` return. `Enter` in this reader starts no work.
  Paste returns to the existing composer and retains the normal paste-block
  behavior. Short overviews keep Start Map visible and expose complete row
  explanations through the reader. Plain output includes the same complete
  text. The additive internal editor state is `SetupEditor::Details`; no
  tool option, phase, context, approval or persisted schema changes.

- Setup's Map plan adds an explicit `Import context document` action using
  `threat-model:import`. It is never preselected, needs no model, and presets
  the existing `activate` option to false for an inactive revision. Explicit
  option edits still control activation. The Context import row opens its
  declared Path option. A missing document source blocks Start Map and direct
  plan confirmation; file contents are checked during execution. Import and
  generation require separate Map reviews. Existing CLI/run defaults, inline
  document precedence, option names and stored context formats are unchanged.
  The additive planning identity is `PlanningTaskId::ImportThreatModel`.

- Direct Map, Scan and Review verbs open a pending durable result for its
  explicit decision. They no longer open a new planner over that result;
  `plan <phase>` remains the deliberate planning action. No result is selected
  or accepted by navigation alone. Persisted phase formats are unchanged.

- An owned campaign dispatcher failure now retains its bounded, redacted log
  explanation in the shell. Refresh and campaign selection preserve the cause
  for its original target and campaign; background completion keeps focus and
  the composer intact. Missing or unreadable logs remain explicit errors. The
  notice is session state, while `logs/dispatcher.log` retains the current
  launch's diagnostic until the next launch replaces it. Successful relaunch
  clears the earlier notice. The complete cause precedes the job table and
  failure controls keep review and paging visible in narrow terminals. No job,
  source, allowance or persisted queue format is changed.

- Investigation report captions say `none recorded for discovery` when the
  frozen discovery model field is absent. They do not infer that preparation
  or review used no model, or certify model history omitted by a legacy
  receipt. Structured model fields and existing report formats are unchanged.

- `worklist:rank` is auxiliary Map work with `phase_result: false`. Reprepare
  frozen work whose descriptor binding changed; existing plans and receipts
  are not rewritten. Its declared `target` now selects the actual canonical
  workspace, with isolated read-only child finding history. Results add
  `target` and `sourceFreshnessVerified: false` while retaining worklist fields.
  Unsupported true requests for `includeFanIn` and its aliases fail explicitly.
  Default false remains compatible. The TUI wraps full evidence, shows capped
  totals, preserves target ownership and reads saved context after restart.

- `coverage:recommend` rejects limits outside 1 through 500 rather than silently
  defaulting invalid values. Results add `recommendationTotal`, `target`,
  `sourceMeaning` and `sourceFreshnessVerified: false`. Coverage readers never
  initialize or migrate existing databases; restore an initialized backup or
  migrate version 0 explicitly before reading it. Schema version 1 and baseline
  formats are unchanged. Reads refuse more than 10,000 materialized baseline or
  current finding-path rows. Returned row bounds do not cap SQLite processing
  or total latency. Writable producers retain explicit initialization.

- License scanning now uses bounded candidate membership and ignores its own
  `.kuzushi` analysis artifacts. Traversal above 100,000 entries, 50,000 files
  or 64 directory levels fails. License-file read failures retain their causes;
  an incomplete 64 KiB header prefix cannot manufacture a missing-header
  finding. Existing rule ids, fingerprints, option aliases and report fields
  remain compatible. Direct results add shared `snapshotHash`/`treeHash`
  source references and can become partial when source verification fails.
  Source capture and verification perform separate IO. Existing historical
  findings are retained; no disappearance alone establishes a fix. Direct
  execution still lacks SAST's composite coverage receipt. Directory-scoped
  SAST execution remains the supported coverage path; exact-file scopes fail
  instead of silently widening.

- Exact `threat-model:read` receipts add versioned `scannerContextPreview`
  metadata. It renders the existing agentic/triage threat-model digest, with
  text hash, item/field limits and omissions. Old receipts lacking this field
  remain readable; the TUI shows reread guidance for their missing projection.
  The context picker adds `p` for this read-only view and `Home`/`End` for text
  navigation. Existing menu choices keep their order. Context references,
  documents, accepted plans, model selection and execution prompt text remain
  unchanged. Preview hashes identify the digest portion only. Runtime source
  checks, supporting context and other engines' context behavior remain separate.
  Omission notices now identify selected ordinary fields, open questions and
  flattened historical pattern limits. Matching pattern-code cuts share one
  notice with exact indexes and counts for each field. Schema version 1 and
  digest text/hash remain compatible; no accepted work is rewritten.

- `sbom-scan:scan` now declares Map with `phase_result: false`; dependency
  inventory cannot complete Map or Scan. Its tool name, input options,
  runtime-free execution and output formats remain compatible. Reprepare frozen
  work if its descriptor binding changed. Existing accepted plans and historical
  phase receipts are not rewritten. SBOM errors now retain their underlying
  cause, including size-limit failures. The shell Components projection consumes
  completed results, clears current package claims on structured failures and
  keeps recovery guidance reachable. Internal presentation fields add no
  persisted schema. Reports still have no authenticated source revision.
  Gallery Page Up and Page Down now use the visible document body rather than
  a fixed ten-row jump. Failure text wraps before page selection; no report
  content or tool input is changed by this reading correction.
  Compact galleries retain an error badge and Logs link without reserving a
  three-row preview that could hide the entire document body.

- Dependency inventory now declares `maxTotalBytes` (64 MiB default, 512 MiB
  maximum) and `maxFileBytes` (64 MiB default and maximum). Parser stages reuse
  one captured copy of each input. Inventories exceeding either allowance fail
  without publishing components; explicitly approve different input limits
  before rerunning. Captured bytes remain in memory until the operation ends.
  Direct results add `data.inspection` with limits, reserved/read bytes and
  captured-input hashes, including available evidence on failure. Existing
  report fields and `scan_sbom` callers remain compatible; the additive
  `scan_sbom_with_options` API returns inspection evidence separately. This is
  a per-operation capture, not authenticated Git freshness or complete coverage.
  Reprepare frozen dispatch inputs if the changed descriptor binding requires it.

- Map readers now retain recorded investigation accounting across explicit
  immutable context copies when the current producing run has no allowance
  reference. Recovery authenticates up to 64 `sourceRevisionId` links and their
  producing results. Damaged, missing or excessive known history now refuses
  implicit continuation instead of silently starting unbound spending. Restore
  the original receipt/history and reopen the form. Legacy roots without an
  accounting origin stay readable and unbound. Current run references take
  precedence. JSON, descriptors, existing approvals and plan digests remain
  unchanged; no approval transfers to newly prepared work.

- Context sample limits now reject negative, zero, non-integer and above-2000
  values instead of silently substituting or clipping them. Review saved
  `sampleLimit`, `limit` or `sample_limit` options explicitly before retrying.
  Both context actions retain their names, aliases and default of 200.
  Sampling uses recorded inventory membership, with depth-then-path ordering;
  Git tracked enumeration can therefore differ from older filesystem samples.
  `fileIndex.enumeration` and `fileIndex.sampleOrder` are additive. Existing
  snapshots stay readable and disclose unknown extent when inspection metadata
  is unavailable. Rust `ContextSnapshotView` literals must initialize the new
  `inspection` field, using `None` for legacy or unavailable receipts. Reprepare
  frozen work when its descriptor binding changed; accepted plans are not
  rewritten automatically.
  Context values now wrap and page steps follow the actual visible body;
  stored inputs and plain projections are unchanged.

- Regeneration campaign results remain inactive context drafts and cannot
  directly create a Map checkpoint. Compare the draft, save an exact checked
  revision with `threat-model:verify`, then review the checked reference with
  `campaign:context-map`. Existing draft objects and run receipts stay readable;
  recovery does not repeat synthesis or transfer acceptance to another revision.

- Finding pages and full shell Review projections now read related ledger
  queries in one SQLite snapshot. Concurrent commits remain available to the
  next read; page cursors and manual decisions retain their original evidence
  bindings. `FindingStore::with_projection_snapshot` is additive, synchronous
  and connection-owned. Nested readers join the caller's transaction. It
  freezes database reads from the first query, does not freeze filesystem
  artifacts and is not a write-authorization gate. Public JSON and tool inputs
  remain unchanged. Long reads may retain WAL history until the snapshot closes.

- The study's Source and context surface adds a readable Settings view before
  the complete JSON view. Frozen values remain authoritative; help comes from
  current tool descriptors and unknown historical keys remain visible.
  Legacy execution fields remain inspectable together without promoting
  execution, reproducer or patch actions. Their values are never rewritten.
  Tab/Shift+Tab retain independent positions for Overview, Inputs, Settings
  and JSON. Plain output includes the same content. This is presentation only;
  prepared inputs, plan digests, approvals, execution and artifact schemas do
  not change. The former Options tab is labeled JSON.

- Report presentation choices are saved in the operator-owned
  `.kuzushi/v3/report-choices/<canonical-target-hash>.json` namespace, schema 1.
  `S` saves format, per-format destinations, completeness and provenance detail;
  valid choices also save on explicit export. Restart restores those choices
  without restoring work approval, study selection, history scope or export
  receipts. Target-local files cannot steer them. Malformed choices remain
  visible; export preserves the damaged file and explicit `S` replaces it with
  the reviewed current values. CLI export defaults and public tool inputs stay
  unchanged. Store reads/writes are bounded to 32 KiB and destinations to 4096
  bytes each. Unknown schema versions and foreign targets are rejected.

- Recommendation regeneration preserves existing strategy proposal records.
  First-generation legacy ids remain readable; later identity collisions get
  a `-draft-<uuid>` suffix. Use the ids returned by the current `strategy.json`
  artifact or queue rather than assuming a legacy id always names the newest
  suggestion. Reviewed proposals never transfer status, approved amounts or
  results to a new generation. Identical unreviewed drafts in the same named
  run may be reused; unnamed runs create separate drafts. JSON fields and
  ledger paths remain compatible, including the existing 4 MiB write limit.
  Workspace corrections are applied before assigning the new identity.
  `strategy inspect <id>` adds a read-only, target-bound detail reader.

- `module-recommender:recommend` now defaults to deterministic ranking even
  when a model is configured. Explicit `useModelRanking=true` requires an
  approved `allowanceRef` before runtime construction. Ranking uses one
  tool-free request through the shared account; errors and invalid output do
  not trigger deterministic substitution or output repair. Requested output
  tokens are not a strict charge ceiling when the adapter cannot enforce them.
  The retained Compatibility tool uses Operate, InputAware runtime policy and
  no phase result. Reprepare saved work whose descriptor binding changed.
  Inventory and findings sampling receipts are additive; clipped inspection
  returns partial work. Reports remain in canonical `result.json`. The shell
  `recommendations` reader also reads legacy snapshots, discloses earlier
  reports after newer activity, and offers explicit deterministic refresh.
  `recommend` continues to open the phase-native capability catalog.

- Pending Setup hides journey/autonomy chips and screen-context phase labels
  across utility views. The wide identity rail uses Target until commitment;
  durable workflow reality remains available separately. Structured failed and
  partial results now use bounded transcript receipts with a detail action.
  Curated output, persisted payloads and failure context remain compatible.
  Generic recovery names the failed tool's options and recorded failure details;
  study-specific guidance is retained. Restoring a draft in Navigate mode logs
  how to return to the command line without changing input ownership.

- Explicitly reopening Setup refreshes previously cached target facts through
  the existing asynchronous, generation-checked inspector. Pending inspection
  is retained without duplication. This creates no investigation work and does
  not establish continuous source freshness. Stored formats remain unchanged.

- Coverage history inspection (`coverage:baselines`, `coverage:sweep`,
  `coverage:recommend`) now uses Operate with no phase result. It cannot create
  an accepted Map. Tool names, inputs, baseline rows and the SQLite schema remain
  compatible; reprepare frozen work whose descriptor binding changed. Sweep
  adds the `source-unverified` verdict with `dirty-working-tree`, `dirty-baseline`
  or `scope-unavailable` reasons. Consumers must handle unknown verdicts
  conservatively. Root appears in `unbaselinedScopes` when no baseline exists.
  Baselines and sweep add `scopeCoverageVerified: false`; sweep also adds
  `findingFixVerified: false`. These records cannot certify complete coverage
  or a finding fix. Skip writes recheck source/history and use a ledger
  transaction. Git subprocesses have time/output limits and NUL-separated paths.

- Operational inspection (`config:show`, `router:show`, `workspace:status`,
  `threat-model:methodologies`) and legacy `engagement:aim` now use Operate and
  cannot own a Map result. The harness action is Compatibility in default tool
  discovery; exact dispatch and its existing TOML/input formats remain intact.
  Its result adds `data.compatibility` with explicit unenforced-budget and
  unapproved-work flags and the `campaign:study` replacement. Existing historical
  receipts are retained; reprepare any frozen operation whose descriptor changed.
  Configuration and routing retain their structured data and add readable values.
  Startup uses a current 32-entry history prefix to distinguish operational-only
  history from an investigation. Cold, incomplete or unclassified history
  preserves resume behavior without rebuilding or claiming phase completion.

- `findings:ground` adds bounded candidate/source-read options, per-citation
  inspection data, canonical target/Git facts and a qualified coverage receipt.
  Existing checked/count/revision fields remain readable. Additional candidates,
  unavailable sources, cancellation and audit failures return partial results.
  Audit identity includes source and revision; original observations and verdicts
  remain unchanged. Existing audits remain as history. Grounding is auxiliary
  and cannot replace a Review result. Cached import citations remain historical.

- Completed ledger imports replay without inserting or re-grounding observations.
  Failed/running imports retain recovery behavior. Import JSON, aliases and run-id
  formats remain compatible. Import now uses Review and `phase_result: false`;
  retained Map history is unchanged. Explicit TargetWrite authorization remains.
  Imported ids cannot establish local Map/Scan completion. Reprepare saved work
  whose frozen descriptor binding no longer matches.

- Study comparison input collection is now iterative and bounded. Each
  comparison capture shares a 100,000-entry and 512 MiB read limit across
  executable files, CPG cache files, prompt overrides and house rules. Engine
  files are limited to 128 MiB; overrides keep their existing 16 MiB file
  limit. A 30-second deadline is checked between reads. Source inventory and
  managed CodeQL database authentication retain their separate checks. Limit,
  symlink or changed-file failures refuse a complete comparison identity.
  Existing sorted content digests are preserved for supported input trees.
  Explicit `semgrepBinary` now binds that executable's content, so affected
  older plans must be prepared and approved again before execution. Existing
  plan formats remain readable; no stored artifact migration is needed.
  Automatic SAST selection limits the standalone Cargo advisory version probe
  to two seconds and 64 KiB per output stream. Missing dependencies retain
  disclosed optional skips; failed or timed-out probes refuse preparation.
  Filtered automatic selection avoids probing a disabled Cargo advisory task.

- Findings page cursors now bind the matching finding content, decisions,
  aliases and relevant source-run facts. Unrelated run bookkeeping can advance
  the disclosed watermark without invalidating the next headless page. Changed
  findings, decisions, suppression state, query, target or relevant source-run
  facts still require reloading the first page. The existing cursor envelope
  stays version 1; cursors created before this change require a first-page
  reload. The before/after consistency check during a read remains in place.
  `findings:list` adds a `suppressed` boolean to each JSON row. It describes
  current lifecycle state separately from the human decision and the retained
  `proof_confidence` compatibility field. Review displays `suppressed` for that
  state instead of implying a human dismissal. Existing consumers can ignore
  the additive field.

- Suppression actions now declare their required findings store. `suppress:list`
  declares `workspace-write` because it reconciles expired or removed rules in
  the ledger, and respects the Review autonomy ceiling. `suppress:remove` requires
  `id` during shared preparation; `ruleId` and `rule_id` are declared aliases.
  The three suppression actions and `findings:dismiss` are auxiliary results.
  They cannot replace a selected phase result or the implicit report source.
  Report source selection honors the existing `phase_result` descriptor field
  through the dispatch registry. Explicit `report:build runId=...` remains
  available for auxiliary runs. Tool names, rule files and event formats remain
  compatible; no data migration is needed.

- `threat-model:build` adds optional `scanScopeRef` and `inheritedContextRef`
  for one approved inactive context synthesis over accepted file membership.
  Existing directory and repository builds keep their behavior. Group builds
  use the shared context-study campaign, accounting and revision store; they
  create no discovery work or global context changes. Generated documents add
  `provenance.scopeContext.receipt` with bounded source and inheritance evidence.
  Selected-text regeneration reuses this exact group instead of widening it.
  `campaign:context-study` adds optional `scopeStudyOrigin` and its version 1
  return draft. JSON readers can ignore the new field. Rust callers constructing
  `ContextStudyReceipt` literals must set `scope_study_origin: None` unless
  supplying a checked `ScopeStudyOriginV1`. This metadata grants no work
  approval; existing plan kinds and receipts remain readable.

- Scope studies add a TUI context association browser using the existing
  `scopeCases[].threatModelRef` contract. Missing references inherit common
  context; explicit null omits it; exact references override it. Inactive edits,
  inspection and selection preserve global context and sibling associations.
  Association changes require a newly frozen plan and separate approval,
  retaining the investigation allowance. No artifact migration is needed.

- `campaign:study` adds optional `scopeProposalRef` and `scopeCases` (with snake
  aliases) for one finite study over explicitly selected accepted boundaries.
  It emits `kind: scope-study`, uses the existing campaign dispatcher and durable
  allowance, and freezes at most 100 jobs across one to nine scope cases.
  Cases inherit a frozen common context or select an explicit immutable override
  or omission. Context matrices and historical baseline experiments remain
  separate actions. Workers cannot append sibling or follow-up jobs.
  `InvestigationReportDocument` adds `ScopeStudy`; Rust exhaustive consumers must
  handle the variant. `ScopeStudyReceipt`, its metadata, and scoped occurrence
  receipts are additive. Recurrence denominators stay inside each boundary.
  Older executors that do not understand this plan kind must refuse execution.
  Existing single-scope batch and context-matrix formats remain unchanged.
  In the TUI, Space marks accepted discovery boundaries and p plans the marked
  set; Back preserves selection. Every change requires a new plan and approval.

- Standard agentic discovery now accepts `scanScopeRef` through the shared
  prepared dispatcher. It requires `mcps=false`, the standard strategy, and no
  include/exclude filters. The selected runtime must acknowledge the exact
  accepted discovery/context file union before execution and in the executing
  response. No model or runtime fallback is introduced. Membership is bounded
  to 100,000 literal files and 8 MiB serialized data. `AgentToolPolicy` adds
  optional `readScope`; Rust literals add `read_scope: None`.
  `AgentToolPolicyReceipt` adds optional `readScopeSha256`; literals add
  `read_scope_sha256: None`. `AgenticSastReport` adds optional `scope` and
  default-empty `outOfScopeObservations`; legacy literals add `scope: None`
  and `out_of_scope_observations: Vec::new()`. Old JSON remains readable.
  Observations outside discovery stay in canonical run results and never
  become findings for that scoped job. Study engine selection offers an
  explicit draft-only file-tool choice. Existing plans require regeneration
  and approval after their descriptor contract changes.

- Standard agentic preparation now walks iteratively with a shared 100,000-entry
  limit and a conservative 512 MiB read allowance. `maxInventoryFiles` and
  `maxBytesPerFile` are declared on both SAST surfaces; defaults remain 80 and
  2048. The byte option limits snippets before decoding. Binary inspection can
  read up to `max(4096, maxBytesPerFile) + 1` bytes per candidate. Failed and
  binary-looking reads retain their conservative reservations.
  `AgenticSastReport` adds optional `inventoryCoverage`; Rust literal consumers
  must add `inventory_coverage: None` for legacy reports. Missing legacy receipts
  remain unknown. Preparation limits and omissions propagate into prompts,
  canonical results, Scan engine details and expanded investigation reports.
  These receipts describe preparation, never complete repository coverage.
  Unstarted studies need regeneration and explicit approval after descriptor
  defaults change; historical completed studies stay readable. Compatibility
  snippet consumers now fail honestly at walk/read limits when they cannot
  retain a partial receipt. Runtime and model selection are unchanged.

- Trend history readers retain at most 90 valid snapshots from the final
  1 MiB, oldest first within that recent window. Larger requested limits are
  clamped; partial and malformed lines are skipped. History remains append-only,
  and campaign spending totals still come from campaign receipts. The displayed
  sparkline is labeled as recent history. Status adds `historyWindow` with the
  read and row limits. False-positive trends remain unavailable when a snapshot
  has no decisions. The compact text label groups count, rate and spending;
  `history_reading_lines` exposes those same groups for narrow readers.

- Tool descriptors add optional `discoveryMaturity` and default-false
  `costDataProjection`. Older descriptors keep their serialized identity when
  neither is set. `ModuleMaturity` is now shared by the descriptor crate; the
  existing Core export remains a compatibility shim. Rust struct-literal
  consumers must add `discovery_maturity: None` and `cost_data_projection: false`.
  Tool tiers may restrict Core modules but cannot promote a Labs or Compatibility
  owner. Exact dispatch and `--all` remain available. The local dynamic host
  preserves and validates `discoveryMaturity`.

- `campaign:plan` and `campaign:coverage` are Compatibility tools. Use
  `campaign:study` and the investigation Report for accepted scopes. Status and
  coverage are operational actions; status retains its trend-history write,
  while coverage is a reader. `ToolClassification` adds `Operate` for declared
  workspace/target operations; external actions and repository execution remain
  unclassified in that phase. Rust exhaustive matches must handle the new
  variant. Operational runs no longer displace analysis in implicit reports.

- Historical coverage adds `excludedJobs`, `coverageMeaning` and `limitations`.
  `CoverageReport` Rust literals must add `excluded_jobs: 0`. Non-discovery,
  unclassified and modern non-shard jobs no longer populate legacy cells. Old
  cell names remain job-progress values, never a current-source coverage claim.

- The compatibility `campaign:plan` now prepares every child input before
  publishing a plan and cannot contribute Map evidence. Existing plan IDs
  refuse replacement; use a new `campaignId` for a revised plan. Its optional
  `scopeInventory` receipt links an authenticated inventory artifact and
  discloses inspection limits. Scope files use one bounded inventory with no
  recursive traversal, at most 100,000 total file memberships and 4 MiB per
  list. Incomplete enumeration refuses planning. Existing scope-file consumers
  keep the same line format. Standard agentic discovery refuses this legacy
  scope-file adapter; use accepted scopes through `campaign:study`. Explicit
  `full-mode:hunt` remains a compatibility consumer and does not accept threat
  seasoning. No strategy, model or runtime changes silently.

- Runtime-free status projects historical spending under its existing `data`
  fields. Shared dispatch adds `dataCostScope: projection` from the resolved
  descriptor and removes module-supplied markers. Current execution cost is
  parsed from envelope fields in that case; historical values stay unchanged.
  Model-backed tools cannot declare this scope. Missing current cost remains
  unavailable, and an operational read cannot add old spend to its own run.
  This declaration is supported by Rust descriptors only. The local KWP host
  rejects `costDataProjection`: worker cost claims are sanitized and current
  execution charges remain owned by the broker.

- Model-backed discovery and Review plans add declared `threatModelDigestRef`
  schema 1. Its authenticated, target-bound blob freezes exact threat-model
  text, absence, limits and omissions separately from supporting Map text.
  The 512 KiB serialized limit is a storage bound, not a token or dollar cap.
  The reference participates in existing prepared-input and approval hashes.
  Execution rechecks source and reviewed-lesson eligibility, then consumes
  saved bytes without invoking the current renderer. Historical reads remain
  available after source drift. `threat-model:read` accepts the reference with
  its exact `threatModelRef`; the study picker uses it for matching receipts.
  Missing or damaged objects never trigger context substitution. Legacy
  approved model work without this binding requires a separately prepared and
  approved replacement; consumed attempts, spending and history remain intact.
  Unbudgeted direct calls retain their compatibility renderer. Imported variant
  patterns are described as unverified leads, not confirmed current findings.

- Frozen scanner-context inspection adds `frozenReference` to its version-1
  preview metadata. This identifies the authenticated object read, without
  changing saved text or artifact formats. The study picker matches both the
  context revision and this reference before accepting a completed read. Late
  ordinary reads or another saved projection cannot replace the current plan's
  preview, scroll or draft. Ordinary revision inspection remains unbound.

- Discovery plans add `scanContextRef` schema 1 to pin the agentic adapter's
  supplemental Map text in an authenticated, target-bound content object. The
  64 KiB limit includes metadata. Empty snapshots remain empty across retries
  and resumed passes; explicit null omits supplementation. Other adapters do
  not consume this text. Plan equivalence adds optional
  `supportingContextSha256`. Old receipts without it remain readable; existing
  unstarted plans need explicit preparation and approval after descriptor
  changes. Historical inspection permits source drift, while execution refuses
  it. `StudyPlanReceipt` and `ContextMatrixReceipt` add optional
  `supportingContext` for the authenticated text shown before approval. Rust
  consumers constructing either receipt must add `supporting_context: None`.

- `findings:lesson-generate` adds one tool-free model synthesis request under
  the investigation's Learning allowance. `campaign:context-study` can freeze
  its exact human confirmation and observation as one job. Approval and launch
  remain separate. Invalid output, changed confirmation and cancellation do not
  save a draft or start repair requests. Lesson acceptance remains human-owned.

- Finding exports add an optional `lessons` array with exact current lesson
  references, text, origin, generation receipt, review state and context
  eligibility. JSON and JSONL preserve it; SARIF uses `kuzushiLessons` result
  properties and Markdown bundles retain indented JSON records. CSV and the
  compatibility findings format disclose `lessons` in omitted fields. Existing
  finding verdicts remain unchanged. Older export readers may ignore the new
  field. Rust consumers constructing `WorkspaceFindingExportRecord` literals
  must add `lessons: Vec::new()` or use its existing `Default` implementation.
  Reports containing lesson records cannot supply automatic artifact context,
  including reports saved at custom paths. Reuse still requires explicit exact
  accepted references.

- Reviewed lessons add immutable `finding-lesson-v1` diagnostic records to the
  existing finding audit ledger. `findings:lessons`, `findings:lesson-save` and
  `findings:lesson-review` preserve finding ids, observations and decisions.
  Exact `lessonRef` values contain lesson id, revision and content digest.
  Editing produces a new draft revision. `threat-model:reuse-lessons` creates
  an inactive immutable context copy with up to eight explicitly selected
  accepted snapshots. Empty selection removes lessons from the copy.
  Older binaries ignore this audit namespace and cannot validate lesson
  retirement in saved context. Upgrade readers, writers and scanners together
  before using contexts containing `reviewedLessons`. Existing contexts without
  this field keep their current reader contract.

- Tool descriptors add optional `allowance_category`, serialized only when
  present. Existing descriptors keep their previous serialized shape and
  phase-based accounting. An explicit learning category charges learning work
  rather than protected finding-review calls. This metadata adds no requests,
  allowance approval, fallback or automatic lesson generation.

- Unstarted parked scan trials now contribute to pending work instead of
  failure counts. Their recorded state and reason remain unchanged. Explicit
  failed trials and attempted parked trials retain failure semantics. Old gate
  receipts may need explicit recomputation when their stored counts include
  unstarted parked trials; original receipts are retained.
  Model-backed prepared dispatch checks call capacity before executor entry,
  while each transport attempt still needs its own atomic reservation.
  Explicit fixed-plan launches can resume unstarted parked jobs without adding
  jobs or resetting durable allowance consumption.

- `campaign:study` adds optional `contextCases` (`context_cases`) and
  `baselineCaseId` (`baseline_case_id`). These produce the additive
  `context-matrix` campaign kind with schema-1 `contextMatrix` metadata and
  a typed `ContextMatrixReceipt`. Each case retains its own condition key;
  there is no combined recurrence denominator. Readers must select the receipt
  by campaign kind. Existing single-batch constructors remain unchanged and
  refuse matrix input. The result reader refreshes on entry, preserves exact
  plan identity, and keeps missing accounting from resetting recorded spending.
  Matrix report export uses the additive `InvestigationReportDocument` reader
  and a schema-1 `context-matrix` receipt. Single-study readers and constructors
  stay compatible. Matrix receipts retain per-case conditions and occurrence;
  they have no top-level combined equivalence key or recurrence denominator.
  CSV and external scanner row contracts stay unchanged through sidecar receipts.
  Matrix dispatch now publishes authenticated completed or partial work into
  the existing Scan journal. Results remain unselected until explicit operator
  acceptance, including acknowledgement of partial work. Recovery does not
  duplicate the attempt or execute completed jobs. Missing source identity and
  source drift keep observations available as history and block progression.
  The shell case editor adds exact-revision inspection, draft naming and
  case-specific replacement. Display-name changes retain stable case ids,
  baseline roles and spending while invalidating the prepared draft.
  `ContextCaseInput::validate` is public so editors reuse the existing pure
  validation rules. Serialized case, plan and artifact formats are unchanged.

- `campaign:study` adds optional `contextBaselineRunId` for a separately approved
  context candidate. The existing version-1 scan-batch plan adds optional
  `contextExperiment` schema-1 metadata. It freezes the named completed SAST
  baseline, candidate conditions, controlled-input digest and baseline
  investigation. Only context may differ; other source, scope, options, model,
  runtime, prompt, engine and descriptor identities must match. Approval rereads
  baseline evidence. Missing accounting or partial/unverifiable work is rejected.
  Existing plans without the option remain unchanged. Candidate passes still
  share one condition key; ordinary recurrence does not combine contexts.
  `campaign:allowance` adds `target` to its read-only result so late shell reads
  cannot replace another target's allowance. Public plan/receipt constructors
  and existing context, findings and allowance storage formats stay compatible.

- `threat-model:regenerate` adds selected explanatory-text synthesis through
  shared prepared dispatch and the existing fixed context-study campaign.
  It requires an exact `threatModelRef`, one to eight editable `fields`, a
  selected model and an approved `allowanceRef`. Optional `guidance` is limited
  to 2048 bytes. Source and prompt projections are bounded. One synthesis
  request runs with tools disabled; transport retries use the same allowance.
  Invalid or partial output causes no repair request. The result is an inactive
  new lineage with its exact parent, source excerpts and model receipt under
  versioned `provenance.regeneration`. Existing source metadata, human edits,
  unselected fields and the active mirror remain intact. A final source-identity
  failure preserves the historical draft with a partial receipt and
  `sourceCurrent=false`. Existing storage and public tool inputs are unchanged.

- `threat-model:verify` adds optional `threatModelRef`. An exact-reference check
  requires the revision's recorded content hash and SHA to match the selected
  workspace, inherits that revision's scope, and saves an inactive checked
  revision when `write=true`. It preserves the active pointer and mirror.
  `write=false` returns the check without publishing. Missing identity or source
  drift stops the check, including after a store-lock wait. A final source-check
  failure returns a partial receipt. Existing unbound active/scoped checks retain
  their behavior. Stored formats and public commit APIs remain compatible.
  Exact reads add `sourceState` with a versioned status/message. They compare
  source identity using the bounded, cancellable content walker without changing
  the document. Unavailable identity stays unknown. The browser labels stored
  checks as historical and displays the source state captured at inspection.

- `threat-model:revise` is an additive, runtime-free action. It accepts an exact
  `threatModelRef`, reviewed `edits` (`pointer`, `text`) and optional copy `label`.
  It creates an inactive lineage with `sourceRevisionId`, keeps the original
  objects and active mirror, and clears the old verification stamp. Editable
  fields are overview, component description/purpose and question answers.
  Text is limited to 16 KiB per field and 64 edits per copy. Existing strings in
  `openQuestions` become question/answer objects only in the edited revision.
  The shared store now refuses objects beyond its existing 16 MiB reader limit
  before writing an unreadable object. Existing public storage formats and
  activate/restore commands remain compatible.

- Review resolution now uses immutable event sequence, with projection id for
  legacy records, instead of display timestamps. Human priority is unchanged;
  cached triage cannot manufacture a newer review. The shared resolver exposes
  `record_id()` so source readers and exports use the same exact decision.
  `reviewDecisionBasis` adds `sourceApplicability`: `latest_observation`,
  `matching_recorded_source`, `reassessment_required`, `later_source_unverified`,
  or `unrecorded_source`. Rust constructors must supply the additive field.
  `review_completion_for_findings` exposes source-qualified progress without
  changing verdicts or events. Dirty/unversioned later observations without a
  known repository identity conservatively require reassessment. Legacy
  unrecorded sources remain readable and require an explicit source-bound review
  to complete the guided current-source journey. Stored verdict export filters
  retain their compatibility semantics. No database migration is performed.

- Capability preparation now shows recovery guidance in both modal and plain
  readers. Short modals wrap it instead of clipping the options command.
  Runtime-backed selection checks the existing model/auth binding policy and
  directs incompatible configuration to `doctor`. Deterministic inputs stay
  runtime-free. No dispatch option, persisted artifact or public API changes.

- Findings page metadata adds `continuityAnchors` alongside unchanged exact
  `anchors` and snapshot-bound cursors. Rust `FindingPageMetadata` constructors
  must supply `continuity_anchors`; `Default` supplies an empty vector. Opaque
  version-one continuity values prefer the original generation, then follow
  exactly one matching identity and fingerprint within the current query.
  Variants, ambiguous matches and unsupported tokens do not become implicit
  selections. The existing descriptor-backed `anchor` option accepts both
  forms. Public generation anchors keep their previous meaning.
  Passive Review navigation uses continuity, while explicit historical pins
  and manual decisions retain exact generation and read watermark. A changed
  source requires opening the current row before recording a new decision.

- Native scanner primitives now record terminal execution before the owning
  module reconciles observation gaps. Shared `sast:scan` saves its actual Scan
  scope and engine receipt first, then reconciles only when both the receipt
  and ledger run are completed. This fixes empty-result gaps and prevents a
  positive control in a scoped scan from marking unscanned findings absent.
  Failed and partial work remains ineligible. Primitive API signatures and
  public `record_run_finished` behavior are unchanged; direct primitive callers
  that need reconciliation must first persist their real Scan receipt and then
  explicitly finalize that ledger run through `record_run_finished`.

- Review exports add nullable `reviewDecisionBasis.sourceGit` and
  `reviewDecisionBasis.laterObservation.sourceGit`. They contain recorded full
  SHA, branch and dirty state; unavailable or invalid metadata remains null.
  Export never substitutes the current checkout. Rust constructors for
  `WorkspaceReviewDecisionBasis` and `WorkspaceObservedSource` must supply
  `source_git: None` when constructing an unenriched basis. JSON, JSONL and
  SARIF gain additive fields; Markdown bundles gain explicit recorded Git rows.
  CSV columns, ledger events and database formats are unchanged.

- Review exports add `reviewDecisionBasis.sourceComparison`, with values
  `not_reobserved`, `same_cited_source`, `different_cited_source`, and `unknown`.
  It compares captured cited files. Snapshot ids alone do not establish a code
  change. `sourceChangedSinceDecision=false` does not establish unchanged source
  or a fix. The basis follows the governing verdict, including an earlier human
  decision that takes priority over a later imported assessment. Persisted events
  and CSV columns are unchanged. Rust callers constructing
  `WorkspaceReviewDecisionBasis` must supply the new comparison field.
  `read_finding_review_source` accepts an immutable observation identity and
  decision/observation watermarks; `finding_observation_identity` exposes that
  identity. `load_run_summary_without_repair` is now public for historical
  readers that must not repair stale running metadata. These readers do not
  migrate stores, change verdicts, or start work.

- Inspecting a generated context retains the completed result's navigation
  origin, options and scroll. Back restores that result; explicit context use
  proceeds to study preparation. Draft, cursor and allowance stay intact.
  Persisted artifacts and dispatch options are unchanged.

- `campaign:context-map` accepts `threatModelRef` as an alternative to the
  existing `campaignId`/`expectedPlanSha256` pair. Revision review authenticates
  the original producing run and current source, records pending Map review,
  and preserves partial status. The two input forms cannot be combined.
  Neither form starts model requests or accepts the result automatically.
  Deterministic builds now carry authenticated source snapshots. New imports
  and verification revisions retain their producing run when available;
  historical revisions stay unchanged. Invalid partial acknowledgements are
  rejected before any typed disposition is written.

- Standalone Map artifacts no longer advance the guided phase rail by
  themselves. Review and explicitly select a completed Map attempt, acknowledge
  usable partial work, or explicitly skip Map. Existing artifacts remain
  inspectable. Historical completed scan evidence keeps its pre-ledger reading
  path. No persisted artifact or disposition is rewritten by this change.

- Python HTTP surfaces add `metadata.sourcePolicy=python-http-receivers-v1`.
  Shared decorators no longer imply FastAPI: source receiver bindings determine
  known framework labels, and unresolved bindings omit the claim. Older Python
  HTTP context/catalog artifacts require explicit re-extraction before new
  grounding, even when source bytes match. Historical artifacts remain readable
  and unchanged. Corrected labels can change existing canonical surface IDs;
  regenerate context/catalog links together. Deterministic Map viewers retain
  the recorded partial, artifact-review-only qualification.

- Study usage history now loads through the shared background reader. The
  selector discloses its 100-record choice window and reads detailed usage only
  for a selected run, including older authenticated plan references. Refresh
  preserves the draft, baseline and allowance. Persisted formats are unchanged.

- `campaign:allowance` adds optional `runId` to inspect admitted historical
  provider requests independently of dollar pricing. Missing legacy evidence
  remains unavailable. The reader preserves approval, consumption and unresolved
  reservations. `campaign:study` adds optional `baselineRunId` and freezes it as
  `resourceBaselineRunId` metadata in the existing version-1 plan. It stays out
  of scanner input; changing it requires a new plan digest and approval.
  Existing plan inputs without the option keep their formats. Historical dollar
  costs remain readable, while future projections require matching recorded
  conditions and complete engine work. No estimate grants an allowance or starts
  jobs. Shared projection initialization now stamps the schema version expected
  by read-only findings consumers; readers still perform no migrations and
  writers reject newer versions before writing projection tables.

- `campaign:study` adds `resourceBaselineCampaignId` for explicit prior scope
  study or context-matrix calibration. It cannot combine with `baselineRunId`.
  Version-1 plans and scope/matrix receipts add optional `resourceEvidence`;
  older artifacts without it need no migration. Evidence binds every case to
  its frozen conditions and complete run identities. Unknown cases and prices
  keep totals unavailable. The version-1 scope return draft adds optional
  `resourceBaselineCampaignId`, preserving selection through file-group context
  work. No preview starts jobs, changes the model or grants more allowance.

- Prior-study resource selection now reads bounded history in the background
  without opening Campaign first. Entry, choice, metadata-byte and file limits
  are disclosed. Loading, failure, refresh and late completion preserve the
  current draft, selection and spending. Persisted formats are unchanged.

- `threat-model:build` and its generation aliases add optional `saveRejectedOutput`.
  It is disabled when absent and has no injected descriptor default, preserving
  older canonical inputs. Supported single-synthesis build failures may publish
  a bounded local diagnostic in their own run. It can contain source or sensitive
  model text, is owner-readable on Unix, and never becomes accepted context.
  Provider failures do not publish raw authentication or transport errors.
  Newly compiled context studies enable retention unless explicitly disabled;
  old plans without the flag remain readable and do not inspect injected files.
  Inspection authenticates frozen input and content, and never starts work.


- `pack:suggest-scopes` adds one budgeted model action over an existing inventory.
  `proposalRef` and `allowanceRef` are required; `threatModelRef` binds an immutable
  context or explicitly omits it. Generated scope revisions add optional
  `generation` provenance. Legacy revisions omit that field and keep their
  serialized hashes. Operator exclusions survive generation. Acceptance remains
  separate from generation and never authorizes scans.
  `campaign:context-study` adds `generationTool`, defaulting to the existing
  `threat-model:build`. A scope proposal uses one job with no preparation jobs.
  Accepted or edited generated scopes retain their investigation expense; missing
  accounting blocks continuation. Existing campaign kinds, job ids and public
  tools remain compatible. The request permits one model turn and no output
  repair or recursive work. Transport retries still consume the shared allowance.


- `sast:scan` adds optional `scanScopeRef` for an exact accepted scope revision
  and discovery boundary. Shell scope review supplies it through **Plan selected
  scope**; run callers may supply the structured option. It cannot accompany
  `paths`. Current exact-file adapters are secret scanning and Semgrep;
  unsupported engines fail without widening scope. Existing version-1 scan-batch
  plans repeat one selected scope and preserve the fixed job count. Scope
  references contribute to equivalence only when present, so the scope-digest
  projection for older inputs is unchanged. The public `ScanRunOptions` layout
  is preserved, and new `ScanEngine` methods have compatibility defaults.
  Semgrep file-coverage omissions are reported as partial work. The new scope
  handoff does not approve spending or launch discovery. Multi-scope plans and
  scoped model adapters are still pending.

- Scan scope review adds `pack:scopes` through the shared prepared dispatch
  boundary. Its version-1 inventory objects and immutable draft revisions live
  under `.kuzushi/v3/scan-scopes/`. The existing strategy queue gains optional
  `scopeProposalRef`; older rows without it retain their behavior. Scope rows
  cannot be accepted through generic strategy approval or launch scan jobs.
  Acceptance records exact coverage acknowledgements and requires the current
  draft, content identity, and Git revision. Historical revisions remain readable.
  Review also reports `identityOmissions`; included files absent from the content
  identity must be explicitly excluded before scope acceptance.
  The tool does not contribute a completed Map result. Existing shard manifests,
  nested scope trees, and public tool names remain unchanged. These artifacts
  are the review foundation. Visual editing and single-scope native study binding
  are available; complete monorepo study compilation is still pending.

- `pack:scopes edit` adds `create-shared-context` (`scopeId`, `sharedScopeId`)
  and `remove-shared-context`. Creation copies a primary boundary as context,
  preserves original discovery membership and starts no jobs. Replacement and
  removal of referenced shared context require separate explicit edits.
  `ScanScopeEdit` gains `CreateSharedContext` and `RemoveSharedContext`; typed
  Rust consumers with exhaustive matches must handle those variants. Existing
  edit payloads, version-1 draft artifacts and tool dispatch names stay valid.
  New revisions require acceptance and a newly approved study before use.

- `pack:scopes edit` additionally accepts `add-scope` with a `scope` object
  using the existing proposed-scope shape. `ScanScopeEdit` gains `AddScope`;
  typed Rust consumers with exhaustive matches must handle that variant.
  Existing payloads, version-1 artifacts and dispatch names stay valid.
  Adding membership validates the saved inventory, publishes a new unaccepted
  revision and starts no jobs or model requests. Earlier accepted revisions
  and plans retain their original membership.

- Campaign snapshots add optional `display_label`, derived from recorded case
  labels and valid pass numbers. Typed Rust `CampaignJobSnapshot` constructors
  must initialize it; missing legacy metadata uses `None`. `campaign:status`
  adds `jobs[].displayLabel` while preserving job ids, state, attempts and plan
  artifacts. Queue diagnostics in this reading projection are bounded and
  terminal-safe; original queue and run artifacts remain unchanged. The TUI
  adds selected-job inspection without changing dispatch or allowance policy.

- Standalone `semgrep:scan` and `codeql:scan` now return a canonical `partial`
  envelope and persist a `partial` findings run when the engine reports
  omissions. Their existing report fields remain unchanged. Results without
  reported omissions keep their completed envelope. These executors also use
  the existing source-binding guard, adding authenticated `snapshotHash` and
  `treeHash` before a result can support current-source workflow selection.
  Terminal readers retain a bounded omission preview beside the primary
  reason; the full reported omissions stay in the result artifact. This does
  not establish scanner precision, complete source coverage or cancellation
  retention.

- Native SAST coverage reports are additive: `data.nativeCoverage` and the
  authenticated `native-coverage.json` use schema version 2 with engine, scope,
  finding count and original reported errors. A usable native result with
  reported coverage errors persists its observations and a `partial` ledger
  run. That run does not reconcile absent findings as resolved. The public
  scalar scan helpers retain their coverage-error return after persistence;
  callers must inspect the partial run instead of treating that error as an
  empty findings store. `ScanRun` fields and existing artifact readers remain
  unchanged. Native SAST now retains earlier observations that passed scope checks
  when a later native engine fails or is canceled/interrupted. Coverage adds a defaulted
  `disposition` per fixed engine/scope job: `complete`, `failed`, `canceled`,
  `interrupted`, or `not_started`. Older schema-1 rows deserialize as complete
  execution while retaining their reported coverage gaps. No historical
  artifact is rewritten. New schema-2 receipts require readers that understand
  dispositions; old schema-1 receipts remain readable by the updated reader.
  Canceled/interrupted findings runs use the existing
  failed lifecycle event with the explicit terminal status and retained count;
  only completed runs reconcile absence. Failed/canceled terminal results
  include recorded phase stages, coverage and retained observation counts.
  Remaining jobs do not start. Persistence failure and standalone abort
  retention need separate evidence.
  `sast:scan` adds descriptor-backed `semgrepConfig` and `semgrepBinary` options
  for the selected Semgrep task. Explicit local rule files can avoid remote
  rule selectors. Use absolute local rule paths across directory scopes because
  relative rule paths resolve from the scanner's working directory. These
  options do not enable an unselected scanner.

- Scoped native scans now reject file selections instead of scanning their
  parent directory and filtering the findings afterward. Choose a directory
  explicitly and review the larger scope before retrying. Directory selections
  reject symlink components. Scanner results outside their root or containing
  parent traversal fail instead of being relabeled as in-scope findings.
  `sast:scan` and study preparation reject scoped repository-wide engines and
  unsupported taint memberships through shared prepared dispatch. Existing
  names, manifests and stored artifacts remain readable. Previously accepted
  unsupported plans can require a revised draft and approval; they are never
  enlarged during execution. This does not certify every engine's scope behavior.

- `workspace:export-findings` adds optional `campaignId` (alias `campaign_id`),
  and `kuzushi export` adds `--campaign-id`. Omission retains workspace history.
  Selecting a study exports only its authenticated attempt observations and
  adds a version-1 investigation receipt with frozen source/context/configuration,
  planned and completed work, recurrence, human review counts, coverage limits
  and shared allowance accounting. Every format writes an adjacent
  `<filename>.investigation.json`; Markdown bundles use `investigation.json`
  and include its digest in the manifest. JSON, JSONL and SARIF additionally
  embed the receipt. CSV and external scanner rows keep their existing contract.
  Preview exposes the same receipt without writing it.
  `WorkspaceExportOptions` adds optional `campaign_id` and
  `WorkspaceFindingsExport` adds optional `investigation_receipt_path`; Rust
  struct-literal callers should initialize these fields or use the builders.
  Unavailable observed dollar totals serialize as `null` in this report-only
  receipt. Canonical allowance snapshots and execution accounting are unchanged.
  Historical study approval remains reportable after a later approval without
  authorizing old work. The export descriptor now declares `phase: report`;
  names, authorization and the persisted workflow enum remain unchanged.
  Changed descriptors can invalidate frozen plan equivalence. Draft and approve
  replacement work instead of modifying an approved plan. Completed jobs do not
  establish complete repository coverage or revision-specific fix verdicts.

- `threat-model:import` adds `data.document` and `data.snapshot` without
  changing its existing reference or verification fields. Authenticating this
  receipt uses the bounded snapshot index instead of hash-only source identity;
  its 200,000-file and 1 GiB ceilings can reject a previously importable target.
  Files larger than 64 MiB remain excluded by the shared index policy. No
  historical receipt is rewritten or silently upgraded.
  New fixed study drafts default to the accepted current Map revision. Explicit
  revision choices and omission retain precedence. Source drift requires a
  fresh acceptance or an explicit context choice; without accepted Map history,
  the existing active-context default remains. Durable Map views read their
  authenticated run context and disclose unavailable evidence independently of
  the global active selection. Global editors retain their existing behavior.

- Finding presence and human review are now separate facts. Existing
  `finding-disappeared` events remain intact, but no longer derive `fixed` or
  `removed`. A confirmed finding stays confirmed; an unreviewed finding stays
  open. Legacy serialized states and filter names remain accepted. Use
  `state:not_observed` to find recorded gaps from eligible completed scanner
  comparisons; a nondeterministic miss never establishes a fix.
  `Finding` adds optional `observationGap` with event sequence/hash and the
  last-seen/compared run IDs. Missing historical run IDs stay unknown. Ledger
  reads overwrite producer-supplied gap claims; suppression changes do not
  erase a gap, and a new observation clears it. Existing events need no rewrite.
  Workspace exports add `observationGap` and `observationNote`; list-tool JSON
  uses `observation_gap` and `observation_note`. SARIF carries corresponding
  `kuzushiObservation*` properties. CSV appends five observation columns after
  existing columns. Rust struct-literal callers should initialize the optional
  fields or use `Default`. This does not introduce revision-specific fix
  adjudication; existing human decisions still lack a SHA/content binding.
  `FindingListReport` also carries an in-memory `review_decisions` map keyed by
  fingerprint; Rust callers constructing it directly should initialize an empty
  map. List output uses these persisted decisions independently of the original
  scanner triage, and adds `review_decision_author` to JSON. A recorded gap no
  longer removes a finding from the relevant corpus. Operator identity-policy
  projections hydrate the same ledger annotations as headless reads.

- Shared tool-run startup preserves an explicit threat-model reference or
  omission in `run.json`. The existing `threatModelResolvedVia` string gains
  `explicit-input` and `explicit-omission`; terminal writes retain that starting
  provenance. Historical summaries are not rewritten: older summaries may name
  the active model even when `scan-input.json` records another selection.
  `sast:scan` now writes `findings.json` as a discovery observation array before
  post-processing and declares it in `data.artifacts.findings`. Its result gains
  the existing `snapshotHash` and `treeHash` source fields; source drift makes
  the result partial while preserving observations and consumption. These are
  additive artifacts and fields, not a change to finding identity or verdicts.

- Supported discovery and triage descriptors accept `threatModelRef` (alias
  `threat_model_ref`). An explicit reference selects and authenticates that
  immutable object without changing or locking the global active model;
  explicit `null` omits threat-model context. Missing options retain legacy
  active-model behavior. Missing or corrupt selected objects fail without
  fallback. Campaign compilation preserves an explicit selection. Descriptor
  changes can invalidate frozen plan equivalence; draft and approve a new plan
  instead of modifying an approved plan. Auxiliary context is not yet frozen.
  `DeepAuditConfig` adds `threat_model_context`; Rust struct-literal callers
  should use `None` to preserve legacy behavior.

- Run comparison JSON adds `baseContext`, `compareContext` and
  `contextComparison`, derived from recorded scan input. Missing historical
  context is unknown, distinct from an explicit omission. These fields augment
  full Git SHA and indexed content identities. Neither changed context nor an
  absent observation establishes that a finding was fixed on either revision.
  The shell comparison opens on findings and their limitations. `Tab` switches
  to full source/context references when the composer is empty; typing retains
  composer completion. Each tab retains its reading position. Plain output
  includes both projections. Finding categories no longer stop after ten rows,
  and unchanged observations are available under `SEEN AGAIN`.

- Spend databases add a durable ledger identity and investigation allowance
  revision/reservation tables. Existing dollar rows and operation caps retain
  their meaning. Deposits now read current operation caps and reserve within a
  SQLite write transaction across workers. Stage failures or incomplete cost
  receipts no longer refund context-generation deposits as zero. These are
  estimated commitments, not guaranteed maximum provider charges.
  The additive `kuzushi_core::allowance` API uses version-1 approval/snapshot
  documents with explicit model, call limits, protected review and revision
  checks. `AgentRuntime::with_allowance_binding` opts a runtime into host-bound
  accounting. The bundled LangGraph bridge reserves each provider attempt,
  including internal turns and transport retries, and disables hidden SDK
  retries in this mode. Tracing preserves the binding. Other adapters reject
  binding unless they implement this contract. Supported built-in descriptors
  expose the additive JSON `allowanceRef` option. Shared prepared dispatch
  validates it and binds the runtime before preflight; nested dispatch cannot
  replace inherited accounting. Ordinary unbound calls retain their existing
  behavior. This API does not itself approve an investigation or job list.

- Prepared dispatch now owns an additive top-level result `allowanceRef`.
  It copies the checked version-1 reference, overwrites engine claims and
  removes engine-supplied references when execution was unbound. Call-correlated
  result recording authenticates this provenance. Existing results without it
  remain readable; their investigation accounting cannot be inferred.
  Ordinary scan forms and `campaign:study` with no explicit `investigationId`
  recover the current accepted Map's recorded investigation and latest durable
  consumption. Explicit context omission does not reset accounting. A new plan
  still requires approval. Missing accounting or damaged/current-source Map
  evidence blocks implicit continuation; no new allowance is substituted.
  Setup retains authenticated historical accounting when source changes require
  a replacement Map. Its new work still needs a separately approved plan.

- Finite call-bound campaigns without dollar ceilings can continue when dollar
  cost evidence is unavailable. Every job must have checked work approval;
  request reservations and protected review remain enforced. Existing dollar
  ceilings retain their evidence requirement. Unknown zero-valued cost receipts
  display as unavailable, and cost uncertainty no longer falsely implies a halt.
  Agentic context digests now include bounded architecture, flows, boundaries
  and open questions from the selected Map, including threat-free Maps. The
  twelve-element and 200-character bounds disclose omissions and truncation.

- Source-bound observed failures retain the host's start-time snapshot in
  additive `data.snapshotHash` and `data.treeHash` fields. Failed, canceled and
  interrupted status remains unchanged. This allows explicit partial Scan
  acknowledgement after an allowance refusal on unchanged source; source drift
  or tampered receipts still block reuse. Public error behavior is preserved.
  Revised study approval also displays retained calls and net discovery/review
  capacity without clearing reservations or silently changing its limits.
- Scan-batch finalization now publishes an unselected, typed Scan phase result
  for explicit acceptance. Completed and partial attempts retain their run
  references; source drift blocks current selection without deleting findings.
  Recovery reuses an interrupted typed result instead of duplicating it.
  Campaign refresh reloads externally recorded phase history without taking
  focus. Existing phase artifact contracts are reused additively.
  Campaign documents gain bounded paging across terminal sizes. Navigation-mode
  paste enters the composer without submitting and preserves the held cursor
  and draft; editor and confirmation paste ownership remains unchanged.

- `campaign:approve-allowance` records exact limits under explicit authorization;
  `campaign:allowance` reads them without creating a spend ledger. Approval is a
  Map preparation action with `phaseResult=false`, not an accepted Map or Scan.
  The shell confirmation shows the model, revision, total calls and protected
  review allocation. The paged card supports the full viewport matrix,
  including 40×12; approval is available only on the last page. No jobs start
  when an allowance is approved.

- `campaign:study` compiles the existing scan-batch format without starting
  children, with three passes and one worker by default. Its additive
  `requiresWorkApproval` marker blocks launch until exact plan approval.
  `campaign:approve-allowance` optionally accepts `campaignId`,
  `campaignPlanSha256`, `campaignJobs` and `maxJobAttempts` to bind those jobs.
  Approval/snapshot version 1 gains an optional `workPlan`; Rust struct-literal
  callers should set it to `None` for legacy allowance-only behavior. The
  additive SQLite `investigation_work_attempts` table preserves failed,
  canceled and interrupted starts. Revised approvals cannot erase consumed
  attempts or reuse their identities for changed input/source/configuration.
  The campaign dispatcher attaches allowance references automatically and
  counts quota failures against approved attempt limits. Shared dispatch
  verifies the job and atomically claims it before executor entry. These plan
  approvals currently support discovery scan batches; immutable context
  isolation and review/learning job planning remain in progress. The combined
  work/allowance receipt uses the same paged approval surface. Older campaign
  plans retain their existing launch contract.

- The shell `scan batch` action now prepares `campaign:study` through shared
  dispatch, followed by explicit allowance review and a separate job launch.
  It no longer compiles and immediately starts a legacy batch. `b` on Scan
  opens the form; `a` in Campaign reopens a saved study and its allowance.
  `campaign:study` adds optional `investigationId`, persisted in the plan;
  approval must retain that identity. This keeps spending attached to an
  investigation when a draft replaces previously approved work. Result JSON
  adds frozen `scanInput`, requested workers and any worker limitation. Existing
  plan/result fields and headless legacy batch execution remain compatible.
  Unsupported scanner names are rejected before publishing a study draft.

- `campaign:context-study` adds a finite, source-only context generation plan.
  It requires `investigationId` and `contextInput`, and accepts an optional new
  `campaignId` and `preparationJobs`. Up to one deterministic `context:build`
  and one `entry-points:extract` job may precede generation, in the reviewed
  order. The existing campaign `plan.json` gains the additive
  `kind: "context-study"` form with one frozen `threat-model:build` job. Version-1
  allowance work plans now also accept these tools and attribute their calls to
  Context, without access to protected review calls. Context studies allow one
  attempt; regeneration requires a separate plan approval. Current context is
  retained until the operator inspects and selects the generated revision.
  Setup also opens this flow for a Map plan containing threat-model generation
  and its supported preparation. Other model-backed combinations are refused
  with an explanation; existing selections are preserved. The CLI enforces
  one worker for context studies as well as their frozen attempt limits.
  The TUI opens this flow with `g` in the study context picker and recovers it
  through `campaign <id>` then `a`; exact options are available with Tab.
  Existing scan-batch and direct threat-model tool contracts remain compatible.

  Context studies also accept the additive `generationTool: "threat-model:ask"`
  action. Its one approved question job freezes an exact context, question,
  model and source identity. The shell's ordinary Ask opens that review flow
  after a current Map is accepted; it no longer starts an unbound session query.
  Saved answers are guidance, cannot complete Map and do not change findings or
  the active context. Existing context-study artifacts keep their default
  generation tool and remain readable. No stored-artifact migration is required.
  New deterministic context builds persist the captured source tree hash before
  committing the immutable revision. Older revisions without that hash remain
  readable, but source-bound actions require a new current revision.

  Saved context plans now open a distinct result view after generation. Setup
  recovers the exact run-associated revision for inspection and keeps its
  allowance and navigation origin. Failed, parked, partial, unknown and
  completed-but-unreadable outcomes open job inspection; preparing a replacement
  remains an explicit action. Recovery keeps its public return type and now
  reports stopped or unavailable results as errors instead of pending work.
  Campaign cost summaries disclose missing receipts, and completed context
  plans offer result review. These changes require no artifact migration.

  `campaign:context-map` adds an explicit handoff into durable Map review.
  Required `campaignId` and `expectedPlanSha256` bind the reviewed plan.
  The tool authenticates completed job calls and the generated immutable object,
  refuses changed source or discarded results, and preserves one attempt across
  retries and interrupted receipt writes. It neither selects Map nor starts
  additional work. The TUI exposes `m Review Map` on completed context results;
  foreground completion presents explicit acceptance and background completion
  preserves focus. Existing phase receipts and campaign formats are retained.

  Generated context artifact lists now identify their actual immutable object.
  Inactive builds no longer advertise an unwritten active-model mirror. The
  legacy `data.threatModelPath` field retains its mirror path for compatibility;
  consumers should use `modelRef` or declared artifacts for an exact build.
  Inactive build status says that the immutable draft was saved and active
  context stayed unchanged. A failed artifact settlement retains its mandatory
  recovery notice within the lifecycle preview limit.

- `threat-model:read` adds the shared `threatModelRef` option (and
  `threat_model_ref` alias). An exact reference authenticates and returns the
  unchanged scanner document; `null` reads explicit omission. This mode rejects
  scope, output-directory and methodology overlays. Existing reads without the
  option keep their previous behavior. The study form's Source and context row
  now opens a revision browser; inspect a revision before accepting it for that
  study. Selection does not activate the workspace threat model and changing
  context requires a newly compiled and approved plan with the same accounting.
  After inspection, `v` opens that exact revision's DFD. Arrows choose elements,
  Enter reads their full details and linked evidence, and Escape restores context
  review. This is read-only; generation and study acceptance remain separate.
  The shared DFD renderer now preserves short vertical arrows and reverse flow
  direction. Existing artifact formats remain unchanged.

- Source indexing now evaluates ignored directory names relative to the selected
  workspace. Repositories beneath an ancestor named `target`, `dist`,
  `node_modules` or `bazel-*` are no longer silently hashed as empty. Recompute
  older identities from affected paths before claiming unchanged dirty content;
  previously frozen study keys may correctly require a new plan.

- Runtime failure metadata adds `allowance_refused` to `run.items.schema.json`
  and `run.failures.schema.json`. Exhaustive consumers must accept this category.
  The optional `stdio-v1` provider-admission channel requires a startup
  acknowledgement within ten seconds; missing acknowledgement never falls
  back to an unaccounted call. Legacy bridge requests without an allowance keep
  their existing protocol. Unresolved reservations persist after cancellation,
  and absent dollar receipts remain unknown. Call limits do not promise a
  strict dollar ceiling. Failure handoffs offer reporting and explicit allowance
  review instead of recommending automatic stage resumption for this category.

- Tool descriptors add the `report` phase. `report:build` and `report:sarif`
  move from `fix` to `report`; tool names, outputs, saved workflow phases and
  historical receipts retain their meaning. Consumers with exhaustive phase
  enums must accept `report`. Re-approve local KWP descriptors when changing
  their phase. Reports are available at any autonomy posture and do not advance
  the persisted workflow; explicit export authorization still applies.
  Repository execution and external actions cannot use the Report phase.

- Repository size and model recommendations no longer preselect subdivision.
  The Map planner retains whole-repository work and an explicit scope action,
  including after a failed subdivision attempt.

- Repository inventory adds an optional `inspection` receipt with enumeration
  mode, entry/byte limits, omitted paths, and files inspected only as prefixes.
  Missing receipts in older artifacts mean the inspection extent is unknown.
  Prefix inspection now marks the inventory partial. Existing inventory fields
  retain their types, and existing artifacts are not rewritten.

- Git inventory acquisition now has bounded output, a 30-second deadline and
  cancellation before the entry-processing loop. Acquisition failures preserve
  prior context and scope drafts instead of silently using filesystem membership.
  Missing Git, non-repositories and empty indexes retain their prior fallback.
  Canceled acquisition adds `inspection.enumeration = "interrupted"` with a
  partial reason. Rust consumers matching `ContextEnumeration` must handle the
  new `Interrupted` variant. Older readers may show unknown enumeration until
  upgraded; existing saved inventories are not rewritten.

- `pack:suggest-shards` derives at most eight candidates from one bounded
  inventory. Small repositories and parents with loose files can remain whole.
  New drafts rank extracted entry points (`signals.entrypoints`) rather than
  substring hits. New candidate IDs include a path digest to avoid slug
  collisions; saved shard manifests and scope trees are unchanged until the
  operator explicitly replaces them. Review scope references when accepting a
  new tree. `emitScopes` refuses incomplete inventory; the draft remains for
  inspection. Child scopes inherit parent context and threat-model sections.

- The interactive cost-halt action opens a cap editor instead of doubling the
  cap. Editing and cancellation preserve the halt; a specific amount above
  observed spend must be approved to continue. Unknown proposal estimates no
  longer pass a configured budget check as zero-cost work.

### Audit remediation compatibility

- MCP method selectors now include their language graph, for example
  `cpp:method:<digest>`. This disambiguates shared headers indexed in both C
  and C++. Existing names and bare selectors remain accepted when unique.
  A structural query naming an absent file returns an explicit membership
  error. Semantic cache databases and journals reject multiple hard links
  before SQLite initialization. An oversized terminal paste reports a notice
  and leaves the shell available for further input.

- Windows bounded MCP file reads now retain an opening content digest and
  verify both returned bytes and current handle content before accepting a read
  or copy. Read identities always include a content digest on Windows. This adds
  bounded streaming reads; same-size writes and restored timestamps cannot reuse
  a stale content identity. Loop checkpoint owners explicitly unlock on drop,
  including error paths, before concurrent spawned processes finish exec.

- Shell composer and form fields move and delete by extended Unicode graphemes.
  Cursor projections and clipping use terminal display widths, including emoji
  sequences and combining accents. Existing scalar-offset view-model interfaces
  remain compatible; interior offsets snap to a complete character boundary.
- Collapsed multiline pastes are tracked editor spans. Arrows, word movement,
  Backspace and Delete cannot damage a marker. Ctrl+Y opens the adjacent block's
  read-only preview; Enter/e expands it, Delete removes it and Esc cancels.
  Ctrl+_ or Ctrl+/ restores paste edits or a cleared draft, including all payload
  bytes. Paste undo lasts until submission or intentional clearing. Completion
  waits until pasted blocks are expanded. Literal copies of marker text never
  acquire a document payload.
- The interactive terminal inbox is limited to 256 queued events and 4 MiB of
  event data. Resize, pointer-move and focus updates coalesce without crossing
  ordered input. Keys, pointer actions and accepted pastes apply backpressure;
  a paste over 1 MiB is rejected explicitly. Background wakes have a separate
  coalesced slot, and saturation produces one bounded input diagnostic.
- Semantic query keys now include generation settings and an attested runtime
  identity. Legacy keys safely miss. Runtime adapters opt in through
  `AgentRuntime::semantic_cache_identity`; unauthenticated external bridges,
  including the current LangGraph adapter, execute live. This can increase model
  spend compared with earlier cache replay. Credentials and transport diagnostics
  are excluded, and tracing/routing wrappers preserve the inner attestation.
- Semantic responses now use an indexed SQLite cache with defaults of 10,000
  entries and 64 MiB of database pages. Set `operator.semantic_cache.max_entries`
  and `max_bytes` in global config; target config cannot raise quotas. Half the
  page budget is reserved for response payload and the rest for index overhead.
  A rollback journal can temporarily add up to one database's size. Oversized
  entries and quota pressure skip caching. Legacy JSON entries safely miss and
  are reclaimed in resumable batches of at most 64 directory entries per open;
  indexed expiry also visits at most 64 entries per pass. `maintain()` reports
  reclaimed bytes, quota pressure and pending work. Lowering the byte budget below
  an existing database's size disables that cache until it is cleared; it never
  admits new writes above the new budget.
- Run-item writers reserve a bounded model completion receipt before each model
  start and preserve a terminal outcome slot. At most eight calls may be in flight
  in one run stream; a start without available receipt capacity fails before
  provider dispatch. Model start/finish emission is synchronous and durable,
  including through the ordinary `emit` API. Completed usage/cost receipts remain
  admissible after ordinary log capacity is exhausted; the run still ends degraded.
- Sandbox children receive an explicit minimal environment. Callers must grant
  required variables through `SandboxExecOptions.env`; stdin and each output
  stream are limited to 1 MiB. `output_limit_exceeded` is a new terminal outcome.
  Cancellation owns the process group/Windows Job Object and kills descendants.
- MCP tool arguments are validated against their advertised JSON Schema before
  execution. Invalid input now returns a protocol error without invoking the
  handler. The server limits concurrent requests to eight and honors cancellation
  and shutdown; clients must not depend on acceptance after shutdown.
- Loop checkpoint protocol 3 binds the executable digest and uses full request
  fingerprints. Old checkpoints are not resumed. A kernel lease excludes a second
  owner; an unfinished tool intent requires explicit effect reconciliation before
  retry. Checkpoints over 8 MiB or 512 transcript entries fail visibly. Historical
  files are not rewritten and spend from failed turns remains unresolved.
- Loop and stage checkpoints now admit at most 512 records, 1 MiB per encoded
  record and 8 MiB per checkpoint. Readers validate raw record length before
  allocating structured records and retain the JSON nesting limit. Stage payload
  publication also stops at 8 MiB, including its newline. Oversized legacy
  checkpoints require inspection instead of implicit recovery; bounded serializers
  borrow transcripts and stage receipts instead of cloning the completed history.
- Staged tools expose `resumeHealth` separately from execution success, persist
  `resume-health.json` when storage permits, and emit one warning per failure
  class and operation. The receipt names the last durable stage and source run.
  A load, payload, receipt or save failure stops checkpoint advancement for that
  dispatch while paid execution may continue; recovery retries on the next
  dispatch. A failed clear is visible. Embedders must handle the new `Result`
  returned by `StageCheckpointStore::clear`.
- Finding anchors are grounded even without evidence. `unavailable` is distinct
  from invalid source evidence; claimed coordinates are preserved. Cross-producer
  evidence is merged independently of severity. Static verification requires exact
  bounded source citations; missing or invalid citations produce an inconclusive
  result. Raw model confidence remains explicitly uncalibrated.
- Core `cpg_taint_paths.maxPaths` accepts integers from 1 through 25, with a
  default of 10. Invalid or larger values now return an explicit error instead of
  silently using a clamped value. The MCP query retains its separately advertised
  output range and discloses the engine flow cap.
- CPG structural queries now return explicit ambiguity errors for duplicate
  suffix paths, method names, start positions or language-graph matches. Use the
  canonical `selector` returned by `cpg.definitions` for overloaded methods.
  Rust query helpers now return `QueryResult`; callers must handle resolution
  errors. Reaching definitions require an unambiguous AST node at the requested
  line, so blank lines and inter-method gaps return an unavailable-membership
  error. `method_at` remains explicitly approximate. Slice depth is checked in
  the advertised 0–32 range; depth zero retains intra-method behavior.
- CPG caches use source-content and implementation identities; existing caches
  rebuild. `maxCallDepth` is rejected until the engine can enforce it. Regex and
  literal matching are explicit; limits and approximate method positions are
  disclosed in results. Queries with failed language coverage return an error.
- History uses a versioned JSON record format to preserve multiline commands;
  legacy records are imported on read. Evaluations require complete run-bound
  receipts, distinguish unjudged output, and enforce recall thresholds only when
  requested. Historical score files do not acquire provenance retroactively.
- Publication uses the `candidate` npm dist-tag. The exact-version public-install
  matrix must pass before promotion of platform tags and finally the root `latest`
  tag, followed by GitHub release visibility. Rerunning promotion verifies registry
  integrity before changing any tag. If interrupted, the root launcher remains on
  the previous version until its final tag operation; rerun the same candidate
  after correcting the failure. To roll back a completed promotion, move the root
  `latest` tag to the previously verified exact version and then restore platform
  tags; never republish different bytes under an existing version.
- Full-quality runs compare with the latest successful ancestral full run, not
  the previous commit. Release candidates pass `quality_base_ref` explicitly.
  A trigger that cannot carry an input — the monthly schedule — falls back to
  the baseline declared in `.github/quality-baseline`, which is consulted only
  while no successful ancestral full run exists on the branch. Every baseline
  is verified to be an ancestor of the tested commit and the resolved rung is
  disclosed as `source` in the step receipt; an absent, malformed, or
  non-ancestral baseline fails the gate rather than silently narrowing the
  interval.

These changes are not an all-items completion claim; remaining acceptance work
is tracked in issues.


- Static `verify:finding` results now use `exploitable: null` for incomplete
  evidence, unsupported language, or an unresolved panel. These outcomes have
  `status: partial` and cannot replace selected proof. Consumers must handle
  null explicitly; false means the model cites evidence defeating the claim.
  `consensus.inconclusiveVotes` and `proofVerdict: inconclusive` are additive.
  Older model responses pairing false with an explicit incomplete verdict are
  normalized to null on new execution. Historical run files and selected
  evidence are not rewritten; rerun to obtain the corrected assessment.

- `verify:finding mode=empirical` now delegates through the shared `verify:exploit`
  dispatch boundary with explicit authorization and no model runtime. The public
  input contract is unchanged. Prove discloses backend availability and validates
  empirical receipt selection against the durable proof and current source.
  Historical incomplete or stale proof receipts remain inspectable; rerun before
  selecting them. No saved receipt is rewritten.

- Session transcripts add `agent_conversation` and `agent_conversation_cleared`
  events. The public Ask checkpoint retains its target/revision/Map/policy
  receipt and incomplete-turn state. It uses the existing redaction, retention
  and persistence opt-out. Historical unbound turns are not reconstructed into
  model context. No existing transcript or target run is rewritten. Oversize
  checkpoints explicitly disable recovery for that target instead of silently
  restoring an older answer; see the bounds in [operator guidance](../OPERATOR.md).

- Interactive Report destinations now default to `.kuzushi/reports/` instead
  of the target source root. Explicit destinations and the shared export
  format/path contracts retain their meaning; existing files are not moved.
  Destination edits save or cancel independently of export, and each format
  keeps its chosen path for the session. Report now discloses recent run-cost
  coverage without treating campaign totals as workspace spend. No campaign
  metric, run-cost record or serialized receipt is reinterpreted or migrated.

- Registered model-backed Scan outputs add `data.snapshotHash` and
  `data.treeHash` as adapter-owned source receipts. Existing result fields keep
  their meaning. Historical runs without a verifiable source receipt remain
  available for inspection; rerun them to obtain an execution-bound receipt
  before accepting work on dirty or unversioned targets. The offensive threat
  hunt now emits the same typed added/updated finding counts as Agentic SAST.
  No stored run is retroactively rewritten.

- Model-backed `threat-model:build` now includes `source-code` in its default
  `sources` list. This supplies bounded, file/line-addressed source excerpts to
  synthesis and refinement, with hashes and explicit coverage omissions.
  Explicit source lists retain their meaning; `contextMode=off` continues to
  exclude the default bundle. Code collection requires `maxSourceBytes >= 1024`.
  See [source evidence options](../modules.md#source-evidence-for-model-backed-map)
  for budgets, exclusions, and how to retain the previous input selection.

- Rust surface metadata now carries `sourcePolicy: rust-test-scopes-v1`.
  Production surface IDs ignore this extraction-policy marker, preserving
  their prior identities; payload digests still authenticate it. Before a new
  model run can reuse a context or explicit entry-point catalog with older
  Rust rows, rebuild with `context:build` and `entry-points:extract`. Historical
  models are not rewritten. The source projection excludes direct `#[cfg(test)]`
  scopes, `#[test]` functions and inner `#![cfg(test)]` scopes. Compound cfg
  expressions, unknown attribute macros and cross-file test-module ownership
  remain conservative candidates, not proven production reachability.

- Markdown-bundle and machine-export `derivedSourcePresent` now means that a
  finding has explicit source-grounded static proof. A constructor-generated
  source signature or automatic occurrence row remains provenance and no
  longer promotes a zero-evidence finding from `message_only` to
  `source_linked`.
- KWP `findings.create` no longer accepts worker-supplied `fingerprint`,
  `dedupKey`, or `sourceSignature` values. Those canonical identity fields are
  host-owned; module authors should use `actorFingerprint` for a producer-side
  observation id.
