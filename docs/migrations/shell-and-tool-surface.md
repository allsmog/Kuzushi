# Shell routes and tool-name surface

Shell route changes, retired tool aliases, and the Cockpit Spine and patch-lifecycle migration. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Surface Compatibility Migrations

### Unresolved deep-auditor assessments (unreleased)

The raw deep-auditor analysis now accepts `triggerable: null` for unresolved
reachability or impact. Existing Boolean JSON remains readable, and persisted
`TriageVerdict` values keep their existing format. Rust callers constructing
`VulnAnalysis` must use `Some(true)`, `Some(false)`, or `None` for `triggerable`
and handle the unresolved case explicitly. A false `implausible_trigger`
assessment without an inspected `first_link` now remains `needs_review`, with
the original rationale and an explanation retained. Existing stored decisions
are preserved; an operator must explicitly retriage to produce new decisions.

Before publishing a release that changes the registry surface, check
`docs/api-compatibility.md` and the deferred-surface contract. Current
compatibility folds intentionally keep old exact tool names runnable while
removing them from catalog/recommender discovery:

- `operator.keybindings` is an additive, home-scoped config surface. Empty
  binding lists mean explicit unbind; project-scoped keybinding policy is
  rejected, and invalid live edits preserve the last valid runtime map.

- shell `home`, `/home`, `/`, and `workbench` -> the selected
  Map/Scan/Review/Prove/Fix page in the Cockpit Spine, with workspace reality
  disclosed separately
- shell `findings` and `open <id>` -> Review; `report` -> the dedicated Report exit
- shell `modules` -> the contextual Capabilities overlay (`tools` is the raw inventory)
- `bounty:import-har` -> `recon:import {"tool":"har","path":"..."}`
- `bounty:import-burp` -> `recon:import {"tool":"burp-xml","path":"..."}`
- `randori:pasta` -> `threat-model:build {"methodology":"pasta"}`
- `carlini-threat-hunt:run` -> `offense-review:threat-hunt`

- `taint-iris:hunt` -> `taint-iris-next:hunt`
- `full-mode:hunt` -> `agentic-sast:scan {"strategy":"chunked"}`
- `deep-audit:run` -> `triage:run {"strategy":"deep"}`
- `classifier-gate:score` -> `triage:run {"strategy":"gate-deep"}`
- `verify:exploit` -> `verify:finding {"mode":"empirical"}`
- `shinsa:*quick-check` -> `shinsa:*scan {"depth":"quick"}`
- granular `android-apk:*` phase tools -> `android-apk:scan`

`smoke:next-step` was a hidden runtime smoke-test helper and has no migration
path.

## Five-phase Cockpit Spine and patch-lifecycle migration (unreleased)

The interactive shell has one canonical route:
`Target → Setup → Map ↔ Run Focus → Scan ↔ Run Focus → Review → Prove ↔ Run
Focus → Fix ↔ Run Focus → Report`. The old
Target → Model → Credentials → Planning wizard, generic whole-screen
Workbench, and duplicate Activity projections are superseded presentation
contracts; no production feature flag retains them. The canonical persisted
and descriptor phases are now `map`, `scan`, `review`, `prove`, and `fix`;
Report is an exit rather than a sixth phase. For one major release, descriptor,
query, CLI-autonomy, and config inputs accept deprecated `hunt` as `scan` and
`confirm` as `prove`, emit a warning, and serialize only the canonical names.
Config may not provide an old key together with its replacement. Existing run,
finding, proof, and patch artifacts are projected in place: scan records imply
Scan, triage records imply Review, verification records imply Prove, and patch
records imply Fix, with `legacy inferred` shown when no explicit phase attempt
exists.

The shell's `sast:scan` dispatch is discovery-only (`triage=false`,
`verify=false`, `autoPatch=false`). Explicit CLI full-pipeline calls remain
available, but the registry preflights their highest requested phase before
any scanner side effect. Phase attempts and dispositions are append-only
reference records under `.kuzushi/v3/workflow/`; canonical run bundles remain
the payload source of truth and discarding a result never deletes evidence.

Storage v3 additively introduces the `PatchLifecycleRecorded` event plus
`patch_lifecycle_events` and `patch_lifecycle_current` projections keyed by
`applicationId`. The event is append-only; projection rebuild/reset replays it
through the normal v3 projector. Existing event logs remain valid, absent
lifecycle rows mean “not applied,” and historical `SOUND` `PatchResult` records
must render as `draft available / not applied`. Do not synthesize application
receipts or infer apply state while migrating an old workspace.

`patch:reverify` is a new descriptor-backed, headless tool with required
`applicationId`. It replays only the originating detector and original prepared
input in the explicit workspace, refuses changed touched-file hashes, and
never chooses a substitute target, detector, runtime, provider, or model. Only
deterministic successful absence promotes the patch to `Verified`;
nondeterministic absence is `NotRediscovered` and unavailable comparison is
`Inconclusive`.

Finding exports add an optional `remediation` object in JSON/JSONL/Markdown,
SARIF properties prefixed `kuzushiRemediation`, and these flattened CSV
columns: `remediation_application_id`, `remediation_patch_run_id`,
`remediation_application_state`, `remediation_reverify_outcome`,
`remediation_reverify_run_id`, `remediation_diff_hash`, and
`remediation_touched_paths`. Consumers must tolerate the additive fields;
records with no applied lifecycle retain their prior shape/empty CSV values.
No existing finding or export record is rewritten.

Nested project-scope trees now write schema version 2. Newly discovered
non-root scope ids keep their readable prefix and add a path-derived suffix so
two paths that normalize to the same slug cannot collide. Refresh preserves a
valid legacy id when kind and relative path still match exactly; removed or
changed scopes remain visibly stale instead of being reassigned. Consumers
must continue treating scope ids as opaque strings.

Threat models now use an additive immutable lineage/revision store under
`.kuzushi/threat-models/`. On the first writable open, a valid legacy
`.kuzushi/threat-model.json` is imported as one lineage and remains the derived
compatibility mirror of the active revision. Read-only opens never migrate.
After migration, `manifest.json` plus its content-addressed object is
authoritative; a missing/corrupt active object is an integrity error, and a
hand-edited divergent mirror requires explicit adopt or forced-discard action.
Every new run summary may add `threatModelId` and `threatModelRevisionId`
alongside the existing content SHA. Older readers may ignore those additive
fields but must not treat the mirror as an independently writable authority.

Context comparison adds `contextText`, `documentChanged`,
`changedDocumentSections` and `comparisonCoverage` to `threat-model:diff` data.
Both revision selectors also carry the immutable content SHA. Existing
structural fields remain unchanged. Readers should accept these additive fields;
bounded terminal previews preserve complete text in the structured result.
Document-section changes include metadata and do not establish semantic
equivalence or finding validity. Unique component/question ids and exact
question text match across reordered rows; ambiguous or unkeyed rows compare
by position.

The `diff`, `activate` and `restore` results add the canonical workspace path
as `data.target` for target-bound consumers. Existing structural, revision and
activation fields remain unchanged. No stored artifact migration is required.
The shell's `threats models` command now opens an immutable revision browser;
`6 MODELS` opens the same browser from the threat pages. Inspection and baseline
comparison use the existing prepared read/diff tools. Activation and restore
remain explicit workspace-management actions. Browser selection, baseline and
reader positions are session state; restart loads the saved immutable history
and current active pointer. No new tool options or authorization are introduced.

The context `activate`, `restore`, `adopt`, `revise` and `regenerate` descriptors
now declare `phase_result: false`. They manage context or create inactive copies
and cannot replace an accepted Map attempt. Tool names, options, workspace
effects and authorization remain unchanged. Existing persisted Map attempts are
retained as history; this change applies to new dispatches. Building/importing a
Map and explicitly accepting its evidence retain their existing contracts.

Adopting mirror edits now clears the document's previous verification and marks
the new revision `userEdited: true`. Original objects and verification history
remain immutable. The transaction authenticates the observed mirror digest
before withdrawing it, then uses the existing pending-mirror recovery record.
Later mirror edits refuse the commit. No manifest or activation schema changes
are required; no-op adoption still refuses without publishing a revision.

`kuzushi scan --trials N` creates a dedicated immutable `scan-batch` campaign
plan and invokes the same prepared `sast:scan` input for each logical trial.
The deprecated `--attempts` and `--samples` spellings remain input aliases for
`--trials`; dispatcher retries remain separately controlled. Batch artifacts
add equivalence, logical-trial, occurrence, and one-controller-gate metadata.
Consumers must count at most one completed observation per logical trial and
must keep failed/parked trials outside the completed denominator.

`--workers W` is additive for scan batches. Every immutable plan records the
requested/effective worker counts and the shared resource-claim decision.
Automatic or unresolved task selection stays single-worker; CodeQL database
and cpg-rs graph users name their workspace-exclusive resource and stay
single-worker. Explicit read-safe tasks may use up to eight detached campaign
children (and never more workers than trials). The controller publishes one
atomic `gate.json` after reporting/SARIF, before applying the final exit code.
Each child publishes `batch-equivalence.json` after recomputing the frozen
worktree/config/model/scope/engine key at scan consumption. The gate binds the
logical terminal state, safe-fold blocking set, and final SARIF digest, so a
later report refuses stale controller output.
Operationally incomplete dispatch remains code 1 even when completed trials
also contain a blocking finding; code 3 is reserved for an otherwise complete
batch gate failure.

Finding identity adds a conservative `basis` and descriptor-backed
`identityFold=legacy|safe|aggressive`, `identityReconcile=auto|off`, and
`modelDedupe=off|manual|auto` controls. The shipped default fold is `safe`;
file-fallback identities still require matching source signature or dedup key,
and attack-chain findings remain fingerprint-keyed. Existing findings remain
readable and derive a conservative basis when the persisted field is absent.
Run `kuzushi findings identity-audit --target <root>` before changing any
workspace policy to aggressive reconciliation or automatic model dedupe.

Review readers now include finding-local decisions on the exact observation
they address, even when that observation has a durable identity. These records
do not propagate to other generations. Policy-aware lists use the latest
observation, preserving source/evidence history, rather than choosing an older
observation for its severity or proof rank. Existing finding and decision
formats remain readable without rewriting them; the exhaustive generation
reader keeps its prior sort order. Human-over-automated review priority and
identity-fold policy are unchanged.

`triage:run` now adds source snapshot/tree hashes to its result and marks source
changes during work as partial without erasing classifications or spend.
Completed historical Review attempts lacking this receipt require an explicit
fresh run before reuse. No model, runtime, or reconciliation default changes.

Optional PromptArmor, Shinsa, Trail of Bits, and Vuln Scout packages are no
longer bundled or auto-discovered from `node_modules`. Configure an adapter
explicitly or load it as an approved KWP integration. This prevents development
dependencies from silently changing the operator and LLM discovery surfaces.
Keep those packages out of both `dependencies` and `optionalDependencies`;
`pnpm verify:pack` rejects their accidental reintroduction, including Git URL
dependencies that would make a fresh npm install depend on GitHub availability.

## Search scope actions (unreleased)

The scope action menu adds `/ search`, using the existing field editor and
canonical action list. Arrow keys select matching actions; Enter cannot activate
a hidden action when no results match. Esc clears search before returning to
boundaries. Paste and editing chords belong to the query rather than the shell
composer. Refused actions preserve the query, and paging keeps its selection.
The query title leaves source status visible. Plain and no-color readers retain
the same choices. Filtering approves no work; existing scope, source and spending
checks continue to apply when an action is selected.
