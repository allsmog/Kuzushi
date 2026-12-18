# Review inputs: manifests, obligations, coverage and identity

`kuzushi_core::review_inputs` is a pure, offline API for the review-case read
model. It turns frozen records into projections. It reads no filesystem,
database, clock, network, model, process or checkout, and it has no writer.
Nothing in it records a decision, repairs a record, discovers inputs, runs a
scanner or transfers a historical approval to a new basis.

Run the synthetic demo:

```text
cargo run -p kuzushi-core --example review_inputs
```

Run the regression tests:

```text
cargo test -p kuzushi-core review_inputs
```

## Register coverage

| Row | Capability | Entry point |
|---|---|---|
| KZ-19 | Questions and declared obligations | `assess_question` |
| KZ-20 | Reproducible input manifest | `InputManifest`, `manifest_digest`, `manifest_gaps`, `compare_manifests` |
| KZ-21 | Legacy graph nodes as immutable refs | `map_graph`, `GraphRefMap` |
| KZ-22 | Shared origin and derived assertions | `trace_lineage` |
| KZ-23 | Scoped contradictions | `resolve_scoped_contradictions` |
| KZ-24 | Plan cells and attempts | `project_coverage` |
| KZ-25 | Questions, coverage and spending (core projection only) | `review_progress`, `summarize_spending` |
| KZ-31 | Dependency-closure recall on fixtures | `measure_closure_recall` |
| KZ-32 | Bounded reverse dependency view | `DependencyIndex::reverse_view` |
| KZ-33 | Explicitly declared dependencies (core listing only) | `list_declared_dependencies` |
| KZ-45 | Conservative external observation identity | `resolve_observation_identity` |

KZ-25 and KZ-33 also name TUI surfaces. This module supplies the projections
those surfaces would consume; it does not render anything.

## Reuse of existing assessment structures

The module does not re-implement support or alignment policy.

- `compare_manifests` returns `findings::assess_case::TargetComparison`, so
  alignment (`unchecked`, `exact_in_declared_scope`, `changed`,
  `confirm_scope`, `unknown`) stays owned by `assess_case`.
- `assess_question` builds `CaseFacts` with no decision and delegates to
  `assess_case`. Support, need and reasons come from that policy.
- `trace_lineage` and `GraphRefMap` produce `EvidenceNode` values, so
  qualification, duplicate quarantine and primary-root counting use the
  existing ancestry walk.

## Input manifest (KZ-20)

An `InputManifest` names one basis and records its inclusion policy, context
version, dirty flag and entries. Each entry has a logical key, a role
(`source`, `helper`, `generated`, `config`, `rule`, `tool`, `context`,
`dependency`, `assumption`), an optional portable locator, a native digest
with its domain label, and a version.

Every value is a `Recorded<T>`:

| State | Meaning |
|---|---|
| `present` | Value captured. |
| `absent` | A complete permitted read checked and found no such input. |
| `not_recorded` | The producer never captured the value. |
| `missing` | The capture should exist but cannot be found. |
| `withheld` | The capture exists but disclosure policy withholds it. |
| `excluded` | The inclusion policy kept the input out of the read. |

`manifest_gaps` lists every value that is neither `present` nor `absent`.
Versions are reported only for roles that carry one (`rule`, `tool`,
`context`, `dependency`). A missing capture is never filled from anywhere.

Comparison per required key:

| Reviewed / target | Status |
|---|---|
| Same domain, same digest, versions equal where expected | `matched` |
| Same domain, different digest, or differing recorded versions | `changed` |
| `absent` on both sides | `matched` |
| `absent` on one side, `present` on the other | `changed` |
| `excluded` on both sides | `excluded` |
| Either side `withheld`, digest domains differ, or roles differ | `incomparable` |
| Entry or capture missing on either side, duplicate key, version unrecorded | `missing` |

A change to an entry outside the required keys sets `undeclaredChange`, and a
differing or unrecorded inclusion policy or context version sets
`contextCaution`. Both lead `assess_case` to `confirm_scope` rather than an
exact match.

`validate_manifest` reports an unsupported schema, an empty basis, empty or
duplicate keys, malformed digests and non-portable locators (absolute paths,
`.` or `..` segments, empty segments, backslashes, NUL or colons).

## Digest rules

`domain_digest(domain, value)` is
`SHA256(UTF8(domain) || 0x00 || canonical_json(value))`, rendered as lowercase
hex and labeled with its domain. The canonical form follows RFC 8785 for the
value domain used here: object keys sorted by UTF-16 code units, no
whitespace, serde_json string escaping, integers only, and only within
`[-(2^53 - 1), 2^53 - 1]`. Floats and unsafe integers are rejected.

| Domain | Covers |
|---|---|
| `kuzushi.input-manifest/1` | Whole manifest with entries sorted by key |
| `kuzushi.subject/1` | Basis, path, blob digest, byte range and node kind |
| `kuzushi.occurrence/1` | Producer, invocation, output digest, ordinal |
| `kuzushi.external-occurrence/1` | Repository, engine, rule, path, range, ordinal, invocation, output |
| `kuzushi.external-delivery/1` | A whole external delivery whose key is incomplete |

Native digests keep their own domain label (for example `git.blob-sha1`). Two
digests are compared only when their domains match.

## Questions and obligations (KZ-19)

A `ReviewQuestion` has an objective, optional component, owner and finding,
and `requirements: Option<Vec<Requirement>>`. `None` or an empty list means no
declaration exists. Each `Requirement` names the input key, role, expected
presence, required evidence kind and a `DeclarationSource` (file, line and
cited helper).

`assess_question` reports `objectiveState`:

- `unanswered` when support is `unassessed`, `unsupported` or
  `indeterminate`,
- `supported` only when qualified evidence supports the named property,
- `disputed` when qualified evidence contradicts or contests it.

A question without a finding and without evidence reports `unanswered`,
`unassessed` support, and a need of at least `unresolved`. An interpretation
or locator never qualifies as support.

## Declared dependencies (KZ-33)

`list_declared_dependencies` lists one row per declared requirement with
question, input, role, component, owner, change state and declaration source.
Filters narrow by component, owner (`Any`, a named owner, or `Unknown`) and
change state. Rows with no owner keep `owner: null`, shown as unknown
ownership. `unfilteredRows` keeps the total before the owner and change
filters. `coverage` is `declared` only when every question in the component
filter declared requirements; otherwise it is `unknown` and lists the
undeclared questions.

## Reverse dependency view (KZ-32)

`DependencyIndex::new(questions, derivations)` indexes required inputs and
`InputDerivation { from, to }` edges. `reverse_view(changed, limits)` walks
breadth-first from the sorted changed inputs. Defaults are depth 32 and 2,000
inputs. The view reports:

- `affected` questions with the reached inputs that link them and the
  smallest depth,
- `truncated` and the `frontier` of inputs reached but not expanded,
- `unknownInputs`: changed inputs with no declared dependent,
- `undeclaredQuestions`: questions whose exposure cannot be determined.

Cycles terminate, duplicate seeds collapse, and seed order never changes the
result.

## Closure recall (KZ-31)

`measure_closure_recall(index, mutations, limits)` runs the reverse view for
each fixture mutation and compares it with the author-supplied relevant
questions. It reports `recall` (flagged relevant pairs over relevant pairs),
`flagPrecision` (relevant flags over all flags), each missed pair with a
reason (`question_undeclared`, `traversal_truncated`, `not_reached`), each
unnecessary flag, and the mutations whose walk was truncated. The report
carries no decision. A question that was not flagged is not approved. No
measured results are shipped with this module; the numbers depend entirely on
the fixtures a caller supplies.

## Coverage cells and attempts (KZ-24)

A `CoveragePlan` holds cells keyed by
`(plan, subject, check, configuration, basis, role)`. Roles are `required`,
`supporting` and `optional`; only required cells form the planned-work
denominator. `project_coverage` orders each cell's attempts by
`(sequence, id)` and takes the latest as the effective status. A tie at the
latest sequence with differing outcomes is `unknown`. A cell with no attempt
is `unknown`.

- A failed attempt followed by a successful retry is one completion and two
  attempts. The cell is listed in `repeated`.
- Attempts for unplanned cells are listed in `orphanAttempts` and never change
  the denominator.
- A duplicate cell id or duplicate cell key is listed in `invalidCells` and
  makes `plannedWork` and `exclusions` unknown.
- `breakdown` counts every `(role, status)` pair, including failed,
  interrupted, skipped, excluded, unobserved, unavailable and unknown.
- No plan yields `plan_missing`; an empty plan yields `not_applicable`.

## Progress and spending (KZ-25)

`review_progress` combines the coverage state, the in-scope component list,
per-question review rows and usage receipts.

- `componentsInspected`: in-scope components with at least one completed cell,
  over in-scope components. Unknown when the scope or the plan is missing.
- `questionsReviewed`: assigned questions with a terminal, non-deferred human
  verdict, over assigned questions. `needs_review` and `deferred` stay open.
- `supportedProperties`: assigned questions whose support is `supported`.
- `failedChecks` stays populated after a run finishes; `recoveredChecks` lists
  cells that completed after a failed or interrupted attempt.
- `openEvidence`: assigned questions with evidence and no qualifying review.
- `headline`, for example `3 of 3 components inspected, 3 of 4 questions
  reviewed`.

`summarize_spending` sums integer minor units per currency and scale.
Identical repeats of a `(provider, receipt)` pair count once. A repeat with
different content is `conflicting` and excluded from totals, as is any total
that leaves the safe integer range. Any unpriced receipt makes the state
`price_unknown` while keeping the priced subtotal visible. No receipts is
`not_recorded`, never a zero.

## Immutable graph refs (KZ-21)

`map_graph(basis, nodes, edges)` keeps each legacy id. A node binds to a
`kuzushi.subject/1` digest only with a portable path, a well-formed blob
digest and a valid byte range (`start < end`, and `end <= blobLen` when the
length is recorded). Otherwise it stays `unbound` with a named gap:
`missing_path`, `unsafe_path`, `missing_blob`, `missing_range`,
`invalid_range` or `duplicate_legacy_id`.

Edges keep their kind and report `bound`, `missing_endpoint` or
`unbound_endpoint`. `evidence_binding` returns the basis only for bound nodes,
so an unbound span cannot qualify a measurement. `provenance_parents` follows
only `derived_from` edges and keeps missing parent ids, so an unresolved
parent makes ancestry unknown in `assess_case`.

## Shared origin (KZ-22)

`trace_lineage` keys each delivery by its occurrence
`(producer, invocation, output digest, ordinal)`. Repeated exports of one
emission share one occurrence id and keep both delivery ids. A model summary
is an `interpretation` whose `derivedFrom` points to the summarized
occurrence. The trace emits one `EvidenceNode` per delivery, so
`assess_case` reports raw deliveries, unique observations, qualified
measurements and primary roots separately. Repeated exports, two model
summaries and one scanner emission yield one primary root. Conflicting copies
of one occurrence are quarantined as `INTEGRITY_FAILED`.

## Scoped contradictions (KZ-23)

`resolve_scoped_contradictions(claims, decisions, current_basis)` groups
claims by question key, basis, model scope and sorted assumptions. Opposite
polarities in one scope are `contested` and open a `CONFLICTING_EVIDENCE`
question. A `violated` claim on the current basis opens a
`CONTRARY_OBSERVATION` question that lists the prior decisions for the same
question and model scope. Different bases, model scopes or assumptions stay in
separate rows. Prior decisions are echoed unchanged; nothing is dismissed.

## External observation identity (KZ-45)

`resolve_observation_identity` merges two deliveries only when the complete
key matches: repository, engine, rule, path, exact byte range, ordinal,
invocation and output digest. A delivery with any key field missing becomes
its own `unbound:` occurrence and lists the missing fields. Fingerprints are
kept as lookup hints only.

Relationships are reported as unresolved proposals, never merges:

| Relation | Trigger |
|---|---|
| `placeholder_fingerprint` | Same placeholder fingerprint (empty, one repeated character, or a placeholder word) |
| `shared_fingerprint` | Same real fingerprint, same repository, engine and rule |
| `cross_scope_fingerprint` | Same real fingerprint across repository, engine or rule |
| `possible_rename` | One delivery's previous path is the other's path |
| `ordinal_changed` | Same scope, path and range with a different ordinal |
| `multi_engine_derivation` | One engine declares it derived from the other |
| `ambiguous_range` | Same repository, path and rule with a missing or overlapping, unequal range |

Pairwise detection is quadratic and stops after 512 deliveries
(`MAX_COMPARED_OBSERVATIONS`) with `truncated: true`.

## Limitations

- The CLI exposes manifest comparison, declared requirements and reverse
  dependencies through `review assess-inputs`. Progress and spending remain
  library projections. See [the example](examples/review-inputs.json).
- No discovery or capture: manifests, questions, plans, attempts, receipts and
  observations must come from existing recorded artifacts.
- `unstable` input status is not produced; a manifest has no field to record
  read instability yet.
- The raw manifest comparison measures equality. Question assessment also
  checks the declared role and expected presence on both sides. Two recorded
  absences cannot satisfy a requirement for a present input.
- The canonical JSON encoder covers the value domain used here and is not a
  general RFC 8785 implementation for floating point numbers.
- Locators containing a colon are rejected as non-portable, which also
  rejects some valid POSIX file names.
- Closure recall is a measurement harness. No study results or recall figures
  are claimed.

## Check which changes reach a question

Run `python3 scripts/review-exporter.py /absolute/path/to/kuzushi` with a
local build. This checks a synthetic SQLite export in memory and calls the
offline reader on a private temporary file. The script has no database or
SQL input option. It needs Python with SQLite and a writable temporary folder.

An empty selection returns zero rows on r17. Replacing the helper default
or removing the source predicate returns one. Editing the guide returns zero.
The script keeps these four controls separate from eight additional edits.
The original declaration omits a fallback file deliberately. Three of four
changes to the row count reach Q-1. The missing one names the fallback as
unknown. Explicitly declaring that edge in a separate control reaches Q-1.
Three flagged edits leave the count unchanged for this particular selection.
The conservative queue catches all four row count changes, including the
undeclared fallback. It also flags all four edits that leave the count
unchanged, including the help text. The script reports these separately
as `guardedDetected` and `guardedExtras`.

This small exercise measures sensitivity to an incomplete declaration.
It cannot estimate recall in other projects. A stable count says nothing about
other selections, row contents or privacy. An unknown input needs inspection
even if the list of affected questions is empty. No decision transfers.

## Invalidation when a declaration is incomplete

`affectedByDeclaredChanges` preserves the original caller list.
`manifestChanges` also detects added, removed and changed entries.
`affectedByAllChanges` uses both sets as traversal roots. Consumers should
read `invalidation.inspect` for the conservative review queue. An unknown
input, missing declaration, incomplete capture, dirty target, changed scope
or truncated traversal requests inspection of every supplied question.
No approval transfers, even when the queue is empty.
