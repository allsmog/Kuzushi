# Review annotation preview and recovery

The two CLI commands below read a private snapshot. Neither can append a
note, change a verdict, install an attachment or execute a verifier.
Default builds keep the writer disabled.

```sh
kuzushi review annotations --target . --limit 20
kuzushi review preview-annotation draft.json --target .
```

To try a preview, put the fields below in draft.json outside the workspace.
Replace the synthetic fingerprint with an existing finding fingerprint.

```json
{"requestId":"review-020","actor":"reviewer-2","kind":"question","body":"Is this still current?","subjectFp":"fp3_annotation_subject"}
```

The plan exposes version pins, unavailable endpoints and a digest. It
does not echo the draft text. The listing identifies the actor as a label.
Content integrity does not authenticate the person. The list command caps
output at 100 rows. The library supports 500.

Code: `crates/kuzushi-core/src/storage_v3/review_annotation.rs` and its
submodules. The module is `pub` only to expose the facade below; every
library item stays `pub(crate)`.

## Public facade

`kuzushi_core::storage_v3::review_annotation` (`facade.rs`):

| Call | Effect | Enabled |
|---|---|---|
| `plan_review_annotation(&WorkspaceTarget, &ReviewAnnotationDraft)` | Read-only. Pins every named finding, reports unpinnable findings and draft problems, issues a confirmation code. Errors when no projection exists. | Yes |
| `ReviewAnnotationPlan::confirmation()` | The `ReviewAnnotationConfirmation` (basis, pins, code) the operator echoes back. `None` when anything is unpinnable or invalid. | Yes |
| `append_confirmed_review_annotation(&target, &draft, &confirmation)` | Returns `Rejected { reason_code: "live-surface-blocked" }` without opening or creating storage while any live-surface blocker remains. | Experimental builds only |
| `list_review_annotations(&target, limit)` | Read-only, at most 500 rows, oldest first. Lists nothing and creates nothing on an empty workspace. | Yes |

The confirmation code is `hash_parts("review-annotation-confirmation-v1",
[request id, payload digest])`, where the payload digest is the durable
record's own digest of actor plus content. It therefore binds the workspace,
request id, actor, kind, body, attachment hash and length, basis, and every
pinned version and observation hash. It is a guard against confirming
something other than what was previewed, not a secret.

Boundary guards, all before any storage write:

- `invalid-request`: a fingerprint that is empty, longer than 256 bytes, or
  not printable ASCII without whitespace.
- `subject-mismatch`: the confirmation's pins do not name exactly the draft's
  subject and related findings in draft order. A confirmation issued for one
  finding cannot be redirected to another.
- `confirmation-mismatch`: the recomputed code differs (any edit to the draft,
  basis, or pins after planning).
- The workspace id always comes from the target, never from the caller.

A caller that bypasses the plan and computes a self-consistent code for forged
pins is still rejected by the guarded writer (`subject-changed`), which
re-validates every pin under the writer lock.

Listed rows expose request id, kind, body, and endpoints only for `verified`
rows. Other integrity codes (`written-against-stale-version`,
`duplicate-request`, `conflicting-request`, `malformed`) are listed by
sequence, hash, and actor alone, so a record written by code that merely
reused the subject is never shown as reviewer prose. Endpoint rows report
`current`, `rekeyed`, or `missing` plus `changed_since`.

## Explicit confirmation in an experimental build

Build with `cargo build --locked -p kuzushi-cli --bin kuzushi --features kuzushi-core/review-annotation-writes`.
Use the resulting binary for both steps. Keep draft and plan outside the
workspace. Read the draft, check each pin and verify that the plan lists no
blockers. Copy the exact preview digest into the final argument yourself.

```sh
kuzushi review preview-annotation /private/draft.json --target . > /private/plan.json
kuzushi run findings:annotate --target . \
  --option draftPath=/private/draft.json --option planPath=/private/plan.json \
  --option confirm=REVIEWED_DIGEST
```

Stored options cannot supply these arguments. Normal run history includes
paths and the digest. The receipt omits prose. The durable record contains
the note in plaintext. Do not include secrets. Only the library supports
attachments. For an uncertain outcome, retry the original three values.
A successful retry returns the same sequence and event hash. To revise the
note, create a fresh request id and preview. If the subject changed, review
it again before confirming. The run can record operational events even when
confirmation fails. A refusal never appends a note or changes a decision.

## What it does

A reviewer can attach a short typed note (`note`, `question`, or `caveat`),
optionally with one attachment object, to one finding plus up to four related
findings. The command is pinned to the versions the reviewer previewed. If any
pinned finding has changed, the command is rejected and nothing is written.
Annotations are never verdicts: they do not create `review_decisions` rows and
do not change finding status.

## Compatibility study against the current v3 writer

These facts were established by reading the writer, projector, and readers at
the integration base, and are pinned by tests in `compat_tests.rs`.

| Question | Finding | Consequence |
|---|---|---|
| Can a new event kind be added? | `EventKind` (`event_log/mod.rs`) is a closed serde enum without a catch-all. An older binary that meets an unknown kind fails to parse the log, so `verify_chain` and writer recovery fail. | Annotations reuse the existing `diagnostic-recorded` kind through the guarded audit writer. No new kind. |
| What do older projectors do with the record? | `projection_audit.rs` copies every `diagnostic-recorded` payload into `audit_events` verbatim. Every existing reader of `audit_events` filters by its own subject (relationships, goals, lessons, grounding, dataflow evidence). Readers of `finding_events` filter by specific kinds. | The inspected projector retains opaque data. This does not establish rebuild behavior in a released binary. |
| Would the record change verdict semantics? | `insert_event_row` attributes every event to `payload.stableFp`, and the decision staleness guard (`writer_actor/staleness.rs`) rejects a verdict when any attributed event follows its read watermark. | Records carry `stableFp: null`. Subject identity lives only in `details`. A pending verdict is never invalidated by an annotation. A negative-control test shows an attributed record would invalidate it. |
| Is the subject namespace reserved? | The current generic writer refuses `review-annotation-v1`. Only the annotation module can construct the guarded write. Older writers could still reuse this subject. | The reader checks every record. An unverifiable record blocks a new append with the same request id. |
| Is validation under writer ownership? | `StorageWriterSession::try_open` holds the exclusive `.storage-writer.lock` for its lifetime and replays any appended-but-unprojected events before returning. All event-log appends go through that writer. | The pathway opens a session, validates against the caught-up projection, installs the attachment, and appends, all while holding the lock. |

The event and object kinds, schema and projector are unchanged. The writer
now supports nonblocking session acquisition. Read-only CLI operations use
a private projection copy so SQLite can create sidecars outside the workspace.

## Durable record

Event kind `diagnostic-recorded`, actor = reviewer, `runId` null, payload:

```json
{
  "stableFp": null,
  "subject": "review-annotation-v1",
  "summary": "Review annotation (note) on 1 finding(s)",
  "details": {
    "schema": "review-annotation-v1",
    "requestId": "client-chosen-id",
    "payloadDigest": "<blake3 hex>",
    "content": {
      "workspaceId": "<workspace root fingerprint>",
      "kind": "note",
      "body": "reviewer prose",
      "basisSeq": 12,
      "subject": { "stableFp": "...", "expectedVersionSeq": 7, "expectedObservationHash": "..." },
      "related": [],
      "attachment": { "hash": "<blob object hash>", "sizeBytes": 123 }
    }
  }
}
```

The summary never contains the body. The payload digest is
`hash_parts("review-annotation-payload", [actor, serde_json(content)])`; it
covers the actor and the attachment content hash and length, and excludes the
request id. Attachment bytes are installed as an ordinary `blob` object in
`.kuzushi/v3/objects/`.

## Command contract

`append_review_annotation(workspace, AnnotationWriteOptIn::operator_confirmed(), &request)`

1. Shape checks with no storage access: request id (8 to 64 of `[A-Za-z0-9_-]`),
   actor (1 to 64 of `[A-Za-z0-9._:@-]`, not `model` or `storage-writer`), body
   (non-empty, at most 16 KiB, no control characters except newline and tab),
   distinct endpoints, at most four related, endpoint versions not newer than
   the basis, attachment non-empty and at most 4 MiB.
2. Workspace identity must equal the target's root fingerprint.
3. If the writer lock is already held, reject with `writer-busy` (retry the
   same draft later). One nonblocking acquisition covers recovery and append.
4. Under the lock: an earlier record with this request id returns its first
   receipt when the verified digest matches, and `request-id-conflict`
   otherwise (including when the earlier record cannot be verified).
5. Eligibility (`compat.rs`): findings reader version and projection
   `schema_version = 3`. Any blocked check rejects with `ineligible`.
6. `basis-ahead` if the basis exceeds the projection watermark.
7. Each endpoint: `subject-missing`, `subject-rekeyed` (never forwarded),
   `subject-changed` (version differs), or `observation-changed`.
8. Install the attachment, then append and project through the guarded audit writer.

The subject version is the sequence of the latest `finding_events` row for the
fingerprint that the existing guard treats as a change
(`changes_finding_under_review`). Annotations therefore become stale under
exactly the conditions that make a verdict stale, and they never move a
version themselves.

`preview_review_annotation` reads the watermark and every endpoint state in
one read transaction, so a returned version is never newer than its basis.

## Interruption and recovery

`probe_annotation_recovery` is read-only and never creates storage. Recovery
is always an ordinary retry with the same request.

| Interruption | Probe reports | Retry result | Test |
|---|---|---|---|
| Before object install | `NotStarted` | `Accepted`, one record | `crash_before_object_install_leaves_no_object_and_no_record` |
| After object install, before append | `AttachmentInstalledUnreferenced` (inventoried, never deleted); reader shows no annotation | `Accepted`, same object reused | `crash_after_object_install_leaves_only_an_inventoried_object` |
| After append, before projection | `AppendedPendingProjection` | Writer open replays the event exactly once; `Replayed` with the first receipt | `crash_after_append_before_projection_replays_exactly_once` |
| After projection, before acknowledgement | `Accepted(first receipt)` | `Replayed`, identical receipt | `crash_after_projection_before_acknowledgement_returns_the_first_receipt` |
| Two writers pin different versions | `NotStarted` for the loser | `subject-changed`; keep the draft, take a fresh preview | `stale_subject_version_is_rejected_and_leaves_no_record_or_verdict` |

Crash points before and after object install and after projection are
test-only fault hooks (`faults.rs`, compiled out of release builds). The
append-before-projection case restores a byte copy of the closed projection
taken before the append while the durable log keeps the event, which is the
on-disk shape of that crash. Receipts omit the projection generation, so a
retry after `RebuildProjection` returns an identical receipt.

## Reader verification

`read_review_annotations(conn, limit)` returns at most 500 rows per page with
a `truncated` flag, oldest first, and classifies each row without trusting the
writer that produced it:

- `Verified`: digest matches content and actor, first record for its request
  id, and every endpoint's version at the record's own sequence equals its pin.
- `WrittenAgainstStaleVersion`: well formed, but appended after a pinned
  endpoint moved (only an unguarded writer can produce this).
- `DuplicateRequest` / `ConflictingRequest`: a later record reusing a request
  id with the same or a different payload.
- `Malformed`: unparseable, wrong schema, or digest mismatch.

Each verified row also reports the current state of every endpoint
(`Current`, `Rekeyed`, `Missing`). An annotation on a rekeyed or missing
finding stays attached to the fingerprint it was written for and is shown with
that state; it is never moved to another finding.

## Gates before enabling writes

The opt-in append API rejects public calls before touching storage.
The supported release matrix and shared operator confirmation flow
are incomplete. Exercise each supported combination before enabling
writes. The nonblocking session keeps its lock through recovery and
append. A busy writer returns a retryable rejection.

On macOS, use a new synthetic fixture and a trusted previous binary.

```sh
cargo test --offline -p kuzushi-core --lib -- --ignored prepare_review_annotation_reader_fixture --nocapture
python3 scripts/review-annotation-compat.py "$REHEARSAL_ROOT" "$PREVIOUS" "$CURRENT"
```

Set REHEARSAL_ROOT from the printed path. The script exercises private
copies, denies network access to both readers and denies subprocesses
and workspace writes for the current reader. The old client may invoke
Git while checking workspace policy. A second copy contains only the log
and objects. The script counts projected audit rows after the previous
`findings` command. When the count is zero it checks that the current
reader refuses the incomplete projection. This checks only the old read path.

The script then exercises the previous writer on two more copies. One
starts without an index. In the other, only the copied SQLite projection
is rolled back to the observation at sequence 1, leaving the annotation
at sequence 2 in the log. The old CLI imports one synthetic finding twice,
with a different title and line number each time. After each import the
test checks the original event prefix, attachment bytes, projection cursor,
absence of decisions and the verified row returned by the current CLI.
It refuses inputs other than the expected two-event fixture.

In a local test of 0.24.0-alpha.15 on macOS arm64, `findings` alone left
zero audit rows on the log-only copy. Both old writer cases restored the
single note exactly once. The published Linux x86-64 writer also preserved
the note on full, behind and missing-index copies in a network-disabled
QEMU guest. The current macOS reader verified all three returned copies.
This exercise covers a synthetic note and one attachment. It does not
qualify Windows or large multi-run workspaces.

## Not covered

- Model-authored annotations (the `model` actor is refused).
- Editing or retracting an annotation. Records are append-only; a revision
  model would need its own expected-revision guard.
- Deleting unreferenced attachment objects. The probe inventories them only.
- Annotation export, report or TUI rendering.

## Tests

```text
cargo test --locked -p kuzushi-core storage_v3::review_annotation
```

Suites: `tests.rs` (KZ-35, KZ-36), `compat_tests.rs` (KZ-34),
`durability_tests.rs` (KZ-37), `facade_tests.rs` (confirmation, spoofing
guards, disabled public writer, verified-only listing), and
`concurrency_tests.rs` (concurrent same-request retries write one record,
distinct annotations on one version all verify, an annotation racing an
observation is never stored stale, a same-id conflicting payload loses
cleanly). `durability_tests.rs` also covers a pending append recovered by an
unrelated writer and repeated crashes at every boundary converging on one
record. All fixtures are synthetic findings in temporary directories.
