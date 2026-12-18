# Review a recorded finding offline

## Five-minute offline walkthrough

From this checkout with the matching binary on PATH, run
`kuzushi review board docs/examples/review-board.json`. The example needs
no workspace or provider. Press 1 to see questions, 2 for outstanding
items, 3 for coverage and 4 for spending. Compare the reviewed question
count with inspected components. A finished check can still have failed.
An unpriced receipt leaves spending uncertain. Press 5 for dependencies,
cycle owners with o, then press r to reset the filter. Press ? for help,
then another key to close it. Press q to return to the terminal.

Review and Activity open views. Selecting Report in the palette loads the
prompt. Check the destination before submitting it. A handoff with an
output path can create files after digest confirmation. The board, note
preview and formal evidence reader never save a verdict.

## Recorded cases

Use a local build of the CLI from this checkout. Replace F-0001 and R18 with a finding reference and run ID from your own test workspace.

```sh
kuzushi review explain F-0001 --target . --json
kuzushi review explain F-0001 --target . --snapshot R18
kuzushi review explain F-0001 --target . --check-checkout
```

The first command reads recorded history. It keeps the original decision, observed run, later observation, reviewer capture and checkout status separate. An exit code of 0 means a case was found. Read the assessment for the outcome. Exit 2 covers unavailable input and missing findings. Exit 3 asks you to refresh.

A named run compares recorded revisions. The explicit checkout option compares only the cited captured file, up to 256 KiB. A matching file alone cannot establish whole-tree equivalence. An observed change does not rewrite a past decision. Existing JSON and SARIF selections stay unchanged.

The reader copies at most 512 MiB of index and write-ahead log into a private temporary directory and rechecks the original files. SQLite can create its own sidecars there. The copy is removed after use. Choose a trusted temporary volume with enough space and keep it outside the workspace. This preview does not validate the entire event history or repair a lagging projection.

## Rehearse in the shell

In Workbench Review, switch to navigation mode and press F8. The overlay uses the shell's existing recorded finding details. The CLI supplies the fuller assessment. Use the footer for the current bindings. Enter opens details, Ctrl+F captures a filter, and Esc returns one level. In detail, press a to draft and Ctrl+P to preview. There is no save action. Esc from the queue returns to the shell. A draft exists only in this session.

## Prepare a recipient copy

```sh
kuzushi review handoff F-0001 --target . --preview
kuzushi review handoff F-0001 --target . --out ../case-01 --accept-digest "$PREVIEW_DIGEST"
kuzushi review verify-bundle ../case-01 --expected-digest "$TRUSTED_DIGEST"
```

Inspect the displayed files and omissions before setting PREVIEW_DIGEST to the printed manifest hash. The second invocation rebuilds the package and refuses a changed digest, an existing destination or a path inside the source workspace. This preview requires a recorded decision. It omits raw source, free-text rationale, logs, prompts and recordings. Rule names and stable pseudonyms can still identify a project. Inspect the package before sharing.

On the receiving machine, obtain TRUSTED_DIGEST independently. Without it the verifier checks internal consistency only. The package grants no replay or write permission.

## Inspect the pinned proof archive

```sh
kuzushi review inspect-fva /path/to/Formal-Verify-Anything --json
```

The reader understands the selected atomic-token result in the November 25 guided demo at FVA revision `3d255c93a95ef69ffdf73d175abb840cf1e161d7`. It checks the model, statement, generated proof in two encodings, two standalone files and two attempt envelopes. The reported status comes from the producer. The reader does not run Lean, promote a filing, validate application behavior, or import newer FVA review bundles.

## Check a declared change

Run the following from a checkout with a prebuilt CLI. The included document is a synthetic example. The first command reads that single file. The second one explicitly reads the checkout.

```sh
kuzushi review assess-inputs docs/examples/review-inputs.json
kuzushi review hash-checkout .
```

The example compares two records of a helper used by a report. Follow the changed configuration through the helper to Q-1. The document declares the dependency and the initial changes. The program does not discover or run code. It reports omitted evidence and unknown dependencies. The caller still needs to observe how many rows the application exports. A matching digest for an absent input cannot satisfy a question requiring that input.

The checkout command uses the same source exclusions and tree hash as the existing incremental index. It counts omitted roots, large files and nonregular entries. It makes one bounded walk, writes no capture and leaves Git status unknown. A changing checkout can yield a mixed view. Use a frozen copy for repeatable comparisons. The command never transfers a decision.

## Compare recorded assessments

```sh
kuzushi review explain F-0001 --target . --snapshot r17 --assessment json > r17.json
kuzushi review explain F-0001 --target . --snapshot r18 --assessment sarif > r18.sarif
kuzushi review compare-assessments r17.json r18.sarif --out comparison.json
```

Use new output paths. The flags select a separate assessment format. Legacy exports and membership keep their previous behavior. The comparison checks the embedded digest in both documents. A checksum cannot establish the sender's identity. Different workspaces can be incomparable, including copies with different path identities. A missing assessment exits 2, a stale read exits 3 and an invalid comparison digest exits 4.

## Review a reply

A recipient can provide a separate JSON file with these fields. Fill both digests with 64 lowercase hexadecimal characters. The manifest digest covers manifest.json. The case digest is the manifest's caseCore.digest.

```json
{
  "format": "kuzushi.review-response/1",
  "manifestSha256": "<manifest digest>",
  "caseSha256": "<case digest>",
  "actor": "second_reviewer",
  "position": "disagree",
  "reasons": ["source_basis", "scope"]
}
```

Run `kuzushi review preview-response ../case-01 response.json --expected-digest "$TRUSTED_DIGEST"`. The reply stays outside the bundle. A self-declared actor is unverified. Agreement requires an empty reasons array. Disagreement and insufficient_evidence require reasons. Preview cannot change a verdict or append a record.

## Rehearsal shortcuts and recovery

Set the following in the operator's home configuration to move the rehearsal preview from Ctrl+P to F5. Reopen the panel after changing bindings. The same table supplies the footer and dispatch. F4 through F7 are allowed for preview, draft, filter and refresh. Conflicts within a mode are refused.

```toml
[[operator.keybindings]]
context = "review_rehearsal"
action = "preview"
bindings = ["F5"]
```

Paste text into the draft, press F5, then Esc to cancel. No save or approval occurs. A waiting change requires explicit refresh before relying on the preview. A draft is session-local. After interruption, reopen the recorded case before drafting again.

## Diagnostic-only Anneal fixture

`kuzushi review inspect-anneal RECEIPT` accepts only the exact assessed v3 test fixture from FVA. A zero exit means the diagnostic was produced. The result stays on hold because the fixture lacks a compiler version and independent replay, and includes placeholder digests. Its MIR assumptions do not apply to a whole binary.

## Repeat the macOS checks

Build the CLI and its disposable example together using `cargo build --locked --offline -p kuzushi-cli --bin kuzushi --example recorded_case`. Set B to the debug output directory. Both scripts use a new temporary workspace and a synthetic history. Choose an external TMPDIR when internal space is limited.

```sh
python3 scripts/review-offline.py "$B/kuzushi" "$B/examples/recorded_case"
python3 scripts/review-pty.py "$B/kuzushi" "$B/examples/recorded_case"
```

## Request and revisit a formal model check

The exchange uses JSON files only. Neither program follows executable
instructions or project paths from these files. Choose a private temporary
directory outside the two checkouts, a local FVA checkout and a trusted
Kuzushi build. Use fresh output names.

```sh
base="$FVA/examples/queue/base"
target="$FVA/examples/queue/edited"
node "$FVA/bin/fva.mjs" compare "$base" --against "$target" --json > "$D/current.json" || test "$?" = 2
kuzushi review request-fva "$D/current.json" --question Q-1 > "$D/request.json"
node "$FVA/formal/scripts/respond-review.mjs" "$D/request.json" "$base" "$target" > "$D/response.json"
kuzushi review assess-fva "$D/request.json" "$D/response.json" --current "$D/current.json"
```

The initial comparison returns 2 on a changed model. Inspect the result.
When the target changes, generate a fresh comparison and pass it to
`assess-fva` with the previous request and response. An old comparison
cannot reveal later edits. A stale result requires a new request.
This profile covers the finite admission model and the original property.
It leaves producer identity and implementation correspondence unresolved.
A matching digest cannot approve a finding or authorize a filing.

Run `python3 scripts/review-fva.py "$B/kuzushi" "$FVA"` to check the
original model, changed guard, fresh counterexample and altered request.
