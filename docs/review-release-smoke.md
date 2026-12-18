# Review release smoke test

`scripts/review-release-smoke.py` checks the read-only `kuzushi review`
workflows of a trusted local prebuilt binary on the current host. It uses only
the Python 3 standard library, works offline and targets macOS, Linux and
Windows. Each platform needs its own run.

```text
python3 scripts/review-release-smoke.py /absolute/path/to/kuzushi
python3 -m unittest scripts/test_review_release_smoke.py
```

`--repo` names the checkout that holds `docs/examples/review-inputs.json`
(default: this checkout). `--timeout` limits each invocation in seconds.

## What it does

Every invocation runs in a private temporary directory (mode 0700 where the
OS supports it) with an isolated `HOME`, `USERPROFILE`, XDG and temp
directories, a minimal inherited environment (no provider keys), no stdin and
`--plain`. The bundled example is copied in; the source checkout is never
written.

| Check | Holds when |
|---|---|
| `help` | `review --help` fails or omits `assess-inputs`, `explain`, `handoff`, `annotations`, `preview-annotation` or `verify-bundle`. |
| `assess-inputs` | The example assessment fails, the format is not `kuzushi.declared-comparison/1`, `decisionChanged` is not false, `checkout` is not `unchecked`, `invalidation.transfersApproval` is not false, `Q-1` is not queued for inspection, the `src/helper.rs` change is missed, either manifest digest is malformed or the digests match, or the supplied copy changes. |
| `invalid-input` | An unsupported declaration version or malformed JSON is accepted, produces an assessment, panics or is mutated. |
| `empty-workspace-preview` | `review handoff F-0001 --preview` on an empty workspace fails to report `no_recorded_investigation` with exit 1, emits output on stdout or writes anything. |
| `empty-workspace-annotations` | `review annotations` on an empty workspace fails to return an empty, untruncated list with no decision change, exits unsuccessfully or writes anything. |
| `binary-stable` | The binary digest changes during the run. |

## Report

The script prints one JSON object (`kuzushi.review-release-smoke/1`) with the
binary SHA-256, platform system, machine and Python version, per-check status
and reasons, and `result: pass` or `hold`. Exit status is 0 for pass, 1 for
hold and 2 when a precondition is refused (relative, missing or
non-executable binary, or missing example). The report contains no paths,
command output or environment values.

## Limits

- The result covers the current host and this binary only.
- The run is not OS sandboxed. Isolation is limited to a private scratch
  directory and environment; the binary is trusted, not contained.
- A pass is not a product release approval.
- It does not exercise recorded review cases, bundles or the interactive
  board.
