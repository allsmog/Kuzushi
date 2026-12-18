"""Exercise explicit confirmation and optional older writer on synthetic copies."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

compat = runpy.run_path(str(Path(__file__).with_name("review-annotation-compat.py")))


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def exercise(root, fixture, binary, previous):
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
           if k in os.environ}
    env.update({k: str(root) for k in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
                                       "APPDATA", "LOCALAPPDATA")})
    env["KUZUSHI_DISABLE_OPERATOR_PERSISTENCE"] = "1"
    marker = "synthetic-private-note-0987"

    def invoke(exe, *args, readonly=False, refuse=False):
        proc = subprocess.run([exe, *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=90)
        check(proc.returncode == (3 if refuse else 0),
              f"unexpected {args[0]} exit {proc.returncode} (refusal expected {refuse})")
        if args[:2] != ("review", "annotations"):
            check(marker.encode() not in proc.stdout + proc.stderr, "draft disclosure")
        return proc.stdout

    work = root / "test workspace"
    shutil.copytree(fixture, work)
    target = ("--target", work)

    def listing():
        return json.loads(invoke(binary, "review", "annotations", *target))["rows"]

    rows = listing()
    check(len(rows) == 1 and rows[0]["note"]["requestId"] == "req-restore-01", "wrong fixture")
    recovery = []
    if previous:
        check(b"alpha.15" in invoke(previous, "--version"), "wrong old release")
        for mode in ("full", "missing", "behind"):
            recovery.append(compat["writer_rehearsal"](
                mode, root / mode, work, rows[0], invoke, previous, binary))
    draft = root / "review draft.json"
    plan = root / "plan.json"
    doc = dict(requestId="review-020", actor="reviewer-2", kind="question", body=marker,
               subjectFp="fp3_annotation_subject")
    draft.write_text(json.dumps(doc), encoding="utf-8")
    plan.write_bytes(invoke(binary, "review", "preview-annotation", draft, *target))
    preview = json.loads(plan.read_bytes())
    check(preview["saved"] is False and not preview["writeBlockers"], "not an opt-in build")
    command = ("run", "findings:annotate", *target, "--option", f"draftPath={draft}",
               "--option", f"planPath={plan}", "--option", "confirm=" + preview["previewDigest"])
    invoke(binary, *command[:-1], "confirm=" + "0" * 64, refuse=True)
    draft.write_text(json.dumps(dict(doc, actor="reviewer-3")), encoding="utf-8")
    invoke(binary, *command, refuse=True)
    check(listing() == rows, "refusal wrote a note")
    draft.write_text(json.dumps(doc), encoding="utf-8")
    first = json.loads(invoke(binary, *command))
    retry = json.loads(invoke(binary, *command))
    check(first["saved"] and not first["replayed"] and not first["decisionChanged"]
          and retry["replayed"] and retry["eventHash"] == first["eventHash"]
          and retry["sequence"] == first["sequence"], "incorrect retry receipt")
    after = listing()
    check(len(after) == 2 and after[1]["integrity"] == "verified" and
          after[1]["note"]["body"] == marker and not after[1]["note"]["identityVerified"],
          "incorrect durable note")
    for path in (work / ".kuzushi/v3/runs").rglob("*"):
        if path.is_file():
            check(marker.encode() not in path.read_bytes(), "draft disclosed in run artifacts")
    return dict(refusals=2, appended=1, replays=1, verifiedRows=len(after), recovery=recovery)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--previous", type=Path)
    a = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="review-") as tmp:
        print(json.dumps(exercise(Path(tmp).resolve(), a.fixture.resolve(), a.binary.resolve(),
                                  a.previous.resolve() if a.previous else None), indent=2))
