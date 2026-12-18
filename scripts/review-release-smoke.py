#!/usr/bin/env python3
"""Offline smoke test of the read-only `kuzushi review` workflows.

Runs a trusted local prebuilt CLI against private temporary copies of the
bundled example with an isolated HOME, then prints one redacted JSON report
for the current host. It uses only the Python standard library, makes no
network or model calls and never touches the source checkout. A pass is not a
release approval and the run is not OS sandboxed.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPORT_FORMAT = "kuzushi.review-release-smoke/1"
EXAMPLE = Path("docs") / "examples" / "review-inputs.json"
REQUIRED_SUBCOMMANDS = (
    "assess-inputs",
    "explain",
    "handoff",
    "annotations",
    "preview-annotation",
    "verify-bundle",
)
PANIC_EXIT = 101
TIMEOUT_SECONDS = 60
PASSTHROUGH_ENV = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")


class Refusal(Exception):
    """A precondition failed; the smoke test did not run."""


def run_process(argv, env, cwd, timeout):
    """Run one CLI invocation with no stdin; returns (code, stdout, stderr)."""
    try:
        done = subprocess.run(
            argv,
            env=env,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "", "timeout"
    return done.returncode, _text(done.stdout), _text(done.stderr)


def _text(raw):
    return raw.decode("utf-8", errors="replace")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def tree_snapshot(root):
    """Map every relative path under root to a file digest or a directory marker."""
    snapshot = {}
    for current, dirs, files in os.walk(root):
        for name in dirs:
            snapshot[_rel(root, current, name)] = "dir"
        for name in files:
            snapshot[_rel(root, current, name)] = sha256_file(os.path.join(current, name))
    return snapshot


def _rel(root, current, name):
    return os.path.relpath(os.path.join(current, name), root).replace(os.sep, "/")


def resolve_binary(raw):
    path = Path(raw)
    if not path.is_absolute():
        raise Refusal("binary path must be absolute")
    if not path.is_file():
        raise Refusal("binary is missing or not a regular file")
    if os.name != "nt" and not os.access(path, os.X_OK):
        raise Refusal("binary is not executable")
    return path


def resolve_example(repo):
    example = Path(repo) / EXAMPLE
    if not example.is_file():
        raise Refusal("bundled example docs/examples/review-inputs.json is missing")
    return example


def isolated_env(home):
    """Build a minimal environment: no provider keys, no inherited config."""
    env = {key: os.environ[key] for key in PASSTHROUGH_ENV if key in os.environ}
    for key in ("HOME", "USERPROFILE"):
        env[key] = str(home)
    for key, sub in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"),
                     ("XDG_CACHE_HOME", "cache"), ("APPDATA", "appdata"),
                     ("LOCALAPPDATA", "localappdata")):
        env[key] = str(Path(home) / sub)
    for key in ("TMPDIR", "TEMP", "TMP"):
        env[key] = str(Path(home) / "tmp")
    env["NO_COLOR"] = "1"
    return env


class Session:
    """One private scratch area and the CLI invocation context."""

    def __init__(self, binary, scratch, runner, timeout):
        self.binary = str(binary)
        self.scratch = Path(scratch)
        self.home = self.scratch / "home"
        self.cases = self.scratch / "cases"
        self.workspace = self.scratch / "workspace"
        for directory in (self.home, self.home / "tmp", self.cases, self.workspace):
            directory.mkdir(parents=True, exist_ok=True)
        self.env = isolated_env(self.home)
        self.runner = runner
        self.timeout = timeout

    def run(self, *args):
        argv = [self.binary, "--plain", *args]
        return self.runner(argv, dict(self.env), str(self.cases), self.timeout)

    def private_copy(self, source, name):
        target = self.cases / name
        shutil.copyfile(source, target)
        os.chmod(target, 0o600)
        return target


def check(check_id, reasons):
    return {"id": check_id, "status": "hold" if reasons else "pass", "reasons": reasons}


def exit_reasons(code, allowed):
    if code is None:
        return ["timed out"]
    if code == PANIC_EXIT:
        return ["process panicked"]
    if code not in allowed:
        return [f"unexpected exit status {code}"]
    return []


def check_help(session):
    code, stdout, _ = session.run("review", "--help")
    reasons = exit_reasons(code, {0})
    commands = {line.split()[0] for line in stdout.splitlines() if line.strip()}
    for name in REQUIRED_SUBCOMMANDS:
        if name not in commands:
            reasons.append(f"missing feature: review {name}")
    return check("help", reasons)


def parse_object(stdout):
    try:
        value = json.loads(stdout)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def assessment_semantics(report):
    """Return reasons the bundled example assessment is wrong; empty when correct."""
    if report is None:
        return ["output is not a JSON object"]
    invalidation = report.get("invalidation")
    if not isinstance(invalidation, dict):
        invalidation = {}
    inspected = invalidation.get("inspect")
    changes = report.get("manifestChanges")
    def digest(key):
        item = report.get(key)
        if isinstance(item, dict) and item.get("domain") == "kuzushi.input-manifest/1":
            value = item.get("value")
            if isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value):
                return value
        return None
    reviewed, target = digest("reviewedDigest"), digest("targetDigest")
    expected = (
        (report.get("format") == "kuzushi.declared-comparison/1", "wrong format"),
        (report.get("decisionChanged") is False, "decisionChanged is not false"),
        (report.get("checkout") == "unchecked", "checkout was not left unchecked"),
        (invalidation.get("transfersApproval") is False, "approval transfer not refused"),
        (isinstance(inspected, list) and "Q-1" in inspected, "Q-1 not queued for inspection"),
        (isinstance(changes, list) and "src/helper.rs" in changes, "helper change not detected"),
        (reviewed and target and reviewed != target, "manifest digests equal"),
    )
    return [message for ok, message in expected if not ok]


def check_assess_inputs(session, example):
    document = session.private_copy(example, "review-inputs.json")
    before = tree_snapshot(session.cases)
    code, stdout, _ = session.run("review", "assess-inputs", str(document))
    reasons = exit_reasons(code, {0})
    if not reasons:
        reasons += assessment_semantics(parse_object(stdout))
    if tree_snapshot(session.cases) != before:
        reasons.append("supplied input was mutated")
    return check("assess-inputs", reasons)


def invalid_documents(example):
    data = json.loads(Path(example).read_text(encoding="utf-8"))
    data["format"] = "kuzushi.review-inputs/999"
    return {"unsupported-version.json": json.dumps(data), "malformed.json": "{\"format\":"}


def check_invalid_input(session, example):
    reasons = []
    for name, body in invalid_documents(example).items():
        path = session.cases / name
        path.write_text(body, encoding="utf-8")
        before = tree_snapshot(session.cases)
        code, stdout, _ = session.run("review", "assess-inputs", str(path))
        if code not in (1, 2):
            reasons.append(f"{name}: not rejected cleanly")
        if parse_object(stdout) is not None:
            reasons.append(f"{name}: produced an assessment")
        if tree_snapshot(session.cases) != before:
            reasons.append(f"{name}: input was mutated")
    return check("invalid-input", reasons)


def check_empty_workspace(session, check_id, args, allowed):
    before = tree_snapshot(session.workspace)
    code, output, error = session.run("--target", str(session.workspace), "review", *args)
    reasons = exit_reasons(code, allowed)
    if args[0] == "annotations":
        doc = parse_object(output) or {}
        if (doc.get("format") != "kuzushi.annotation-list/1" or doc.get("rows") != []
                or doc.get("truncated") is not False or doc.get("decisionChanged") is not False):
            reasons.append("missing or inconsistent empty annotation list")
    elif "no_recorded_investigation" not in error or output.strip():
        reasons.append("preview did not report absent investigation")
    if tree_snapshot(session.workspace) != before:
        reasons.append("empty workspace was mutated")
    return check(check_id, reasons)


def run_checks(session, example):
    return [
        check_help(session),
        check_assess_inputs(session, example),
        check_invalid_input(session, example),
        check_empty_workspace(
            session, "empty-workspace-preview", ("handoff", "F-0001", "--preview"), {1}
        ),
        check_empty_workspace(session, "empty-workspace-annotations", ("annotations",), {0}),
    ]


def build_report(binary_digest, checks):
    result = "pass" if all(c["status"] == "pass" for c in checks) else "hold"
    return {
        "format": REPORT_FORMAT,
        "binary": {"sha256": binary_digest},
        "platform": {
            "system": platform.system(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "scope": "current host only",
        "osSandbox": "not claimed",
        "releaseApproval": "not claimed",
        "result": result,
        "checks": checks,
    }


def smoke(binary_arg, repo, runner=run_process, timeout=TIMEOUT_SECONDS):
    binary = resolve_binary(binary_arg)
    example = resolve_example(repo)
    digest = sha256_file(binary)
    with tempfile.TemporaryDirectory(prefix="kz-review-smoke-") as scratch:
        os.chmod(scratch, 0o700)
        checks = run_checks(Session(binary, scratch, runner, timeout), example)
    if sha256_file(binary) != digest:
        checks.append(check("binary-stable", ["binary changed during the run"]))
    return build_report(digest, checks)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("kuzushi", help="absolute path to a trusted local kuzushi binary")
    parser.add_argument(
        "--repo",
        default=str(Path(__file__).resolve().parent.parent),
        help="checkout holding docs/examples (read only)",
    )
    parser.add_argument("--timeout", type=int, default=TIMEOUT_SECONDS)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        report = smoke(args.kuzushi, args.repo, timeout=args.timeout)
    except Refusal as refusal:
        print(json.dumps({"format": REPORT_FORMAT, "result": "refused", "reason": str(refusal)}))
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
