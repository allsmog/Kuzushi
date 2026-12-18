"""Tests for scripts/review-release-smoke.py. Run: python3 -m unittest scripts/test_review_release_smoke.py"""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("review_release_smoke", HERE / "review-release-smoke.py")
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)

HELP = "Commands:\n" + "\n".join(f"  {name}" for name in smoke.REQUIRED_SUBCOMMANDS)
GOOD_ASSESSMENT = {
    "format": "kuzushi.declared-comparison/1",
    "decisionChanged": False,
    "checkout": "unchecked",
    "reviewedDigest": {"domain": "kuzushi.input-manifest/1", "value": "a" * 64},
    "targetDigest": {"domain": "kuzushi.input-manifest/1", "value": "b" * 64},
    "manifestChanges": ["src/helper.rs"],
    "invalidation": {"inspect": ["Q-1"], "transfersApproval": False},
}


class FakeCli:
    """Simulates the CLI; individual behaviors are overridden per test."""

    def __init__(self, **overrides):
        self.help = overrides.get("help", HELP)
        self.assessment = overrides.get("assessment", GOOD_ASSESSMENT)
        self.accept_invalid = overrides.get("accept_invalid", False)
        self.mutate_input = overrides.get("mutate_input", False)
        self.mutate_workspace = overrides.get("mutate_workspace", False)
        self.envs = []

    def __call__(self, argv, env, cwd, timeout):
        self.envs.append(env)
        args = argv[2:]
        if args == ["review", "--help"]:
            return 0, self.help, ""
        if args[:2] == ["review", "assess-inputs"]:
            return self._assess(Path(args[2]))
        if args[0] == "--target":
            return self._workspace(Path(args[1]), args[3])
        return 2, "", "unknown"

    def _assess(self, path):
        text = path.read_text(encoding="utf-8")
        valid = '"kuzushi.review-inputs/1"' in text
        if self.mutate_input:
            path.write_text(text + " ", encoding="utf-8")
        if valid or self.accept_invalid:
            return 0, json.dumps(self.assessment), ""
        return 1, "", "Error: Unsupported input declaration version"

    def _workspace(self, root, verb):
        if self.mutate_workspace:
            (root / ".kuzushi").mkdir(exist_ok=True)
        if verb == "annotations":
            return 0, json.dumps(dict(format="kuzushi.annotation-list/1", decisionChanged=False,
                                      truncated=False, rows=[])), ""
        return 1, "", "Error: no_recorded_investigation"


def make_repo(tmp):
    repo = Path(tmp) / "repo"
    example = repo / smoke.EXAMPLE
    example.parent.mkdir(parents=True)
    example.write_text(json.dumps({"format": "kuzushi.review-inputs/1"}), encoding="utf-8")
    binary = Path(tmp) / ("kuzushi.exe" if os.name == "nt" else "kuzushi")
    binary.write_bytes(b"fake binary")
    os.chmod(binary, 0o700)
    return repo, binary


class SmokeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo, self.binary = make_repo(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def run_smoke(self, cli):
        return smoke.smoke(str(self.binary), self.repo, runner=cli)

    def held(self, report):
        return {c["id"]: c["reasons"] for c in report["checks"] if c["status"] == "hold"}

    def test_conforming_cli_passes_with_redacted_report(self):
        report = self.run_smoke(FakeCli())
        self.assertEqual(report["result"], "pass", self.held(report))
        self.assertEqual(report["binary"], {"sha256": smoke.sha256_file(self.binary)})
        self.assertEqual(report["releaseApproval"], "not claimed")
        self.assertEqual(report["osSandbox"], "not claimed")
        rendered = json.dumps(report)
        self.assertNotIn(self._tmp.name, rendered)
        self.assertNotIn(str(Path.home()), rendered)

    def test_missing_feature_holds(self):
        cli = FakeCli(help=HELP.replace("assess-inputs", ""))
        held = self.held(self.run_smoke(cli))
        self.assertIn("missing feature: review assess-inputs", held["help"])

    def test_approval_transfer_holds(self):
        bad = dict(GOOD_ASSESSMENT, invalidation={"inspect": ["Q-1"], "transfersApproval": True})
        held = self.held(self.run_smoke(FakeCli(assessment=bad)))
        self.assertIn("approval transfer not refused", held["assess-inputs"])

    def test_wrong_key_semantics_hold(self):
        bad = dict(GOOD_ASSESSMENT, decisionChanged=True, checkout="checked")
        bad["invalidation"] = {"inspect": [], "transfersApproval": False}
        reasons = self.held(self.run_smoke(FakeCli(assessment=bad)))["assess-inputs"]
        for expected in ("decisionChanged is not false", "checkout was not left unchecked",
                         "Q-1 not queued for inspection"):
            self.assertIn(expected, reasons)

    def test_bad_digest_and_malformed_arrays_hold(self):
        for changes in (dict(targetDigest=None), dict(manifestChanges="src/helper.rs"),
                        dict(invalidation={"inspect": "Q-10", "transfersApproval": False}),
                        dict(invalidation=42)):
            self.assertTrue(smoke.assessment_semantics(dict(GOOD_ASSESSMENT, **changes)))

    def test_unknown_subcommands_fail_even_with_usage_error(self):
        cli = FakeCli()
        cli._workspace = lambda root, verb: (2, "", "unknown subcommand")
        held = self.held(self.run_smoke(cli))
        for case in ("empty-workspace-annotations", "empty-workspace-preview"):
            self.assertIn(case, held)

    def test_input_mutation_holds(self):
        held = self.held(self.run_smoke(FakeCli(mutate_input=True)))
        self.assertIn("supplied input was mutated", held["assess-inputs"])

    def test_accepting_invalid_input_holds(self):
        held = self.held(self.run_smoke(FakeCli(accept_invalid=True)))
        self.assertTrue(any("not rejected" in r for r in held["invalid-input"]))

    def test_workspace_mutation_holds(self):
        held = self.held(self.run_smoke(FakeCli(mutate_workspace=True)))
        self.assertIn("empty workspace was mutated", held["empty-workspace-preview"])

    def test_panic_and_timeout_hold(self):
        self.assertEqual(smoke.exit_reasons(101, {0}), ["process panicked"])
        self.assertEqual(smoke.exit_reasons(None, {0}), ["timed out"])

    def test_env_is_isolated(self):
        cli = FakeCli()
        os.environ["ANTHROPIC_API_KEY"] = "sentinel"
        try:
            self.run_smoke(cli)
        finally:
            del os.environ["ANTHROPIC_API_KEY"]
        for env in cli.envs:
            self.assertNotIn("ANTHROPIC_API_KEY", env)
            self.assertNotEqual(env["HOME"], str(Path.home()))
            self.assertEqual(env["USERPROFILE"], env["HOME"])
            self.assertFalse(Path(env["HOME"]).exists(), "scratch HOME must be removed")

    def test_source_example_untouched(self):
        example = self.repo / smoke.EXAMPLE
        before = example.read_bytes()
        self.run_smoke(FakeCli(mutate_input=True))
        self.assertEqual(example.read_bytes(), before)

    def test_refuses_missing_or_relative_binary(self):
        with self.assertRaises(smoke.Refusal):
            smoke.smoke(str(self.binary) + ".missing", self.repo, runner=FakeCli())
        with self.assertRaises(smoke.Refusal):
            smoke.smoke("kuzushi", self.repo, runner=FakeCli())

    def test_refuses_missing_example(self):
        (self.repo / smoke.EXAMPLE).unlink()
        with self.assertRaises(smoke.Refusal):
            self.run_smoke(FakeCli())

    def test_main_reports_refusal_without_paths(self):
        missing = str(self.binary) + ".missing"
        self.assertEqual(smoke.main([missing, "--repo", str(self.repo)]), 2)


if __name__ == "__main__":
    sys.exit(unittest.main())
