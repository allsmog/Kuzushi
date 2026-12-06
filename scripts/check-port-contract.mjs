#!/usr/bin/env node
// Port contract: Kuzushi ports ideas from OpenAI Codex without vendoring it.
// This gate checks the surfaces that keep the port honest:
//   1. the Apache-2.0 attribution documents stay present and truthful,
//   2. no wholesale Codex subtree is ever committed, and
//   3. a few cross-language artifact-spec spot checks on Rust sources.
//
// Everything asserted here is committed repository content. The upstream-codex
// diffing remote is contributor environment, so `pnpm setup` provisions it via
// scripts/ensure-upstream-remote.mjs instead of a gate demanding it. CI
// workflow policy is asserted on parsed YAML in workflow-semantics.test.mjs.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";

const repo = process.cwd();

const requiredDocs = [
  {
    file: "UPSTREAM_CODEX.md",
    needles: [
      "https://github.com/openai/codex",
      "upstream-codex",
      "Kuzushi ships as Kuzushi",
      "LICENSES/Apache-2.0.txt",
      "NOTICE",
    ],
  },
  {
    file: "NOTICE",
    needles: ["OpenAI Codex", "https://github.com/openai/codex", "LICENSES/Apache-2.0.txt"],
  },
  {
    file: "LICENSES/Apache-2.0.txt",
    needles: ["Apache License", "Version 2.0, January 2004"],
  },
];

// Cross-language spot checks: these Rust sources must keep flowing through the
// shared artifact-spec helpers instead of re-deriving artifact paths locally.
const rustArtifactSpecChecks = [
  {
    file: "crates/kuzushi-core/src/modules/sast_run/all.rs",
    needles: [
      "SAST_SCAN_INPUT_FILE",
      "SAST_TRIAGE_JSONL_FILE",
      "SAST_VERIFY_JSONL_FILE",
      "scan_input: PathBuf",
      "run_dir(workspace.root(), run_id)",
      "dir.join(SAST_SCAN_INPUT_FILE)",
      "dir.join(SAST_TRIAGE_JSONL_FILE)",
      "dir.join(SAST_VERIFY_JSONL_FILE)",
    ],
  },
  {
    file: "crates/kuzushi-core/src/modules/sast_run/findings_for_sast_runs.rs",
    needles: ["write_sast_scan_input", "artifacts.scan_input"],
  },
  {
    file: "crates/kuzushi-core/src/modules/application/sast_scan/run_sast_scan.rs",
    needles: ['"input": artifacts.scan_input.display().to_string()'],
  },
  {
    file: "crates/kuzushi-core/src/modules/tests.rs",
    needles: ["/data/artifacts/input", "scan_input_path.ends_with(SAST_SCAN_INPUT_FILE)"],
  },
  {
    file: "crates/kuzushi-tui/src/ui_view_models/run_trace.rs",
    needles: [
      'canonical_run_artifact_spec("run.json")',
      "run_metadata_artifact_leaf()",
      'canonical_run_artifact_spec("items.jsonl")',
      "run_items_artifact_leaf()",
      "RUN_TRIAGE_FILE",
      "RUN_VERIFY_FILE",
      'run_artifact_detail(app, run_id, "lifecycle", run_items_artifact_leaf())',
      'run_artifact_detail(app, run_id, "triage", RUN_TRIAGE_FILE)',
      'run_artifact_detail(app, run_id, "verify", RUN_VERIFY_FILE)',
    ],
  },
  {
    file: "crates/kuzushi-core/src/run_artifacts/run_events.rs",
    needles: ['canonical_run_artifact_spec("events.jsonl")', "run_events_spec().leaf"],
  },
  {
    file: "crates/kuzushi-core/src/run_artifacts/llm_audit.rs",
    needles: ["read_run_items(", "load_run_lifecycle_audit"],
  },
  {
    file: "crates/kuzushi-core/src/run_artifacts/artifact_manifest.rs",
    needles: ['canonical_run_artifact_spec("artifacts.json")', "manifest_artifact_spec().leaf"],
  },
];

const failures = [
  ...requiredDocs.flatMap(checkFileNeedles),
  ...rustArtifactSpecChecks.flatMap(checkFileNeedles),
  ...checkNoWholesaleCodexSubtree(),
];

if (failures.length > 0) {
  console.error("Kuzushi port contract check failed:");
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

console.log("port contract check passed");

function checkFileNeedles({ file, needles }) {
  return checkNeedles(file, needles);
}

function checkNeedles(file, needles) {
  const source = readFileSync(path.join(repo, file), "utf8");
  return needles
    .filter((needle) => !source.includes(needle))
    .map((needle) => `${file} does not mention ${needle}`);
}

function checkNoWholesaleCodexSubtree() {
  const forbiddenRoots = [
    "codex",
    "openai-codex",
    "upstream-codex",
    "vendor/codex",
    "vendor/openai-codex",
    "third_party/codex",
    "third_party/openai-codex",
    "reference/codex",
    "reference/openai-codex",
  ];
  return repoFiles()
    .filter((file) => forbiddenRoots.some((root) => file === root || file.startsWith(`${root}/`)))
    .map(
      (file) =>
        `${file} looks like a wholesale Codex subtree; port small substrate changes instead`,
    );
}

function repoFiles() {
  return [
    ...new Set([
      ...gitLines(["ls-files"]),
      ...gitLines(["ls-files", "--others", "--exclude-standard"]),
    ]),
  ]
    .map((file) => file.replaceAll("\\", "/"))
    .filter((file) => !ignoredRepoFile(file))
    .sort();
}

function ignoredRepoFile(file) {
  return (
    file.startsWith("node_modules/") ||
    file.startsWith("target/") ||
    file.startsWith("dist/") ||
    file.startsWith("coverage/")
  );
}

function gitLines(args) {
  return execFileSync("git", args, { cwd: repo, encoding: "utf8" })
    .split(/\r?\n/)
    .map((file) => file.trim())
    .filter(Boolean);
}
