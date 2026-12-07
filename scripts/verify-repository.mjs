#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { captureVerificationStep } from "./verification-step.mjs";

const pnpm = process.platform === "win32" ? "pnpm.cmd" : "pnpm";
const cargo = process.platform === "win32" ? "cargo.exe" : "cargo";

const quickPlan = Object.freeze([
  step("private-context", pnpm, ["quality:private-context"]),
  step("secrets", pnpm, ["quality:secrets", "--worktree"]),
  step("tests", pnpm, ["test"]),
  step("format", cargo, ["fmt", "--all", "--", "--check"]),
  step("cargo-check", cargo, ["check", "--workspace", "--all-targets", "--locked"]),
  step("architecture", pnpm, ["quality:architecture"]),
  step("model-safety", pnpm, ["quality:model-safety"]),
  step("docs", pnpm, ["check:docs"]),
  step("crap-risk", pnpm, ["quality:crap-risk"]),
  step("biome", pnpm, ["check"]),
]);

const ciPlan = Object.freeze([
  ...quickPlan,
  step("coverage", pnpm, ["test:coverage"]),
  step("clippy", cargo, [
    "clippy",
    "--workspace",
    "--all-targets",
    "--locked",
    "--",
    "-D",
    "warnings",
  ]),
  step("cargo-deny", cargo, ["deny", "check", "advisories", "licenses", "bans", "sources"]),
  step("rust-tests", cargo, ["test", "--workspace", "--locked"]),
  step("performance", pnpm, ["test:performance"]),
  step("mutations", pnpm, ["test:mutations"]),
  step("rust-build", cargo, ["build", "--workspace", "--locked"]),
  step("build-native", pnpm, ["build:native"]),
  step("pack-contract", pnpm, ["verify:pack"]),
  step("e2e", pnpm, ["test:e2e"]),
]);

// What no local run on one machine can attest, whatever mode it used. The
// receipt carries these so a reader never mistakes a local pass for full
// matrix coverage.
const hostMatrixExceptions = Object.freeze([
  "Node 22 minimum-version compatibility runs in Full CI's verify-pack job.",
  "Linux bubblewrap/AppArmor setup and artifact upload/download run only on GitHub-hosted CI.",
  "Cross-platform compilation (Windows, Linux, the native release matrix) is not exercised by a single-host run.",
]);

export function verificationExceptions(mode, plan = verificationPlan(mode)) {
  const covered = new Set(plan.map(({ name }) => name));
  const omitted = ciPlan.map(({ name }) => name).filter((name) => !covered.has(name));
  if (omitted.length === 0) return [...hostMatrixExceptions];
  return [...hostMatrixExceptions, `Mode ${mode} did not run: ${omitted.join(", ")}.`];
}

export function planDigest(plan) {
  const pairs = plan.map(({ name, command, args }) => [name, [command, ...args].join(" ")]);
  return createHash("sha256").update(JSON.stringify(pairs)).digest("hex");
}

export function verificationPlan(mode) {
  if (mode === "quick") return quickPlan;
  if (mode === "ci") return ciPlan;
  throw new Error("verification mode must be quick or ci");
}

// CI runs some steps in a dedicated job (for example clippy, a superset of
// `cargo check`). A skipped step changes the plan digest, so a receipt from a
// reduced plan never verifies as the full plan.
export function withoutSkippedSteps(plan, skipped) {
  const unknown = skipped.filter((name) => !plan.some((item) => item.name === name));
  if (unknown.length > 0) {
    throw new Error(`cannot skip unknown verification step: ${unknown.join(", ")}`);
  }
  return plan.filter(({ name }) => !skipped.includes(name));
}

export function validatePnpmPlanScripts(plan, packageScripts) {
  const missing = plan
    .filter(isPnpmStep)
    .map(({ args }) => args[0])
    .filter((script) => !Object.hasOwn(packageScripts, script));
  if (missing.length > 0) {
    throw new Error(
      `verification plan references unknown package scripts: ${[...new Set(missing)].join(", ")}`,
    );
  }
}

function step(name, command, args) {
  return Object.freeze({ name, command, args: Object.freeze(args) });
}

function isPnpmStep(item) {
  return path.basename(item.command).replace(/\.cmd$/, "") === "pnpm";
}

function packageScripts() {
  const packageJson = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  return packageJson.scripts ?? {};
}

function validatePlans() {
  const scripts = packageScripts();
  validatePnpmPlanScripts(quickPlan, scripts);
  validatePnpmPlanScripts(ciPlan, scripts);
}

export function parseArguments(args) {
  const parsed = { mode: undefined, summary: false, receipt: null, skip: [] };
  for (let index = 0; index < args.length; index += 1) {
    index = applyArgument(parsed, args, index);
  }
  return { ...parsed, mode: parsed.mode ?? "quick" };
}

function applyArgument(parsed, args, index) {
  const arg = args[index];
  if (arg === "--summary") {
    parsed.summary = true;
    return index;
  }
  if (arg === "--receipt") {
    parsed.receipt = requiredValue(args, index, "--receipt requires a file path");
    return index + 1;
  }
  if (arg === "--skip") {
    parsed.skip.push(requiredValue(args, index, "--skip requires a step name"));
    return index + 1;
  }
  applyPositional(parsed, arg);
  return index;
}

function requiredValue(args, index, message) {
  const value = args[index + 1];
  if (!value) throw new Error(message);
  return value;
}

function applyPositional(parsed, arg) {
  if (arg.startsWith("-")) throw new Error(`unknown verification option: ${arg}`);
  if (parsed.mode) throw new Error(`unexpected verification argument: ${arg}`);
  parsed.mode = arg;
}

// Every fact below is captured from a real command. A fact we cannot read is
// recorded as null so a reader sees "unknown", never a comfortable default.
function captureOutput(command, args) {
  const result = spawnSync(command, args, { encoding: "utf8" });
  if (result.error || result.status !== 0) return null;
  return result.stdout.trim();
}

export function rustcIdentity(versionOutput) {
  if (!versionOutput) return null;
  const lines = versionOutput.split(/\r?\n/);
  const host = lines.find((line) => line.startsWith("host: "))?.slice("host: ".length);
  return host ? `${lines[0]} (host ${host})` : lines[0];
}

export function workingTreeDirty(porcelain) {
  if (porcelain === null) return null;
  return porcelain.length > 0;
}

function repositoryFacts() {
  return {
    commit: captureOutput("git", ["rev-parse", "HEAD"]),
    tree: captureOutput("git", ["rev-parse", "HEAD^{tree}"]),
    dirty: workingTreeDirty(captureOutput("git", ["status", "--porcelain"])),
  };
}

// A run is only attributable to one snapshot if the tree was clean at both ends
// and never moved between them. Anything else — dirty at either end, a commit or
// tree that changed mid-run, or a fact we could not read — means the steps did
// not all see the same content, so the receipt says so instead of picking one
// snapshot to report.
export function foldRunSnapshots(before, after) {
  const dirty = eitherDirty(before.dirty, after.dirty);
  const moved = before.commit !== after.commit || before.tree !== after.tree;
  return {
    commit: after.commit,
    tree: after.tree,
    dirty,
    driftedDuringRun: dirty !== false || moved,
  };
}

function eitherDirty(before, after) {
  if (before === true || after === true) return true;
  if (before === null || after === null) return null;
  return false;
}

function toolchainFacts() {
  return {
    rustc: rustcIdentity(
      captureOutput(process.platform === "win32" ? "rustc.exe" : "rustc", ["-vV"]),
    ),
    node: process.version,
    pnpm: captureOutput(pnpm, ["-v"]),
  };
}

function defaultReceiptPath() {
  const gitDir = captureOutput("git", ["rev-parse", "--absolute-git-dir"]);
  if (!gitDir) {
    throw new Error(
      "cannot locate the git directory for the default receipt path; pass --receipt <path>",
    );
  }
  return path.join(gitDir, "kuzushi-verify-receipt.json");
}

function writeReceipt(file, receipt) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(receipt, null, 2)}\n`);
}

async function runStep(item, summary, logDir) {
  process.stderr.write(`verify: ${item.name} (${[item.command, ...item.args].join(" ")})\n`);
  return captureVerificationStep(item, { cwd: process.cwd(), summary, logDir });
}

function openReceipt(mode, plan) {
  const opened = repositoryFacts();
  return {
    mode,
    startedAt: new Date().toISOString(),
    ...foldRunSnapshots(opened, opened),
    toolchain: toolchainFacts(),
    host: `${process.platform}-${process.arch}`,
    plan: { mode, digest: planDigest(plan) },
    exceptions: verificationExceptions(mode, plan),
    steps: [],
    opened,
  };
}

function closeReceipt(receipt, exitCode) {
  const { opened, ...rest } = receipt;
  return {
    ...rest,
    ...foldRunSnapshots(opened, repositoryFacts()),
    ok: exitCode === 0,
    finishedAt: new Date().toISOString(),
  };
}

async function runPlan(plan, receipt, summary, logDir) {
  for (const item of plan) {
    const result = await runStep(item, summary, logDir);
    receipt.steps.push(result);
    if (result.status !== 0 || result.signal) return result.status ?? 1;
  }
  return 0;
}

async function main() {
  const { mode, summary, receipt: receiptOverride, skip } = parseArguments(process.argv.slice(2));
  validatePlans();
  const plan = withoutSkippedSteps(verificationPlan(mode), skip);
  const receiptPath = receiptOverride ?? defaultReceiptPath();
  const opened = openReceipt(mode, plan);
  const logDir = path.join(path.dirname(receiptPath), "kuzushi-verify-logs", randomUUID());
  const exitCode = await runPlan(plan, opened, summary, logDir);
  const receipt = closeReceipt(opened, exitCode);
  writeReceipt(receiptPath, receipt);
  process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
  process.stderr.write(`verify: receipt written to ${receiptPath}\n`);
  process.exitCode = exitCode;
}

if (process.argv[1]?.endsWith("verify-repository.mjs")) {
  try {
    await main();
  } catch (error) {
    process.stderr.write(`repository verification failed: ${error.message}\n`);
    process.exitCode = 1;
  }
}
