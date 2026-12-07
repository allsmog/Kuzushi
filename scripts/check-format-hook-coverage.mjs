#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const BIOME_CHECK_RE = /\bbiome\s+check\b/;
const STAGED_FLAG_RE = /(?:^|\s)--staged(?=$|[\s;&|])/;
const NO_UNMATCHED_FLAG_RE = /(?:^|\s)--no-errors-on-unmatched(?=$|[\s;&|])/;
const LINT_STAGED_RE = /\blint-staged\b/;

export function activeHookCommands(hookContent) {
  return hookContent
    .replace(/\s*\\\r?\n\s*/g, " ")
    .split(/\r?\n/)
    .map((line) => line.replace(/(^|\s)#.*$/, "").trim())
    .filter(Boolean);
}

export function validatePreCommitHook(hookContent) {
  if (typeof hookContent !== "string") {
    return [".husky/pre-commit is missing or unreadable"];
  }
  const commands = activeHookCommands(hookContent);
  const failures = [];
  if (commands.some((line) => LINT_STAGED_RE.test(line))) {
    failures.push(".husky/pre-commit must not invoke lint-staged");
  }
  const biomeLine = commands.find((line) => BIOME_CHECK_RE.test(line));
  if (!biomeLine) {
    failures.push('.husky/pre-commit must invoke "biome check"');
    return failures;
  }
  failures.push(...validateBiomeFlags(biomeLine));
  return failures;
}

function validateBiomeFlags(biomeLine) {
  const failures = [];
  if (!STAGED_FLAG_RE.test(biomeLine)) {
    failures.push(".husky/pre-commit biome check command must pass --staged");
  }
  if (!NO_UNMATCHED_FLAG_RE.test(biomeLine)) {
    failures.push(".husky/pre-commit biome check command must pass --no-errors-on-unmatched");
  }
  return failures;
}

export function validateBiomeVcs(biomeConfig) {
  const vcs = biomeConfig?.vcs;
  const failures = [];
  if (vcs?.enabled !== true) {
    failures.push("biome.json must set vcs.enabled = true (required for biome check --staged)");
  }
  if (vcs?.clientKind !== "git") {
    failures.push('biome.json must set vcs.clientKind = "git" (required for biome check --staged)');
  }
  return failures;
}

export function validateFormatHookConfig({ hookContent, biomeConfig, hasLintStagedConfig }) {
  const failures = [...validatePreCommitHook(hookContent), ...validateBiomeVcs(biomeConfig)];
  if (hasLintStagedConfig) {
    failures.push(".lintstagedrc.json must not exist (pre-commit uses biome check --staged)");
  }
  return failures;
}

export function readRepositoryInputs(root) {
  const hookPath = path.join(root, ".husky/pre-commit");
  const hookContent = existsSync(hookPath) ? readFileSync(hookPath, "utf8") : null;
  const biomePath = path.join(root, "biome.json");
  const biomeConfig = existsSync(biomePath) ? JSON.parse(readFileSync(biomePath, "utf8")) : null;
  const hasLintStagedConfig = existsSync(path.join(root, ".lintstagedrc.json"));
  return { hookContent, biomeConfig, hasLintStagedConfig };
}

function repoRoot() {
  return execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).trim();
}

function reportFailures(failures) {
  console.error("Pre-commit format hook check failed:");
  for (const failure of failures) {
    console.error(`- ${failure}`);
  }
}

function main() {
  const failures = validateFormatHookConfig(readRepositoryInputs(repoRoot()));
  if (failures.length > 0) {
    reportFailures(failures);
    process.exit(1);
  }
  console.log(
    "format hook coverage check passed (.husky/pre-commit uses biome check --staged with git VCS enabled)",
  );
}

const invokedDirectly = process.argv[1]
  ? fileURLToPath(import.meta.url) === path.resolve(process.argv[1])
  : false;
if (invokedDirectly) main();
