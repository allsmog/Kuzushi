import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  activeHookCommands,
  readRepositoryInputs,
  validateBiomeVcs,
  validateFormatHookConfig,
  validatePreCommitHook,
} from "./check-format-hook-coverage.mjs";

const repo = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const validHook =
  "pnpm exec biome check --staged --no-errors-on-unmatched --error-on-warnings || exit 1\n";
const validBiomeConfig = { vcs: { enabled: true, clientKind: "git" } };

function cleanGitEnv() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.startsWith("GIT_")) delete env[key];
  }
  env.GIT_AUTHOR_NAME = "Test User";
  env.GIT_AUTHOR_EMAIL = "test@example.com";
  env.GIT_COMMITTER_NAME = "Test User";
  env.GIT_COMMITTER_EMAIL = "test@example.com";
  env.PATH = `${path.join(repo, "node_modules/.bin")}${path.delimiter}${env.PATH ?? ""}`;
  env.pnpm_config_verify_deps_before_run = "false";
  return env;
}

function createTempHookRepo() {
  const dir = mkdtempSync(path.join(os.tmpdir(), "kuzushi-precommit-hook-"));
  const env = cleanGitEnv();
  const git = (...args) => execFileSync("git", args, { cwd: dir, env, encoding: "utf8" });

  git("init", "-q");
  mkdirSync(path.join(dir, ".husky"), { recursive: true });
  copyFileSync(path.join(repo, ".husky/pre-commit"), path.join(dir, ".husky/pre-commit"));
  copyFileSync(path.join(repo, "biome.json"), path.join(dir, "biome.json"));
  writeFileSync(path.join(dir, "package.json"), '{"name":"hook-smoke","private":true}\n');
  git("add", "biome.json", "package.json", ".husky/pre-commit");
  git("commit", "-q", "-m", "chore: init fixture repo");

  const runHook = () =>
    spawnSync("sh", [path.join(dir, ".husky/pre-commit")], {
      cwd: dir,
      env,
      encoding: "utf8",
    });

  return {
    dir,
    git,
    runHook,
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

test("activeHookCommands strips comments and joins line continuations", () => {
  const hook = [
    "# comment about lint-staged",
    "pnpm exec biome check \\",
    "  --staged --no-errors-on-unmatched # inline comment",
    "",
  ].join("\n");
  assert.deepEqual(activeHookCommands(hook), [
    "pnpm exec biome check --staged --no-errors-on-unmatched",
  ]);
});

test("committed repository pre-commit hook and Biome VCS config satisfy the gate", () => {
  const failures = validateFormatHookConfig(readRepositoryInputs(repo));
  assert.deepEqual(failures, []);
});

test("gate catches missing --staged flag in pre-commit hook", () => {
  const failures = validateFormatHookConfig({
    hookContent: "pnpm exec biome check --no-errors-on-unmatched .\n",
    biomeConfig: validBiomeConfig,
    hasLintStagedConfig: false,
  });
  assert.equal(
    failures.some((message) => message.includes("--staged")),
    true,
  );
});

test("gate catches missing --no-errors-on-unmatched flag in pre-commit hook", () => {
  const failures = validateFormatHookConfig({
    hookContent: "pnpm exec biome check --staged\n",
    biomeConfig: validBiomeConfig,
    hasLintStagedConfig: false,
  });
  assert.equal(
    failures.some((message) => message.includes("--no-errors-on-unmatched")),
    true,
  );
});

test("gate catches disabled or non-git vcs in biome.json", () => {
  const disabled = validateBiomeVcs({ vcs: { enabled: false, clientKind: "git" } });
  assert.equal(
    disabled.some((message) => message.includes("vcs.enabled = true")),
    true,
  );

  const missingVcs = validateBiomeVcs({});
  assert.equal(missingVcs.length, 2);

  const wrongClient = validateBiomeVcs({ vcs: { enabled: true, clientKind: "jj" } });
  assert.equal(
    wrongClient.some((message) => message.includes('vcs.clientKind = "git"')),
    true,
  );
});

test("gate rejects lint-staged invocation and dead .lintstagedrc.json config", () => {
  const withLintStaged = validateFormatHookConfig({
    hookContent: "pnpm lint-staged\n",
    biomeConfig: validBiomeConfig,
    hasLintStagedConfig: true,
  });
  assert.equal(
    withLintStaged.some((message) => message.includes("must not invoke lint-staged")),
    true,
  );
  assert.equal(
    withLintStaged.some((message) => message.includes(".lintstagedrc.json must not exist")),
    true,
  );
});

test("gate rejects missing pre-commit hook or commented-out biome check", () => {
  assert.equal(
    validatePreCommitHook(null).some((message) => message.includes("missing")),
    true,
  );
  assert.equal(
    validatePreCommitHook("# pnpm exec biome check --staged --no-errors-on-unmatched\n").some(
      (message) => message.includes('must invoke "biome check"'),
    ),
    true,
  );
  assert.deepEqual(validatePreCommitHook(validHook), []);
});

test("pre-commit hook exits 0 for a clean staged .mjs file", () => {
  const fixture = createTempHookRepo();
  try {
    mkdirSync(path.join(fixture.dir, "scripts"), { recursive: true });
    writeFileSync(path.join(fixture.dir, "scripts/clean.mjs"), "export const ok = 1;\n");
    fixture.git("add", "scripts/clean.mjs");

    const result = fixture.runHook();
    assert.equal(result.status, 0, result.stderr);
  } finally {
    fixture.cleanup();
  }
});

test("pre-commit hook exits non-zero with pnpm fix hint for an unformatted staged .mjs file", () => {
  const fixture = createTempHookRepo();
  try {
    const dirtyContent = "export const   bad=1\n";
    mkdirSync(path.join(fixture.dir, "scripts"), { recursive: true });
    const filePath = path.join(fixture.dir, "scripts/dirty.mjs");
    writeFileSync(filePath, dirtyContent);
    fixture.git("add", "scripts/dirty.mjs");

    const result = fixture.runHook();
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /pnpm fix/);
    assert.equal(readFileSync(filePath, "utf8"), dirtyContent);
  } finally {
    fixture.cleanup();
  }
});

test("pre-commit hook ignores unformatted unstaged .mjs when only a .rs file is staged", () => {
  const fixture = createTempHookRepo();
  try {
    mkdirSync(path.join(fixture.dir, "scripts"), { recursive: true });
    writeFileSync(path.join(fixture.dir, "scripts/unstaged-dirty.mjs"), "export const   bad=1\n");

    mkdirSync(path.join(fixture.dir, "crates/demo/src"), { recursive: true });
    writeFileSync(path.join(fixture.dir, "crates/demo/src/lib.rs"), "pub fn ok() -> i32 { 1 }\n");
    fixture.git("add", "crates/demo/src/lib.rs");

    const result = fixture.runHook();
    assert.equal(result.status, 0, result.stderr);
  } finally {
    fixture.cleanup();
  }
});

test("pre-commit hook is safe with partially staged files and never modifies the worktree", () => {
  const fixture = createTempHookRepo();
  try {
    mkdirSync(path.join(fixture.dir, "scripts"), { recursive: true });
    const filePath = path.join(fixture.dir, "scripts/partial.mjs");
    writeFileSync(filePath, "export const a = 1;\nexport const b = 2;\n");
    fixture.git("add", "scripts/partial.mjs");
    fixture.git("commit", "-q", "-m", "chore: add partial fixture");

    // Stage a clean hunk, then leave an unstaged dirty edit in the worktree (git add -p state).
    const stagedClean = "export const a = 10;\nexport const b = 2;\n";
    const worktreeDirty = "export const a = 10;\nexport const   b=20\n";
    writeFileSync(filePath, stagedClean);
    fixture.git("add", "scripts/partial.mjs");
    writeFileSync(filePath, worktreeDirty);

    const statusBefore = fixture.git("status", "--short");
    assert.match(statusBefore, /^MM scripts\/partial\.mjs/m);

    const result = fixture.runHook();
    // Biome checks the staged path on disk without --write, so the worktree and index remain intact.
    assert.equal(readFileSync(filePath, "utf8"), worktreeDirty);
    assert.equal(fixture.git("show", ":scripts/partial.mjs"), stagedClean);
    assert.equal(fixture.git("status", "--short"), statusBefore);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /pnpm fix/);
  } finally {
    fixture.cleanup();
  }
});
