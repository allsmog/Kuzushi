import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";
import { parseBootstrapBaseline, selectQualityBase } from "./quality-interval.mjs";

const workflow = (name) =>
  parse(readFileSync(new URL(`../.github/workflows/${name}.yml`, import.meta.url), "utf8"));

function requirePromotionGate(document) {
  const promote = document.jobs["promote-latest"];
  assert.ok(promote.needs.includes("published-release-smoke"));
  assert.ok(!promote.if, "promotion must use the default success-only dependency gate");
  assert.ok(
    promote.steps.some(
      (step) => step.run === "node scripts/publish-platform-packages.mjs --promote",
    ),
  );
  assert.equal(
    document.jobs["published-release-smoke"].with.version,
    "v${{ needs.preflight.outputs.version }}",
  );
  assert.ok(document.jobs["github-release"].needs.includes("promote-latest"));
  assert.ok(!document.jobs["github-release"].if);
}

test("public-install smoke must succeed before latest promotion", () => {
  const release = workflow("release");
  requirePromotionGate(release);
  const removed = structuredClone(release);
  removed.jobs["promote-latest"].needs = ["preflight"];
  assert.throws(() => requirePromotionGate(removed));
  const bypass = structuredClone(release);
  bypass.jobs["promote-latest"].if = "always()";
  assert.throws(() => requirePromotionGate(bypass));
  const comment = structuredClone(release);
  comment.jobs["promote-latest"].steps = [
    { run: "echo skipped # node scripts/publish-platform-packages.mjs --promote" },
  ];
  assert.throws(() => requirePromotionGate(comment));
});

test("every ready PR update has Rust tests and platform runtime jobs", () => {
  const ci = workflow("ci");
  requireAllPullRequestBranches(ci);
  assert.ok(ci.on.pull_request.types.includes("synchronize"));
  assert.ok(ci.on.pull_request.types.includes("edited"));
  assert.ok(Object.hasOwn(ci.on, "merge_group"));
  assert.equal(
    ci.jobs["rust-tests"].if,
    "${{ github.event_name != 'pull_request' || github.event.pull_request.draft == false }}",
  );
  assert.ok(
    ci.jobs["rust-tests"].steps.some((step) => step.run === "cargo test --workspace --locked"),
  );
  assert.deepEqual(ci.jobs["platform-runtime"].strategy.matrix.os, [
    "macos-latest",
    "windows-latest",
  ]);
});

function requireAllPullRequestBranches(document) {
  assert.equal(document.on.pull_request.branches, undefined);
  assert.equal(document.on.pull_request["branches-ignore"], undefined);
}

/// Every job that restores the Rust toolchain has to reserve disk first.
/// `quality-gauntlet` was the one that did not, and the runner's own worker
/// process died with `No space left on device` inside `moonrepo/setup-rust`
/// before a single repository step ran, so the job failed with no log to read.
/// Asserting this per job rather than for `rust-tests` alone is what stops the
/// next job that restores the toolchain from reopening the same hole.
function targetsHostedLinux(job) {
  if (JSON.stringify(job["runs-on"] ?? "").includes("ubuntu")) return true;
  return (job.strategy?.matrix?.os ?? []).some((os) => os.includes("ubuntu"));
}

/// The reservation is a Linux-hosted cleanup, so a job that only ever runs on
/// macOS or Windows runners is out of scope rather than non-compliant.
function hostedLinuxRustJobs(document) {
  return Object.entries(document.jobs).filter(
    ([, job]) =>
      targetsHostedLinux(job) &&
      job.steps?.some((step) => step.uses?.startsWith("moonrepo/setup-rust@")),
  );
}

function requireHostedRustDiskPreparation(document) {
  const jobs = hostedLinuxRustJobs(document);
  assert.ok(jobs.length > 0, "no job restores the Rust toolchain");
  for (const [name, job] of jobs) {
    const steps = job.steps;
    const cleanup = steps.find((step) => step.name?.startsWith("Reserve disk"));
    assert.equal(
      cleanup?.if,
      "${{ runner.os == 'Linux' && runner.environment == 'github-hosted' }}",
      `${name} must reserve disk only on hosted Linux runners`,
    );
    const restore = steps.findIndex((step) => step.uses?.startsWith("moonrepo/setup-rust@"));
    assert.ok(
      restore >= 0 && steps.indexOf(cleanup) < restore,
      `${name} must reserve disk before restoring the Rust toolchain`,
    );
  }
}

test("Rust disk preparation excludes owner machines and precedes cache restoration", () => {
  const ci = workflow("ci");
  requireHostedRustDiskPreparation(ci);
  assert.deepEqual(
    hostedLinuxRustJobs(ci).map(([name]) => name),
    ["quality-gauntlet", "rust-tests"],
  );
  for (const [name] of hostedLinuxRustJobs(ci)) {
    const ownerMachine = structuredClone(ci);
    const cleanup = ownerMachine.jobs[name].steps.find((step) =>
      step.name?.startsWith("Reserve disk"),
    );
    cleanup.if = cleanup.if.replace(" && runner.environment == 'github-hosted'", "");
    assert.throws(() => requireHostedRustDiskPreparation(ownerMachine));
    const late = structuredClone(ci);
    const steps = late.jobs[name].steps;
    const index = steps.findIndex((step) => step.name?.startsWith("Reserve disk"));
    steps.push(...steps.splice(index, 1));
    assert.throws(() => requireHostedRustDiskPreparation(late));
    const missing = structuredClone(ci);
    missing.jobs[name].steps = missing.jobs[name].steps.filter(
      (step) => !step.name?.startsWith("Reserve disk"),
    );
    assert.throws(() => requireHostedRustDiskPreparation(missing));
  }
});

function requirePlatformSelection(document) {
  const quality = document.jobs["quality-gauntlet"];
  assert.equal(
    quality.if,
    "${{ github.event_name != 'pull_request' || github.event.pull_request.draft == false }}",
  );
  const selector = quality.steps.find((step) => step.id === "platform");
  assert.equal(selector?.run, "node scripts/select-platform-runtime.mjs");
  assert.equal(selector.if, undefined);
  assert.equal(
    selector.env.PLATFORM_DIFF_BASE,
    "${{ inputs.quality_base_ref || github.event.pull_request.base.sha || github.event.merge_group.base_sha || '' }}",
  );
  const runtime = document.jobs["platform-runtime"];
  assert.equal(
    runtime.if,
    "${{ (github.event_name != 'pull_request' || github.event.pull_request.draft == false) && needs.quality-gauntlet.outputs.platform-runtime == 'true' }}",
  );
  assert.equal(runtime.defaults.run.shell, "bash", "each command must fail its step on every OS");
  for (const suite of ["runtime", "mcp", "sandbox", "core", "terminal", "launcher"]) {
    assert.equal(quality.outputs[`platform-${suite}`], `\${{ steps.platform.outputs.${suite} }}`);
  }
  for (const suite of ["mcp", "sandbox", "core", "terminal", "launcher"]) {
    assert.ok(
      runtime.steps.some(
        (step) =>
          step.run &&
          step.if === `\${{ needs.quality-gauntlet.outputs.platform-${suite} == 'true' }}`,
      ),
    );
  }
}

test("platform selection remains wired through job outputs and fail-fast runtime steps", () => {
  const ci = workflow("ci");
  requirePlatformSelection(ci);
  const disabled = structuredClone(ci);
  disabled.jobs["quality-gauntlet"].steps.find((step) => step.id === "platform").if = false;
  assert.throws(() => requirePlatformSelection(disabled));
  const disconnected = structuredClone(ci);
  delete disconnected.jobs["quality-gauntlet"].outputs["platform-core"];
  assert.throws(() => requirePlatformSelection(disconnected));
  const maskedFailure = structuredClone(ci);
  maskedFailure.jobs["platform-runtime"].defaults.run.shell = "pwsh";
  assert.throws(() => requirePlatformSelection(maskedFailure));
});

test("stacked pull requests cannot be excluded from the CI trigger", () => {
  const ci = workflow("ci");
  requireAllPullRequestBranches(ci);
  const mainOnly = structuredClone(ci);
  mainOnly.on.pull_request.branches = ["main"];
  assert.throws(() => requireAllPullRequestBranches(mainOnly));
  const ignoredStack = structuredClone(ci);
  ignoredStack.on.pull_request["branches-ignore"] = ["codex/**"];
  assert.throws(() => requireAllPullRequestBranches(ignoredStack));
});

test("a declared baseline bootstraps a branch with no successful full run", () => {
  const bootstrap = "4".repeat(40),
    success = "5".repeat(40);
  const runs = [
    {
      id: 7,
      created_at: "2026-02-01",
      head_sha: success,
      conclusion: "success",
      head_branch: "main",
    },
  ];
  // A successful ancestral run always outranks the declared baseline.
  assert.deepEqual(
    selectQualityBase(runs, 8, "main", () => true, bootstrap),
    {
      base: success,
      sourceRunId: 7,
      source: "run",
    },
  );
  // With none - every Full CI run on this branch so far failed, and the
  // schedule trigger carries no quality_base_ref input - the declared
  // baseline is the explicit initial base, disclosed as such.
  assert.deepEqual(
    selectQualityBase([], 8, "main", () => true, bootstrap),
    {
      base: bootstrap,
      sourceRunId: null,
      source: "bootstrap",
    },
  );
  assert.deepEqual(
    selectQualityBase(runs, 8, "main", () => false, bootstrap),
    {
      base: bootstrap,
      sourceRunId: null,
      source: "bootstrap",
    },
  );
  assert.throws(() => selectQualityBase([], 8, "main", () => true, null), /explicitly/);
});

test("the declared Full CI baseline is exactly one full commit SHA", () => {
  const declared = readFileSync(new URL("../.github/quality-baseline", import.meta.url), "utf8");
  assert.match(parseBootstrapBaseline(declared), /^[a-f0-9]{40}$/);
  assert.equal(parseBootstrapBaseline(`# comment\n\n${"a".repeat(40)}\n`), "a".repeat(40));
  for (const invalid of ["", "# only a comment\n", "HEAD^\n", "a".repeat(39), "A".repeat(40)])
    assert.throws(() => parseBootstrapBaseline(invalid), /commit SHA/);
  assert.throws(
    () => parseBootstrapBaseline(`${"a".repeat(40)}\n${"b".repeat(40)}\n`),
    /exactly one/,
  );
});

test("quality interval selects the latest successful ancestral run, never HEAD parent", () => {
  const first = "1".repeat(40),
    failed = "2".repeat(40),
    unrelated = "3".repeat(40);
  const runs = [
    {
      id: 1,
      created_at: "2026-01-01",
      head_sha: first,
      conclusion: "success",
      head_branch: "main",
    },
    {
      id: 2,
      created_at: "2026-01-02",
      head_sha: failed,
      conclusion: "failure",
      head_branch: "main",
    },
    {
      id: 3,
      created_at: "2026-01-03",
      head_sha: unrelated,
      conclusion: "success",
      head_branch: "main",
    },
  ];
  assert.equal(selectQualityBase(runs, 4, "main", (sha) => sha !== unrelated).base, first);
  assert.throws(() => selectQualityBase([], 4, "main", () => true), /explicitly/);
  assert.throws(() => selectQualityBase(runs, 1, "other", () => true), /baseline/);
  const full = workflow("ci-full");
  for (const name of ["coverage", "mutation"]) {
    const job = full.jobs[name];
    assert.ok(job, `missing quality job: ${name}`);
    assert.ok(
      job.steps.some(
        (step) =>
          step.env?.KUZUSHI_QUALITY_BASE_REF ===
          "${{ needs.quality-gauntlet.outputs.quality-base }}",
      ),
    );
  }
});

function requireArtifactVerification(document, jobName) {
  const job = document.jobs[jobName];
  assert.ok(job && job.if !== false && job.if !== "false");
  const steps = job.steps.filter((step) => typeof step.run === "string" && step.if === undefined);
  assert.ok(
    steps.some((step) =>
      step.run
        .split("\n")
        .some((line) => /^node scripts\/verify-release-artifacts\.mjs(?:\s|$)/.test(line.trim())),
    ),
  );
}

test("artifact verification must be executable, not commented out or disabled", () => {
  const release = workflow("release");
  for (const name of ["publish-npm", "github-release"]) {
    requireArtifactVerification(release, name);
    const disabled = structuredClone(release);
    const step = disabled.jobs[name].steps.find((step) =>
      step.run?.includes("node scripts/verify-release-artifacts.mjs"),
    );
    step.if = false;
    assert.throws(() => requireArtifactVerification(disabled, name));
    delete step.if;
    step.run = `# ${step.run}`;
    assert.throws(() => requireArtifactVerification(disabled, name));
  }
});

test("real scanner smoke runs on the same host architecture as its native artifact", () => {
  const full = workflow("ci-full");
  assert.equal(full.jobs["real-semgrep"]["runs-on"], full.jobs["rust-cli"]["runs-on"]);
  assert.deepEqual(full.jobs["real-semgrep"].needs, "rust-cli");
});

// GitHub's artifact round trip drops the executable bit, so every Full CI job
// that downloads the native CLI has to restore it before handing control to a
// harness that runs the binary. An invocation line is one whose first word is
// `pnpm`, `node`, or `bash`: those hand off to a harness, where a bare
// assignment or export does not.
function nativeArtifactJobs(document) {
  return Object.entries(document.jobs).filter(([, job]) =>
    (job.steps ?? []).some(
      (step) => step.uses?.includes("actions/download-artifact") && step.with?.path === "native/",
    ),
  );
}

function commandLinesAfterDownload(job) {
  const steps = job.steps ?? [];
  const download = steps.findIndex((step) => step.uses?.includes("actions/download-artifact"));
  return steps
    .slice(download + 1)
    .flatMap((step) => (step.run ? step.run.split("\n") : []))
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function requireExecutableBitRestored(job, name) {
  const lines = commandLinesAfterDownload(job);
  const restored = lines.findIndex((line) => /\bchmod\b[^|;&]*\+x/.test(line));
  const invoked = lines.findIndex((line) =>
    ["pnpm", "node", "bash"].includes(line.split(/\s+/)[0]),
  );
  assert.notEqual(restored, -1, `${name} must restore the native artifact's executable bit`);
  assert.ok(
    invoked === -1 || restored < invoked,
    `${name} runs "${lines[invoked]}" before restoring the native artifact's executable bit`,
  );
}

test("every native-artifact job restores the executable bit before running the CLI", () => {
  const full = workflow("ci-full");
  const consumers = nativeArtifactJobs(full);
  assert.ok(consumers.length >= 3, "Full CI must still consume the native artifact");
  for (const [name, job] of consumers) {
    requireExecutableBitRestored(job, name);
    const stripped = structuredClone(job);
    stripped.steps = stripped.steps
      .filter((step) => !/\bchmod\b[^|;&]*\+x/.test(step.run ?? ""))
      .map((step) =>
        step.run
          ? {
              ...step,
              run: step.run
                .split("\n")
                .filter((line) => !/\bchmod\b[^|;&]*\+x/.test(line))
                .join("\n"),
            }
          : step,
      );
    assert.throws(() => requireExecutableBitRestored(stripped, name));
  }
});

// GitHub skips a run only when EVERY changed file matches `paths-ignore`, so
// quick CI may skip a prose-only pull request but never one that touches
// executable, packaging, or workflow content. A `paths:` allow-list would
// invert the default from run to skip and is refused outright.
const quickCiUnskippablePaths = [
  ".github/**",
  "scripts/**",
  "crates/**",
  "Cargo.lock",
  "pnpm-lock.yaml",
  "package.json",
];

function requireQuickCiPathFilter(document) {
  const pullRequest = document.on.pull_request;
  assert.equal(pullRequest.paths, undefined, "quick CI must not use a paths allow-list");
  const ignored = pullRequest["paths-ignore"] ?? [];
  for (const path of quickCiUnskippablePaths) {
    assert.ok(!ignored.includes(path), `quick CI must not ignore ${path}`);
  }
}

test("quick CI path filter never skips executable or workflow changes", () => {
  const ci = workflow("ci");
  requireQuickCiPathFilter(ci);
  const allowList = structuredClone(ci);
  allowList.on.pull_request.paths = ["crates/**"];
  assert.throws(() => requireQuickCiPathFilter(allowList));
  const skipsScripts = structuredClone(ci);
  skipsScripts.on.pull_request["paths-ignore"].push("scripts/**");
  assert.throws(() => requireQuickCiPathFilter(skipsScripts));
});

function requireQuickAndFullCiSplit(quick, full) {
  assert.equal(quick.on.schedule, undefined, "quick CI must not run on a schedule");
  assert.equal(full.on.pull_request, undefined, "full CI must not run per pull request");
  assert.equal(full.on.push, undefined, "full CI must not run per push");
  const fullOnlyJobs = Object.keys(full.jobs).filter((job) => job !== "quality-gauntlet");
  for (const job of fullOnlyJobs) {
    assert.ok(!Object.hasOwn(quick.jobs, job), `quick CI must not run full-CI job ${job}`);
  }
}

test("heavy jobs stay in full CI and never run per pull request", () => {
  const ci = workflow("ci");
  const full = workflow("ci-full");
  requireQuickAndFullCiSplit(ci, full);
  const scheduledQuick = structuredClone(ci);
  scheduledQuick.on.schedule = [{ cron: "0 0 * * *" }];
  assert.throws(() => requireQuickAndFullCiSplit(scheduledQuick, full));
  const heavyQuick = structuredClone(ci);
  heavyQuick.jobs.coverage = full.jobs.coverage;
  assert.throws(() => requireQuickAndFullCiSplit(heavyQuick, full));
  const pullRequestFull = structuredClone(full);
  pullRequestFull.on.pull_request = {};
  assert.throws(() => requireQuickAndFullCiSplit(ci, pullRequestFull));
});

function rustSetupSteps(document) {
  return Object.values(document.jobs ?? {}).flatMap((job) =>
    (job.steps ?? []).filter((step) => step.uses?.startsWith("moonrepo/setup-rust@")),
  );
}

/// rust-toolchain.toml is the single Rust version source; a workflow that
/// pins its own toolchain silently drifts from local builds and the MSRV.
function requireWorkspaceRustToolchain(document) {
  assert.equal(document.env?.RUST_VERSION, undefined, "RUST_VERSION duplicates the toolchain");
  for (const step of rustSetupSteps(document)) {
    assert.equal(step.with?.["inherit-toolchain"], true, "setup-rust must inherit the toolchain");
    assert.equal(step.with?.toolchain, undefined, "setup-rust must not pin a toolchain inline");
  }
}

test("every Rust toolchain install inherits rust-toolchain.toml", () => {
  for (const name of ["ci", "ci-full", "release-candidate"]) {
    const document = workflow(name);
    assert.ok(rustSetupSteps(document).length > 0, `${name} installs Rust`);
    requireWorkspaceRustToolchain(document);
  }
  const pinned = structuredClone(workflow("ci"));
  rustSetupSteps(pinned)[0].with.toolchain = "1.90.0";
  assert.throws(() => requireWorkspaceRustToolchain(pinned));
  const duplicated = structuredClone(workflow("ci"));
  duplicated.env = { RUST_VERSION: "1.90.0" };
  assert.throws(() => requireWorkspaceRustToolchain(duplicated));
});

function nodeSetupSteps(document) {
  return Object.values(document.jobs ?? {}).flatMap((job) =>
    (job.steps ?? []).filter(
      (step) =>
        step.uses === "./.github/actions/setup-node-pnpm" ||
        step.uses?.startsWith("actions/setup-node@"),
    ),
  );
}

/// `.nvmrc` is the single Node version source for release workflows; pinning
/// Node 22 inline silently splits release assembly/smoke from repository CI.
function requireWorkspaceNodeVersion(document) {
  for (const step of nodeSetupSteps(document)) {
    assert.equal(step.with?.["node-version"], undefined, "workflow must not pin node-version");
    if (step.uses.startsWith("actions/setup-node@")) {
      assert.equal(
        step.with?.["node-version-file"],
        ".nvmrc",
        "actions/setup-node must read .nvmrc",
      );
    }
  }
}

test("release and reference workflows inherit .nvmrc while verify-pack keeps the Node 22 floor", () => {
  for (const name of [
    "release",
    "release-candidate",
    "published-release-smoke",
    "kuzushi-reference",
  ]) {
    const document = workflow(name);
    assert.ok(nodeSetupSteps(document).length > 0, `${name} installs Node`);
    requireWorkspaceNodeVersion(document);
  }

  const pinned = structuredClone(workflow("release-candidate"));
  nodeSetupSteps(pinned)[0].with = { "node-version": "22" };
  assert.throws(() => requireWorkspaceNodeVersion(pinned));

  const missingFile = structuredClone(workflow("published-release-smoke"));
  delete nodeSetupSteps(missingFile)[0].with["node-version-file"];
  assert.throws(() => requireWorkspaceNodeVersion(missingFile));

  const fullCi = workflow("ci-full");
  const verifyPackNode = fullCi.jobs["verify-pack"].steps.find(
    (step) => step.uses === "./.github/actions/setup-node-pnpm",
  );
  assert.equal(verifyPackNode?.with?.["node-version"], "22.11.0");
});
