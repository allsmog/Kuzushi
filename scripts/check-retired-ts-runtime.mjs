#!/usr/bin/env node
// The CLI, shell and runtime are Rust plus the LangGraph bridge. This guard
// keeps the deleted TypeScript runtime from coming back: no `src/` tree, no
// TypeScript sources outside the design-sync kit, no React/Ink or Claude CLI
// subprocess dependencies, and no package script that runs a TS entrypoint.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const retiredRoots = ["src/", "dist/", "reference/ts-runtime-island/"];
const typeScriptSource = /\.(?:ts|tsx|mts|cts)$/;
const typeScriptAllowedRoots = [".design-sync/"];
const retiredDependencies = ["ink", "react", "react-dom", "@anthropic-ai/claude-agent-sdk"];
const retiredScriptEntrypoint = /(?:^|[\s/])(?:src|dist)\/\S+\.(?:[cm]?[jt]sx?)\b|\btsx\s/;

const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], {
  encoding: "utf8",
})
  .split(/\r?\n/)
  .filter(Boolean);
const pkg = JSON.parse(readFileSync("package.json", "utf8"));

const failures = [
  ...files
    .filter((file) => retiredRoots.some((root) => file.startsWith(root)))
    .map((file) => `${file} lives under a retired TypeScript runtime root`),
  ...files
    .filter((file) => typeScriptSource.test(file))
    .filter((file) => !typeScriptAllowedRoots.some((root) => file.startsWith(root)))
    .map((file) => `${file} is TypeScript; runtime and shell code belong in Rust`),
  ...["dependencies", "devDependencies", "optionalDependencies"].flatMap((section) =>
    retiredDependencies
      .filter((name) => Object.hasOwn(pkg[section] ?? {}, name))
      .map((name) => `package.json ${section}.${name} reintroduces the retired TS runtime`),
  ),
  ...Object.entries(pkg.scripts ?? {})
    .filter(([, command]) => retiredScriptEntrypoint.test(command))
    .map(([name, command]) => `package script ${name} runs a retired TS entrypoint: ${command}`),
];

if (failures.length > 0) {
  console.error("Retired TypeScript runtime guardrail failed:");
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

console.log("retired TypeScript runtime guardrail passed");
