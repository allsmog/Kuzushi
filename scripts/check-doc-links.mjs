#!/usr/bin/env node
// Fails when a relative Markdown link in a repository document does not
// resolve to a tracked file or directory. External URLs, in-page anchors, and
// links inside code fences or inline code spans are not checked. Fragment
// anchors are ignored: only the target path must exist.
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const EXCLUDED_PREFIXES = ["third-party/", "node_modules/", "target/"];
const FENCE = /^ {0,3}(`{3,}|~{3,})/;
const INLINE_CODE = /(`+)[^`]*?\1/g;
const INLINE_LINK =
  /\]\(\s*(<[^>\n]*>|[^\s()]*(?:\([^\s()]*\)[^\s()]*)*)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)/g;
const REFERENCE_DEFINITION = /^ {0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)/;
const SCHEME = /^[a-z][a-z0-9+.-]*:/i;

export function proseLines(text) {
  let fence = null;
  return text.split(/\r?\n/).map((line) => {
    const marker = line.match(FENCE)?.[1];
    if (fence) {
      if (marker && marker[0] === fence[0] && marker.length >= fence.length) fence = null;
      return "";
    }
    if (marker) {
      fence = marker;
      return "";
    }
    return line.replace(INLINE_CODE, "");
  });
}

export function linkTargets(text) {
  return proseLines(text).flatMap((line, index) => {
    const inline = [...line.matchAll(INLINE_LINK)].map((match) => match[1]);
    const reference = line.match(REFERENCE_DEFINITION)?.[1];
    return [...inline, ...(reference ? [reference] : [])].map((target) => ({
      line: index + 1,
      target: target.replace(/^<|>$/g, ""),
    }));
  });
}

export function relativeTargetPath(target) {
  if (!target || target.startsWith("#") || target.startsWith("//")) return null;
  if (SCHEME.test(target)) return null;
  const bare = target.split(/[?#]/, 1)[0];
  if (!bare) return null;
  try {
    return decodeURIComponent(bare);
  } catch {
    return bare;
  }
}

export function resolveTarget(file, targetPath) {
  const base = targetPath.startsWith("/") ? "" : path.posix.dirname(file);
  return path.posix.normalize(path.posix.join(base, targetPath.replace(/^\/+/, "")));
}

export function brokenLinks(file, text, exists) {
  return linkTargets(text).flatMap(({ line, target }) => {
    const targetPath = relativeTargetPath(target);
    if (targetPath === null) return [];
    const resolved = resolveTarget(file, targetPath);
    if (!resolved.startsWith("../") && exists(resolved.replace(/\/$/, ""))) return [];
    return [{ file, line, target }];
  });
}

export function trackedPathIndex(files) {
  const paths = new Set(files);
  for (const file of files) {
    for (let dir = path.posix.dirname(file); dir !== "."; dir = path.posix.dirname(dir)) {
      paths.add(dir);
    }
  }
  paths.add(".");
  return (candidate) => paths.has(candidate === "" ? "." : candidate);
}

export function isCheckedDocument(file) {
  return file.endsWith(".md") && !EXCLUDED_PREFIXES.some((prefix) => file.startsWith(prefix));
}

function repositoryFiles(root) {
  const list = (args) =>
    execFileSync("git", args, { cwd: root, encoding: "utf8" }).split("\n").filter(Boolean);
  const files = [...list(["ls-files"]), ...list(["ls-files", "--others", "--exclude-standard"])];
  return [...new Set(files)].filter((file) => existsSync(path.join(root, file)));
}

export function scanRepository(root) {
  const files = repositoryFiles(root);
  const exists = trackedPathIndex(files);
  return files
    .filter(isCheckedDocument)
    .filter((file) => !lstatSync(path.join(root, file)).isSymbolicLink())
    .flatMap((file) => brokenLinks(file, readFileSync(path.join(root, file), "utf8"), exists));
}

function main() {
  const failures = scanRepository(process.cwd());
  if (failures.length === 0) {
    console.log("doc link check passed");
    return;
  }
  console.error(`doc link check failed: ${failures.length} broken relative link(s)`);
  for (const { file, line, target } of failures) console.error(`- ${file}:${line} -> ${target}`);
  process.exitCode = 1;
}

if (path.resolve(process.argv[1] ?? "") === fileURLToPath(import.meta.url)) main();
