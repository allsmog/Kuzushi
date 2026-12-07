import assert from "node:assert/strict";
import test from "node:test";
import {
  brokenLinks,
  isCheckedDocument,
  linkTargets,
  relativeTargetPath,
  resolveTarget,
  trackedPathIndex,
} from "./check-doc-links.mjs";

const exists = trackedPathIndex(["README.md", "docs/modules.md", "docs/guides/a b.md"]);

test("reports a missing relative target with its line", () => {
  const text = "intro\nSee [gone](../missing.md#anchor).\n";
  assert.deepEqual(brokenLinks("docs/modules.md", text, exists), [
    { file: "docs/modules.md", line: 2, target: "../missing.md#anchor" },
  ]);
});

test("accepts tracked files, tracked directories, and root-relative links", () => {
  const text = "[a](../README.md) [b](./) [c](guides/) [d](/docs/modules.md) [e](<guides/a b.md>)";
  assert.deepEqual(brokenLinks("docs/modules.md", text, exists), []);
});

test("ignores external URLs, in-page anchors, and other schemes", () => {
  const text = "[a](https://example.com/x.md) [b](#section) [c](mailto:x@example.com) [d](//cdn/x)";
  assert.deepEqual(brokenLinks("docs/modules.md", text, exists), []);
});

test("ignores links inside code fences and inline code spans", () => {
  const text = [
    "`[a](missing-a.md)` and ``[b](missing-b.md)``",
    "````md",
    "[c](missing-c.md)",
    "```",
    "[d](missing-d.md)",
    "````",
    "~~~",
    "[e](missing-e.md)",
    "~~~",
  ].join("\n");
  assert.deepEqual(brokenLinks("README.md", text, exists), []);
});

test("checks image links and reference definitions", () => {
  const text = '![logo](missing.png)\n[ref]: ./missing.md "Title"\n';
  assert.deepEqual(
    linkTargets(text).map(({ target }) => target),
    ["missing.png", "./missing.md"],
  );
  assert.equal(brokenLinks("README.md", text, exists).length, 2);
});

test("rejects links that escape the repository root", () => {
  assert.equal(brokenLinks("README.md", "[x](../README.md)", exists).length, 1);
});

test("decodes percent-encoded targets and strips query and fragment", () => {
  assert.equal(relativeTargetPath("guides/a%20b.md?plain=1#top"), "guides/a b.md");
  assert.equal(resolveTarget("docs/modules.md", "guides/a b.md"), "docs/guides/a b.md");
});

test("checks Markdown outside third-party code only", () => {
  assert.equal(isCheckedDocument("docs/modules.md"), true);
  assert.equal(isCheckedDocument("third-party/crossterm/README.md"), false);
  assert.equal(isCheckedDocument("docs/current-architecture.mmd"), false);
});
