# Releasing Kuzushi

This file is the release procedure only. Migration notes for contract, format,
and tool-surface changes live in [docs/migrations/](./docs/migrations/README.md).

## Current release status

`0.24.0-alpha.14` is the next candidate. `0.24.0-alpha.13` was a failed
release attempt and was never published; do not create or reuse its tag.
Preparing a candidate does not publish npm packages, create a GitHub Release,
or change repository visibility.

## Prerequisites

- Node.js 22 or newer (`node --version`), matching `engines.node`
- GitHub CLI authentication and push access to `github.com/allsmog/Kuzushi`
- For the later tagged release only, an npm token available to the release
  workflow as `NPM_TOKEN`

## Prepare and verify a nonpublishing candidate

Run the local gates, bump every machine-owned version source, and commit the
candidate without tagging it:

```sh
pnpm check:docs
pnpm quality:architecture
pnpm quality:model-safety
pnpm quality:crap-risk
pnpm test
cargo check --workspace
cargo test --workspace
pnpm build:native
pnpm verify:pack

node scripts/bump-release-version.mjs 0.24.0-alpha.14
pnpm check:release

git add package.json pnpm-lock.yaml npm/platform-packages Cargo.toml Cargo.lock scripts/kuzushi-dynamic-module-host.mjs CHANGELOG.md RELEASING.md
git commit -m "chore: bump version to $(node -p 'require("./package.json").version')"
```

Push the reviewed commit to `main`, then dispatch `release-candidate.yml` at
that exact commit. Supply a previous reachable release tag, or a full ancestor
commit for the first release, as the quality baseline:

```sh
candidate_sha="$(git rev-parse HEAD)"
candidate_version="$(node -p 'require("./package.json").version')"
quality_base_ref="$(git describe --tags --abbrev=0 HEAD^ 2>/dev/null || git rev-list --max-parents=0 HEAD)"

gh workflow run release-candidate.yml --ref main \
  -f expected_sha="${candidate_sha}" \
  -f expected_version="${candidate_version}" \
  -f quality_base_ref="${quality_base_ref}"
```

The candidate workflow requires `expected_sha` to equal the workflow commit,
runs reusable full CI, builds all five native targets on four native runners,
installs the exact root and matching platform tarballs on all five target
runners, and uploads one
`release-candidate-artifacts` bundle. Its `release-manifest.json` receipt binds
the source commit and version to every npm package, native archive, and source
archive with byte size, SHA-256, and npm integrity where applicable. The
workflow has read-only repository permission and no npm credential.

A later tag run rebuilds these files and repeats every candidate check. It does
not promote bytes from an earlier manual candidate run.

## Repository visibility gate

This gate governs repository visibility only. Do not make the repository public
until every item below has an operator-owned receipt. It does not gate creating
a release tag or publishing to npm; see the recorded decision below.

1. Build the all-ref history rewrite in an offline mirror from the verified
   backup bundle. Record the old-to-new map for every advertised head and tag,
   and verify topology, author/committer identity and dates, metadata-only tree
   equality, the path-scoped content allowlist, and zero private identifiers or
   prohibited attribution across every rewritten ref.
2. With separate operator authorization and while the repository is private,
   force-update every advertised head and rewritten tag. Verify the remote ref
   map exactly matches the reviewed mirror before continuing.
3. Obtain GitHub Support confirmation that immutable pull-request refs and old
   sensitive object IDs have been purged from repository storage and caches.
   Verify the named old SHAs are no longer fetchable and that the contributor
   graph cannot recover the prohibited attribution. Rewriting branch and tag
   tips alone is not sufficient.
4. Confirm the Alpha14 candidate runs at the rewritten `main` commit and its
   downloaded bundle passes `node scripts/verify-release-artifacts.mjs
   <directory> <sha> 0.24.0-alpha.14`.
5. Obtain npm unpublish or registry-support cleanup for the exact
   `kuzushi@0.24.0-alpha.10` and `kuzushi@0.24.0-alpha.12` root packages. They
   contain private identifiers. Moving `latest` to Alpha14 does not make an
   exact historical version unavailable.
6. Remove or replace the corresponding root npm tarball assets on the
   `v0.24.0-alpha.10` and `v0.24.0-alpha.12` GitHub Releases. If an asset is
   replaced, record the approved clean file's SHA-256 and verify the downloaded
   bytes against it.
7. Verify the two exact npm versions are no longer downloadable, or retain the
   registry support confirmation that provides the equivalent restriction.
   Verify each GitHub Release asset list and download before recording the gate
   complete.
8. De-register and delete every self-hosted runner and restore hosted CI
   **before** the repository becomes public. `gh api
   /repos/allsmog/Kuzushi/actions/runners --jq '.total_count'` must return `0`,
   and `.github/workflows/ci.yml` and `.github/workflows/ci-full.yml` must be
   back on `runs-on: ubuntu-latest` (flip the `hosted` input default to `true`,
   or replace the expressions outright). A self-hosted runner on a public
   repository executes code from any fork pull request on the owner's machine.
   Teardown steps are in `scripts/runner/README.md`.

This work requires separate operator authorization. The release workflow does
not delete or rewrite historical registry content.

### Recorded decision, 2026-08-28: the visibility gate does not block Alpha14

Decided by the repository owner on 2026-08-28. Items 1 through 7 above were
previously written to block the Alpha14 tag as well as public visibility. They
now block public visibility only. Item 8 was added later, with the self-hosted
runner, and has always been visibility-only.

Rationale: `0.24.0-alpha.10` and `0.24.0-alpha.12` are already published and
already carry private identifiers. Publishing a scrubbed `0.24.0-alpha.14` at
the `latest` dist-tag strictly reduces exposure, because every new install
resolves to the scrubbed package instead of a contaminated one, and it is the
prerequisite for deprecating alpha.10 and alpha.12. Withholding the tag leaves
`latest` pointing at contaminated bytes and improves nothing. The repository
stays private until this gate is complete, so the history rewrite and support
confirmations remain required work rather than cancelled work.

## Publish the tagged release

The tag-triggered workflow is the sole publishing path. Create the tag only
after the candidate gate is complete and the release commit is the current
`origin/main`. The repository visibility gate above is not a tag prerequisite:

```sh
git fetch origin main --tags
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)"
version="$(node -p 'require("./package.json").version')"
git tag "v${version}" "$(git rev-parse HEAD)"
git push origin "v${version}"
```

`.github/workflows/release.yml` refuses a tag that does not match the package
version or current `origin/main`. It then calls the candidate workflow, rehashes
the complete receipt, publishes all five exact-version platform packages, and
publishes the thin `kuzushi` launcher last. Every npm publish uses the `latest`
dist-tag. A matching already-published file is reused; a byte mismatch fails.
Only after npm succeeds does the workflow create the GitHub Release and run the
five-platform public-package smoke.

Do not publish from a local package build. `pnpm publish:npm:go` fails closed
because `pnpm build:native` stages only the current host.

### Native platform builds

Four runners produce the five shipped platform payloads:

| Slug           | Built on              | Installed and executed on |
| -------------- | --------------------- | ------------------------- |
| `linux-x64`    | `ubuntu-24.04`        | `ubuntu-24.04`            |
| `linux-arm64`  | `ubuntu-24.04-arm`    | `ubuntu-24.04-arm`        |
| `darwin-arm64` | `macos-14`            | `macos-14`                |
| `darwin-x64`   | `macos-14` (cross)    | `macos-15-intel`          |
| `win32-x64`    | `windows-2025`        | `windows-2025`            |

Releases use those hosted macOS images by default. Passing `hosted: false` (or
setting the `KUZUSHI_RELEASE_SELF_HOSTED` repository variable) moves every darwin
leg onto `kuzushi-mac`, the owner's self-hosted Apple silicon runner — see
[the darwin release legs](#darwin-release-legs-on-the-self-hosted-mac) below for
its prerequisites.

`darwin-x64` is cross-compiled from the Apple silicon runner with
`rustup target add x86_64-apple-darwin` followed by a second
`node scripts/build-native-runtime.mjs` under
`KUZUSHI_NATIVE_TARGET=x86_64-apple-darwin`, and uploaded as its own
`release-candidate-native-darwin-x64` artifact. Kuzushi's native dependency set
crosses cleanly — no openssl, git2, or portable-pty; the tree-sitter grammars
and bundled `libsqlite3-sys` build through `cc`, wasmtime is cranelift-only, and
reqwest uses rustls. The x64 payload is still *installed and executed* as an
Intel payload — on the hosted Intel runner by default, or through Rosetta 2 when
a release opts into the self-hosted Mac — so cross-compilation never replaces
execution evidence.

To cross-build one platform locally:

```sh
rustup target add x86_64-apple-darwin
KUZUSHI_NATIVE_TARGET=x86_64-apple-darwin node scripts/build-native-runtime.mjs
# equivalently: node scripts/build-native-runtime.mjs --target x86_64-apple-darwin
```

Cargo writes to `target/<triple>/release` (or `$CARGO_TARGET_DIR/<triple>/release`)
and staging publishes it as `native/<slug>`. Only the five supported triples in
`scripts/native-runtime-contract.mjs` are accepted; anything else is refused
rather than mapped to a guessed slug.

`node scripts/smoke-native-runtime.mjs [slug]` still refuses to execute a slug
the host cannot run. A `darwin-x64` payload may be smoked on a `darwin-arm64`
host only with an explicit `KUZUSHI_SMOKE_ALLOW_ROSETTA=1` opt-in *and* Rosetta 2
actually installed; the receipt then records the host slug, the smoked slug, and
`"translation": "rosetta"`. The same opt-in applies to
`scripts/smoke-release-tarballs.mjs`. No other host/payload pairing is ever
unlocked.

### Darwin release legs on the self-hosted Mac

Hosted macOS runners bill at 10x, and a release touches five macOS legs: the
native build, both local-tarball smokes, and both published-install smokes. All
five run on hosted `macos-14` / `macos-15-intel` by default, because keeping the
owner's Mac runner online between releases cost more than the occasional hosted
release. All five stay eligible for that runner (labels
`self-hosted, macOS, ARM64, kuzushi-mac`) when a release opts in. Linux and
Windows legs are unchanged, and `identity`, `assemble`,
`publish-npm`, and `github-release` stay pinned to `ubuntu-24.04` — they hold
`NPM_TOKEN` or `contents: write`, which must never reach a persistent machine.

**Owner prerequisites** for opting in, one time on the Mac:

```sh
softwareupdate --install-rosetta --agree-to-license   # translate the x64 payload
arch -x86_64 /usr/local/bin/brew install node@26      # an x64 Node under /usr/local matching .nvmrc
rustup target add x86_64-apple-darwin                 # the candidate re-runs this anyway
```

The x64 Node is not optional for the `darwin-x64` legs: npm gates
`@kuzushi/darwin-x64` on `process.arch === "x64"`, so an arm64 Node installs no
platform package. The workflow puts `vars.KUZUSHI_X64_NODE_PREFIX` (default
`/usr/local`) first on `PATH` and fails the leg loudly if no x64 Node is there.

**Opting in.** To run one release on the self-hosted Mac, bring the runner
online, then:

```sh
gh variable set KUZUSHI_RELEASE_SELF_HOSTED --body true
git push origin vX.Y.Z          # this release's darwin legs run on kuzushi-mac
gh variable delete KUZUSHI_RELEASE_SELF_HOSTED
```

`release.yml` forwards `hosted: ${{ vars.KUZUSHI_RELEASE_SELF_HOSTED != 'true' }}`
to both the candidate and the published smoke, so the one variable moves every
darwin leg. `workflow_dispatch` on either workflow exposes `hosted` directly
(default `true`).

Full detail, including how a translated leg proves it smoked the Intel payload,
is in [docs/quality/release-legs-self-hosted.md](./docs/quality/release-legs-self-hosted.md).

## Verify a tagged release

```sh
npm view kuzushi version
npm view kuzushi@0.24.0-alpha.14 dist.integrity
npm install -g kuzushi@0.24.0-alpha.14
kuzushi --version

gh workflow run published-release-smoke.yml -f version=0.24.0-alpha.14
```

## If a version is already published

npm does not allow republishing the same version. Choose a new version, update
the machine-owned version surfaces with the canonical bump script, and rerun the
candidate workflow. Publish only through a new immutable release tag.

## If a release tag is wrong

Do not move or force-update a release tag. Correct the problem in a new version,
pass the candidate gates again, and create a new tag for that version.


## Migration notes

A change to a public module, manifest, persisted-artifact, or tool-surface
contract records its migration note in the matching topic file under
[docs/migrations/](./docs/migrations/README.md), and the release's
`CHANGELOG.md` entry links to it. Before publishing a release that changes the
registry surface, also check [docs/api-compatibility.md](./docs/api-compatibility.md),
the deferred-surface contract, and the compatibility folds in
[docs/migrations/shell-and-tool-surface.md](./docs/migrations/shell-and-tool-surface.md).
