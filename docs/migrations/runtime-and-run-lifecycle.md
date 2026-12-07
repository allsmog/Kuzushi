# Runtime, dynamic modules, and run lifecycle

Producer identity, run status and lifecycle records, dynamic-module policy, trace cost results, and model-work admission. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Structural producer identity migration (unreleased)

`dep-hygiene`, `cargo-audit`, and `iac-scan` used to fingerprint a finding by
tool, rule, and file only. Every issue of one rule in one file therefore
landed in a single stored row: fifteen risky specifiers in one `package.json`
became one finding with `corroboration_count: 15`, and six public-ingress
blocks in one Terraform file became one finding. These producers now emit a
discriminating identity input:

- `dep-hygiene` records `symbolLocator` `<manifest>#<package>` (for example
  `package.json#neostandard`) and `cargo-audit` records
  `Cargo.lock#<crate>@<version>`. Both mint the strong `source_locator`
  identity basis, so rescans of the same dependency corroborate one identity.
- `iac-scan` keys Terraform `key = value` statements inside labeled blocks by
  their block path (for example
  `aws_security_group.alb.ingress[1].cidr_blocks`), also recorded as
  `symbolLocator`. Other IaC findings are keyed by their exact line and keep
  their existing weak `file_fallback` identity.
- `IacScanFinding` gains an optional `locator` field in tool JSON.

Existing durable identities, rows, and review decisions are not rewritten, and
no `FindingRekeyed` edge is written: a one-to-many split has no unambiguous
target, and a decision made about a merged row cannot be attributed to any one
of the issues it absorbed. On the first rescan, each distinct issue mints its
own identity (new fingerprints and the new locator make the merged identity
ineligible for exact-fingerprint or dedup-key reuse). The merged identity is
no longer observed, so the deterministic rescan reconciler marks it stale.
Re-review split findings that previously inherited a decision from the merged
row.

`sast:scan` `data.findingsCount` and `data.coreFindings` now use the same safe
identity fold as `--fail-on` and scan-scoped SARIF instead of collapsing every
observation that shares a durable identity. Weak `file_fallback` identities,
such as one secret repeated on identical lines, stay distinct per source
signature. `data.observationsCount` and the `kuzushi scan --json`
`observationsCount` field are additive; the summary line reads
`N distinct finding(s) from M observation(s)` only when the two differ.

## Run status vocabulary migration (unreleased)

The public run-artifact vocabulary additively includes `"blocked"` and
`"canceled"` in `run.json`, typed `items.jsonl`, `failures.json`, CLI status
filters, and terminal projections. `"blocked"` means policy or validation
refused the operation before execution; it must never be projected as failed,
skipped, or completed. `"canceled"` means an operator or budget cancellation
request reached cleanup. `"interrupted"` remains readable and is reserved for
watchdog escalation, process loss, and abnormal shutdown. `events.jsonl` is a
non-authoritative compatibility diagnostic, not a terminal-status ledger. No
existing artifact is rewritten, and readers that already tolerate unknown
additive status values require no data migration.

## Typed run-lifecycle cutover (unreleased)

New runs write `runs/<runId>/items.jsonl` as the sole authoritative execution
lifecycle. The former diagnostic trace stream and its compatibility reader were
removed before release. `events.jsonl` remains only for non-authoritative
run-start and recovered-interruption diagnostics; replay never reduces it.
Verify live/replay/plain/JSON projection equivalence and document the minimum
reader version. Never add lifecycle fields to the current `run.json` or
workflow-v1 wire shapes because older readers deny unknown fields.

Phase-attempt records keep their workflow-v1 shape while additively admitting
the serialized outcome `"blocked"`; workflow-v2 persists the same truth as
`RunItemStatus::Blocked`. This is emitted only for policy refusal, remains
unselectable, and is dual-written without rewriting old attempts. Older Kuzushi
binaries whose closed workflow-v1 enum predates `"blocked"` cannot read those
new lines, so upgrade every reader before sharing a target written by this
release. The minimum compatible reader version must be called out in the
release notes.

## Native dynamic-module policy migration (unreleased)

Local `file://` and path modules no longer become executable merely because
their specifier appears in `[operator].trusted_modules`. Before upgrading,
operators must run `kuzushi kwp approve <specifier> --grant <grant.toml>` for
each exact resolved bundle and retain the generated `kuzushi.lock`. Loading
rehashes the bundle, verifies its descriptor hash and optional Ed25519
signature chain, then runs it as a brokered KWP worker. Changed bundles require
fresh approval; revoked or mismatched entries fail before module code runs.
The old trusted-specifier list remains only for non-local compatibility forms.
The v0.1 KWP Node tier accepts one self-contained entry file. It requires the
permission-mode network boundary introduced in Node 25, adds a macOS network
sandbox, and requires Node 26.3.1 or newer on other platforms. Multi-file
directory bundles must remain on the legacy trusted path until a
content-addressed bundle format lands.

Trusted Node modules loaded with `--load` must now declare an explicit native
policy on every tool: `effect`, `approval`, `workspaceRequirement`, and a
concrete `phase` for effectful operations. `headless` remains mandatory.
Target-write, repository-execute, and external-action tools must use
`approval: "explicit"`. `repository-execute` is for repository-selected build
or test commands run in an isolated validation copy; it must disclose the
resolved commands before interactive dispatch.
Modules that omit this policy fail atomically during description, before any
tool is registered. This is an intentional fail-closed contract change; add
the fields described in `docs/modules.md` before upgrading an external module.

Dynamic descriptor options with `type: "path"` must now add a mandatory
`pathSemantics` value. This is a deliberate fail-closed migration: the host
does not infer whether an unlabelled path is a workspace read, Kuzushi state
write, target write, external read/write, or executable. Target-owned option
stores cannot supply model selectors or executable/external/write-capable
paths. Update modules and their tests before bumping the required Kuzushi host
version.
The native/Node bridge also performs a protocol-version and exact package
semver handshake, so custom `KUZUSHI_DYNAMIC_MODULE_HOST` implementations must
emit the documented version envelope/handshake before payloads.

The old `dispatch_prepared_tool_with_runtime(name, Value, ...)` API remains
source-compatible, but it now re-runs canonical preparation. New Rust callers
should use `prepare_dispatch_input` and
`dispatch_prepared_input_with_runtime`, which carry an opaque preparation
proof and avoid duplicate validation.

`codeql:create-db outputPath` and `cpg:build outputPath` are now confined to
the active target's `.kuzushi/` state tree. Before upgrading, move any custom
destination into `<target>/.kuzushi/`; destinations elsewhere are rejected
instead of allowing scanner subprocesses to overwrite operator or project
files.

Managed CodeQL databases now require a content-bound promotion receipt in the
operator-owned global state store. Existing target-only databases, including
legacy `.kuzushi/codeql-db` and `.codeql/db` layouts, are intentionally not
trusted after upgrade. Rebuild them with `codeql:create-db`; Kuzushi will then
bind the database contents, source commit, nested target scope, and language to
the operator receipt before any consumer can use the database.

The empirical Rust API `verify_finding` now requires an explicit
`workspace_root` argument. Custom callers must pass the same trusted target
root that owns the finding store. Rust/C finding paths are resolved below that
root with bounded, no-follow reads; absolute paths outside it, `..` traversal,
symlinks, and oversized source files now fail as infrastructure input errors.

## Trace cost-result migration

Consumers of `trace:expand` results should replace the legacy
`data.costUsd` + `data.costUsdExact` pair with the shared cost contract.
`costUsd` is present only for exact metering; otherwise read
`observedCostUsd` and `providerSpendUnresolved: true`. Do not interpret an
absent exact total or an observed zero as a free call. Both the top-level
result and its `data` object carry the canonical fields. Existing run
artifacts are retained unchanged.

A zero-step Trace result is a valid completed outcome. Preserve its questions
and evidence notes independently of appended step counts. New results include
source snapshot/tree identities; older results without those identities are
shown with that limitation. The reader requires a call-correlated result
receipt for complete-result recovery and reports unverifiable history rather
than silently using it as current evidence.


## Native model-work admission migration

Direct native runtime queries and tool-loop steps now require an approved
`AllowanceBinding` through `AgentRuntime::with_allowance_binding`. Shared
prepared module dispatch already supplies the approved binding. Unbound direct
callers fail before bridge spawn rather than executing outside accounting.
`LangGraphRuntime::preflight_model_work_blocking` is additive and reserves no
calls; credential readiness and authentication ping remain model-free checks.

Unstarted session allowance refusals persist as blocked with editable questions.
Failures after attempted work retain failed state and unknown-cost evidence.
No public module identifier, descriptor option, artifact path or format changes.
The approved finite Ask flow remains under implementation; a root question does
not inherit authorization from a previously consumed campaign job.
