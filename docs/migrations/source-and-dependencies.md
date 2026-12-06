# Source identity, repository inventory, and dependencies

Source snapshots, repository inventory, package boundaries, SBOM references, and dependency metadata. These notes moved here from `RELEASING.md`; see the [migration index](README.md).

## Selected dependency source and package declarations

Direct child-directory advisory scans now register and verify source in their
explicit parent workspace while preserving child-only discovery coverage.
Native path rebinding keeps literal Unix backslashes separate from directory
separators. Direct and scoped execution agree on finding identity.

Package source locations come from the exact captured lockfile bytes supplied
to the scanner. Unique package/version declarations now anchor retained source
at the package name. Missing, ambiguous or malformed declarations retain raw
observations with unavailable locations; scoped source binding keeps that work
partial. No live-file reread or historical observation rewrite occurs.

Tool names, descriptor options and stored field names stay compatible. Existing
line-1 observations retain their original locations and decisions. A new scan
can supply a new source anchor; absence alone cannot establish a fix.

## IaC child source and literal coverage

Direct `iac-scan:scan` now registers and verifies source identity in its explicit
parent workspace. Discovery stays in the selected child. Literal Unix
backslashes remain distinct from nested directories in finding paths,
fingerprints, inspected membership and authenticated coverage readers.
Review's follow-up drawer accurately names drafting and opening planning;
work approval remains separate.

Tool names, options and stored field names are unchanged. Existing ambiguous
child records and human decisions are preserved. Rescan the intended directory
and review historical relationships against retained source. Updating or a
later missed finding does not establish a fix. Source identity IO remains
separate from discovery limits.

## Workspace-owned native source identity and phase guidance

License, dependency-policy and secret tool runs now register and verify source
identity in the selected workspace, including child-directory inspection. Child
discovery coverage stays at the child. Source identity IO is separate from
scanner read limits. Standalone secret results add the shared snapshot hashes
and source-currentness field. Existing observations and decisions are retained;
previous unverifiable workflow results require a new scan for reusable identity.

Standalone tool history no longer implies accepted Map or Scan checkpoints.
Genuine legacy scan history remains readable. When Map is missing, its next
step stays first while completed or partial later results remain available for
explicit selection. Failed recovery and stale accepted-Map guidance remain.

## Package boundaries and child-target source locations

License header checks use the nearest package declarations, including explicit
boundaries for private or undeclared packages. Parsed declarations are shared
across the license checks. Root-license recognition remains heuristic.

Normalized license, dependency-policy and secret findings from a child directory
now use paths relative to the explicit parent workspace. Retained source bytes
come from that child file. Direct and SAST directory scans converge on the same
durable finding identity, and sibling packages remain distinct. License and
dependency producer fingerprints use the workspace path. Opaque secret producer
fingerprints remain compatibility aliases. License paths retain literal Unix
backslashes. Relative inline targets and equivalent `target`/`cwd`
choices are resolved inside an explicitly selected workspace before containment
checks; its findings store and run artifacts remain at the parent.

Field names, tool names and source-snapshot formats are unchanged. Raw scanner
APIs continue to use their supplied scan root. Resolve normalized `coreFindings`
paths, ledger locations and exports against the explicit workspace. The result's
target still names the inspected subtree. Secret scanner `data.findings` retains
its engine-relative paths and legacy producer fingerprints.

Existing observations and human decisions are preserved. Earlier child-target
records can contain ambiguous locations or source captured from the parent
file. Updating does not repair that history. Rescan the intended child and
reassess affected decisions against its new source receipt. Corrected child paths
can produce different identities; review historical duplicate relationships
explicitly. A missed later finding still does not establish a fix.

## Repository index refresh and session dollars

Workspace artifact refresh now updates the optional repository-index view after
owned studies and external writers. The existing background hydration path
keeps reads bound to the active target and rejects stale target generations.
Read failures remain unavailable, with an explicit retry, rather than suggesting
that a snapshot is absent. Accepted context, investigation jobs and spending
retain their existing identities.

The global dollar chip says `session:`. Study and investigation totals retain
their own unknown-cost qualifiers and shared allowance. Structured results,
persisted artifacts and tool options retain their contracts.

## Source-qualified CycloneDX references

New `sbom-scan:scan` CycloneDX documents use opaque `bom-ref` values for complete
recorded component identities. The `purl` field remains package metadata and
must not be reconstructed as a reference. Consumers must join each actual
`bom-ref`. The root reference remains `kuzushi:root`. Saved exports are preserved;
re-run inventory for corrected documents.

SPDX and CycloneDX now consume one source-qualified export graph. The shared
extraction preserves the corrected SPDX package identifiers and relationships.
Both formats omit and disclose missing or ambiguous endpoints while retaining
all canonical component records and raw edges. One combined message names the
omitted count. The additive `data.cycloneDxExport` records counts and candidate
references. Both diagnostic objects add `uniqueComponentCount`.

CycloneDX metadata retains omission details in
`kuzushi:omittedDependencyRelationships`. Its dependency compositions are
`incomplete` when an observed edge cannot be mapped and `unknown` otherwise.
Absence of outgoing evidence does not create a dependency-free leaf. Each
generated document has a fresh serial number, which identifies that document
and does not authenticate a Git revision or installed dependency resolution.
Public options, report structs and stored artifacts need no migration.

## Source-qualified SPDX package references

New `sbom-scan:scan` SPDX exports use opaque package identifiers derived from the
complete recorded component identity: ecosystem, name, version, manifest path,
scope and package URL. Identical component records share one SPDX package.
Consumers must read each package's `SPDXID` and join relationships by that value;
do not construct the former ecosystem/name identifier. Saved historical exports
are preserved. Re-run inventory to obtain corrected exports.

Dependency endpoints resolve only within their recorded source manifest or
lockfile. Missing or ambiguous endpoints produce no guessed SPDX relationship.
The additive `data.spdxExport` records emitted counts and every omitted edge with
its source and candidate IDs. Raw `data.components` and `data.dependencies`
retain their contracts and full observations. The output summary discloses
omissions, and the standalone SPDX document retains them as annotations.

Each export now has creation and annotation timestamps, a fresh document
namespace and explicit document-to-package `DESCRIBES` relationships. The
namespace identifies the generated document, not a Git revision or an atomic
source snapshot. Version-specific relationships remain unknown when the raw
name-level graph cannot distinguish them. CycloneDX has the separate reference
and composition correction above. Full semantic and ecosystem qualification
remain open. Public tool options, report structs and stored artifacts need no
migration.

## Native observation sources and exported revisions

The aggregate native scan now binds observations to the authenticated source
snapshot captured before execution and retains cited files as content-addressed
blobs. SAST reuses its existing snapshot. Standalone native orchestration captures
one snapshot before discovery. Native source retention has a 64 MiB aggregate
limit per batch. Changed source, invalid citations, cancellation or exhausted
retention leave observations unbound and disclose a source-binding limitation.
Nontext or unavailable cited files cannot receive this source binding.
This path does not reread live files to manufacture substitute source evidence.
Previously recorded observations are preserved, including unknown Git metadata.

Native coverage writers use schema version 3 and add optional `sourceBinding`.
Readers continue accepting versions 1 and 2. A source-binding limitation makes
coverage partial independently of scanner errors; it does not assert that the
scanner failed to inspect the cited file. Strict coverage consumers must accept
version 3 and distinguish these two limitations.

Workspace export provenance adds `runGit`, `observationSource` and
`relationshipSources`. The first describes the matching saved run checkout.
The second identifies the exact observation generation, run, snapshot, tree,
blob and recorded Git metadata. The third contains the distinct generations
referenced by exported relationships, including older endpoints after every
current finding has been observed again. It is not a full observation-history
export. Unknown source metadata remains null even when run metadata is known.
Neither a later checkout nor a missing later observation proves a fix.

JSON and JSONL include these fields in provenance. SARIF adds `kuzushiRunGit`,
`kuzushiObservationSource` and `kuzushiRelationshipSources`. Markdown bundle
manifests include the same camel-case fields and finding documents display their
recorded identities. CSV appends `run_git`, `observation_source` and
`relationship_sources` after all prior columns; each cell is JSON. Existing
column positions and workspace export markers remain unchanged.

Rust consumers constructing `WorkspaceRunExportContext` must initialize
`run_git`; consumers constructing `WorkspaceFindingProvenanceSummary` must also
initialize `observation_source` and `relationship_sources`, or use
`..Default::default()`. The additive `RecordedObservationSource` reader accepts
schema version 1 only. Re-export to obtain these fields; historical exports are
not rewritten or assigned missing SHAs.

Review now uses retained source for every saved observation, including the
current generation. Missing or loading retained source never substitutes current
bytes. Unsaved previews compare the entire displayed excerpt, including spacing,
before choosing live text. Retained-source captions identify saved run-checkout
metadata explicitly; they do not relabel it as authenticated observation Git
metadata. A current file preview with missing or unchecked retained source is
explicitly labeled as a current preview.

A decision carried through a durable finding identity can belong to either an
earlier or later observation than the selected generation. Review labels this
as a decision source check without asserting chronological order. Existing
conflict tokens and review authority remain unchanged. In particular, the legacy
`reappeared_after_rejection` token identifies a check against another observation;
its name alone does not establish that a scan happened after a human decision.

## Unsupported dependency metadata

`sbom-scan:scan` now fails when a `package.json` document is not an object,
when one of its four supported dependency sections is not an object, or when
a dependency lacks a supported string specification. These inputs previously
could return a completed empty inventory or dependency edges without packages.
Failure names the manifest and field, retains available byte/hash inspection,
and publishes no components, dependency edges, CycloneDX or SPDX document.

Correct the source metadata and explicitly rerun the tool. Strings, including
empty ranges, aliases, URLs, local paths and Git specifications, remain accepted.
The existing object with a string `version` is retained for compatibility.
This is shape validation, not complete package-manager validation or resolution.
Tool names, options, output schemas and existing run receipts are unchanged.
The shell clears stale package claims on failure and recollects facts on restart.

## Explicit historical source comparison

Automatic scan recommendations, `worklist:rank` and the Rust library helper
`recommend_scans_for_target` now use saved evidence without running Git diffs.
They do not establish current source freshness. Call `coverage:recommend` with
`compareSource=true` for an explicit comparison. Unlike earlier advisory reads,
an explicitly requested comparison propagates inspection failure.

`coverage:sweep` and explicit recommendation comparisons default to at most 32
Git diff requests and 8 MiB aggregate diff stdout. Declared `maxSourceComparisons`
and `maxDiffBytes` options permit reviewed changes within their checked ranges.
Initial sweep and skip revalidation share one allowance in tool execution.
Exhaustion stops before new baseline writes; there is no automatic retry or cap
increase. Git metadata checks keep their existing per-command limits. The byte
allowance is not a total RAM, elapsed-time or dollar ceiling.

Existing public sweep entry points retain their signatures with finite default
limits. Recommendation rows and historical artifact formats are unchanged.
Tool results add `sourceComparisonPerformed` where appropriate and a
`sourceComparison` receipt with limits, comparison attempts and diff bytes.
Reprepare cached dispatch input to see the new options.

## Internal source-class selection

`pipeline:taint-cwe-select` now declares an input-aware runtime and a required
explicit workspace. Supplying `cwes` or its `cwe` alias remains model-free.
Omitting classes requests model selection and requires an approved Scope
allowance through shared prepared dispatch. The request uses bounded supplied
source without agent tools. A repair attempt must fit the same allowance.

The class-selection result now includes selected identifiers, names and reasons.
It remains planning guidance. Both class selection and `pipeline:task-selector`
are auxiliary and cannot publish completed Scan checkpoints. Existing names,
input aliases and result data remain compatible. No scan job or finding is
created by either selector.

Quit warnings compare planning selections with their recorded defaults.
Untouched Setup defaults no longer require confirmation. Changed current or
saved phase selections and explicit rebuild requests still warn before exit,
including when the operator has deselected every default. No persisted format
changes.
