# Repository lean-out

This note records the compatibility names and modules that the repository
lean-out removed, and what callers use instead. It applies to the unreleased
`0.24.0-alpha.14` candidate.

## Retired compatibility tool names

Each name below was an exact-only compatibility entry with a documented
successor. The retired name is no longer registered: dispatching it fails with
an unknown-tool error that names the successor. Kuzushi never runs the
successor on the caller's behalf, because the successor's options, effects and
approval policy can differ. Persisted `.kuzushi` artifacts written by a retired
name stay readable; only the dispatch name is gone.

| Retired name | Use instead |
| --- | --- |
| `bounty:import-har` | `recon:import {"tool":"har","path":"..."}` |
| `bounty:import-burp` | `recon:import {"tool":"burp-xml","path":"..."}` |

`recon:import` calls the same HAR and Burp importers, so `.kuzushi/scope.toml`
gating, evidence shape and skip accounting are unchanged.
