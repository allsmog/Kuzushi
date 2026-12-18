# Review board

`kuzushi review board FILE` opens an interactive terminal viewer over a
supplied review document. Register rows: KZ-25 (questions, coverage and
spending) and KZ-33 (explicitly declared dependencies).

The board is read-only and offline. It does not open locators named in the
document, read a checkout, record a decision, look up prices, read a clock or
contact a service. Every counter is computed by `kuzushi_core::review_inputs`
(see [review-inputs.md](review-inputs.md)); the board only arranges results.

Library entry point: `kuzushi_tui::review_board::run(document: &[u8])`. The
document is parsed and validated before the terminal is touched, so an
invalid file fails with a plain error and leaves the screen alone. Error
messages report a category and position, never document text.

## Accepted documents

Two formats are accepted, both strict JSON with unknown fields rejected and a
512 KiB limit.

### `kuzushi.review-inputs/1`

The existing declarations document read by `kuzushi review assess-inputs`,
for example [examples/review-inputs.json](examples/review-inputs.json). The
same bounds apply: 1 to 128 unique questions, at most 512 derivations, at
most 128 changed inputs, valid manifests of at most 1024 entries. Board-only
sections are rejected under this format. Coverage, spending and review
counters show as unknown or not recorded.

### `kuzushi.review-board/1`

Every `review-inputs/1` field, plus these optional sections. An omitted
section is shown as not supplied, never as zero.

| Field | Type | Meaning |
| --- | --- | --- |
| `componentsInScope` | `string[]` (max 512) | Denominator for components inspected. Absent means unknown. |
| `coveragePlan` | `CoveragePlan` | Frozen plan: `id` and `cells` (max 4096). Each cell has `id`, `subject`, `component` (nullable), `check`, `configuration`, `basis`, `role` (`required`, `supporting`, `optional`). Absent means planned work is unknown. |
| `attempts` | `CellAttempt[]` (max 16384) | `id`, `cell`, `sequence`, `outcome` (`completed`, `failed`, `interrupted`, `skipped`, `excluded`, `unobserved`, `unavailable`), `receipt` (nullable). All attempts are kept and shown. |
| `receipts` | `UsageReceipt[]` (max 4096) | `provider`, `receipt`, `amount` (nullable `{units, currency, scale}` in integer minor units). A null amount keeps spending unknown. |
| `reviews` | `ReviewRecord[]` | One per declared question at most: `question`, `assigned`, `decision` (nullable review verdict such as `confirmed` or `needs_review`), `evidence` (count). Absent means questions reviewed is unknown. |

See [examples/review-board.json](examples/review-board.json). That example
renders as 3 of 3 components inspected beside 3 of 4 questions reviewed, keeps
failed check `C-4` visible, lists `C-2` as recovered after a failed attempt,
reports spending as unknown because receipt `u-3` has no price, and keeps
`Q-4` open because it has evidence without a qualifying review.

## Tabs

1. Questions: support, review need and objective per question. Wide
   terminals show owner, component, declaration state and alignment beside
   the list. Missing owners read "unknown ownership".
2. Outstanding: declared requirements whose input did not match the
   reviewed basis, and questions with no declaration (coverage unknown).
   Also reports how many questions the declared changes reach.
3. Coverage: components inspected, planned work, failed and recovered
   checks, exclusions, orphan attempts and invalid cells, then each cell with
   its effective status. The detail pane lists every attempt.
4. Spending: state, unique receipts, collapsed duplicates, unpriced and
   conflicting receipts, and per-currency totals (marked partial unless every
   receipt is priced).
5. Dependencies: every declared requirement with question, input, role,
   owner and change state. The detail pane shows the cited helper and the
   file and line of the declaration. Dependency coverage is unknown whenever
   a matching question has no declaration.

## Keys

| Key | Action |
| --- | --- |
| `1`-`5`, `Tab`, `Shift+Tab`, `Left`/`Right`, `h`/`l` | Switch tab |
| `j`/`k`, `Up`/`Down`, `PgUp`/`PgDn`, `g`/`G`, `Home`/`End` | Move selection |
| `c` | Cycle component filter (any, then each component) |
| `o` | Cycle owner filter (any, each owner, then unknown ownership) |
| `x` | Cycle change filter (any, then each change state) |
| `r` | Reset filters |
| `?` | Help. Any key closes it. |
| `q`, `Esc`, `Ctrl+C` | Quit |

Filter keys always switch to the Dependencies tab.

## Display safety and terminal size

Document strings are shown with control, escape, zero-width and
bidirectional override characters replaced by U+FFFD, and are cut at 240
characters. Terminals smaller than 40x10 show a resize message instead of
clipped counters. At 110 columns or wider, a detail pane appears beside the
list.
