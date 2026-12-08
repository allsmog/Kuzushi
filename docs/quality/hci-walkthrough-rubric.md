# 5-Minute No-Manual Human Walkthrough Rubric

Use this rubric before shipping any change to Kuzushi's interactive TUI, report
copy, or operator workflow. A change fails the HCI gate if a security engineer
who has never read the handbook cannot finish the core loop in five minutes
using only on-screen labels.

## Evaluation Foundation

Evaluate every step against **Polson's four Cognitive Walkthrough questions**:

1. **Goal formation:** Will the operator know what they are trying to achieve at
   this moment?
2. **Action visibility:** Can they see the control or keybinding that achieves
   it without opening docs or guessing hidden commands?
3. **Action-to-goal association:** Does the on-screen label clearly connect that
   control to the outcome they want?
4. **Feedback & progress:** After acting, does the screen immediately confirm
   what happened, what changed, and what is safe to do next?

Cross-check each screen against **Nielsen's usability heuristics**, focusing on:

- **Visibility of system status** — active focus, running work, and background
  completions stay calm and legible without hiding the list cursor.
- **Match between system and the real world** — security investigation language
  in plain English rather than internal schema or ML metrics.
- **User control and freedom** — safe `Esc` back-out, non-destructive drawers,
  and explicit confirmation before mutating or exporting.
- **Recognition rather than recall** — one 6-space mental model (`Setup`,
  `Map (1)`, `Scan (2)`, `Review (3)`, `Prove (4)`, `Fix (5)`, `Report (6)`,
  plus `Drawers & Tools`), visible key hints, and discoverable command palette
  labels.
- **Consistency and standards** — navigation keys never collide across spaces.
- **Error prevention & recovery** — honest empty states, explicit prerequisites,
  and clear recovery paths instead of silent fallbacks.

---

## Rule 1: No Synthetic Test-Harness Mode Workarounds

Interactive walkthroughs and journey audits must drive the **real TUI key loop**
the way a human does.

- **Fail** if a test or walkthrough toggles a hidden harness flag, injects state
  directly, or sends synthetic bypass commands to skip real keybinding friction,
  focus traps, or modal collisions.
- **Pass** only when every transition (entering Setup, switching spaces `1`–`6`,
  opening drawers, confirming/dismissing/correcting a finding, opening the
  command palette, and exporting a report) works through real terminal input.
- If a key collides with navigation or requires an undocumented mode switch, fix
  the keymap or focus model instead of patching the test script.

## Rule 2: Plain-English Screen Copy Check

Every primary label, status banner, decision prompt, and report heading must
read as clear English for a human security reviewer.

- **Reject jargon and internal tokens on primary surfaces:**
  - Never show `TP` / `FP` as primary labels (use *Confirmed real* / *Ruled out
    (false alarm)*).
  - Never expose `signal_only`, `outcome entropy`, `BG:`, `BUGS:`, or internal
    enum names (`rejected_false_positive`, `needs_review`) as headline copy.
  - Never present raw CLI syntax (for example `dismiss <reason> <note>` or
    `run tool:name key=val`) as the primary call to action when a single-key or
    guided action exists.
  - Never claim a finding is proven or verified without real proof evidence.
- **Prefer concrete human phrasing:**
  - Say what ran, what was ruled out and why, where tools and AI disagree, and
    which single key performs the next action.

## Rule 3: 5-Minute "No-Manual" Walkthrough Checklist

Run this timed walkthrough on a fresh terminal session with **no handbook, no
cheat sheet, and no prior memorized slash commands**. Start a 5-minute timer and
score each step Pass/Fail using only what appears on screen:

| Step | Human Task | Pass Criterion (On-Screen Labels Only) | Polson Check |
| --- | --- | --- | --- |
| 1. **Launch** | Start Kuzushi against a target repository | Screen explains where you are, what target is selected, and how to proceed without guessing. | Q1, Q2 |
| 2. **Pick Goal** | Choose a starting workflow in `Setup` | Goal, model/credentials readiness, and primary start action are legible in plain English. | Q2, Q3 |
| 3. **Run** | Start `Map (1)` or `Scan (2)` and observe progress | Live progress and completed background updates stay readable without jumping the operator's cursor. | Q4 |
| 4. **Spot Disputed Finding** | Open `Review (3)` and inspect a finding | Tools vs. AI comparison, past-review history, and evidence are understandable without jargon. | Q1, Q3 |
| 5. **Confirm, Dismiss, or Correct AI** | Record a human decision or correction on a finding | Confirm, rule out (false alarm / defer), and correct-AI actions are directly labeled on screen and give clear confirmation feedback. | Q2, Q3, Q4 |
| 6. **Export Report** | Move to `Report (6)` and inspect or export | Report clearly separates findings from *What We Checked & Ruled Out* (audited scope, dismissed/deferred items, and operator corrections) with zero empty-section filler. | Q3, Q4 |

### Gate Verdict

- **Pass:** All 6 steps complete within 5 minutes with zero manual lookups, zero
  synthetic workarounds (Rule 1), and zero jargon violations (Rule 2).
- **Fail:** Any step forces the reviewer to consult docs, memorize a raw slash
  command, decode internal jargon, or work around a keybinding collision. Record
  the exact screen, step, and failed Polson question as a blocking UX bug before
  merging.

## Related Docs

- [TUI reference baseline](tui-reference-baseline.md)
- [CRAP-risk gate](crap-gate.md)
- [TUI DevEx audit journeys](../devex/tui-devex-audit-journeys.md)
