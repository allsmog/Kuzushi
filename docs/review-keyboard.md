# Review keyboard and palette

This page covers how the command palette exposes the primary Review,
Activity and Report actions. It describes current behavior only.

## Finding the primary actions

Open the palette and type the page name. Matching ignores case, so
`Review`, `review` and `REVIEW` all work. If the query exactly matches a
command label, that command ranks first.

| Query      | Command    | Effect shown in the palette                    | Enter in the palette          |
|------------|------------|------------------------------------------------|-------------------------------|
| `Review`   | `review`   | `[opens a view]`                               | Runs the command              |
| `Activity` | `activity` | `[opens a view]`                               | Runs the command              |
| `Report`   | `report`   | `[writes a file; Enter loads prompt to confirm]` | Loads `report` into the prompt |

`report` writes the engagement report and a receipt. In the palette, Enter
only loads the command into the prompt, so the export starts after a
second Enter at the prompt. To cancel, clear the prompt instead of
pressing Enter.

Other commands still show their normal descriptions. They have no effect
label yet, so a missing label does not mean the command is read-only.

## Escape and cancel

- Esc closes the palette and returns to the previous view. It does not
  load or run anything.
- Enter with no matches closes the palette and runs nothing.

## Known limitations

- Effect labels exist only for Review, Activity and Report.
- Closing the palette after a zero-result search does not yet restore the
  cursor and filter from before the search. That needs palette state that
  this change does not touch.
- The palette does not yet explain why an action is unavailable.
- Scan approval summaries (scope, provider, effects, reserved amount,
  unknown prices, remaining allowance) are not covered here and have not
  changed.
