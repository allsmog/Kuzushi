//! Plain text content for each tab. Every document string passes through
//! `safe` before it reaches the terminal.
use super::model::{label, BoardModel};
use super::state::{BoardState, Tab};
use kuzushi_core::review_inputs::{
    CellView, CoverageState, DeclarationCoverage, DeclaredDependency, SpendState,
};

/// Longest single document value shown, in characters.
const MAX_DISPLAY_CHARS: usize = 240;

/// Replace control, escape and bidirectional override characters so a
/// document value can never move the cursor, recolor or reorder the screen.
pub fn safe(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_DISPLAY_CHARS * 4));
    for (count, character) in value.chars().enumerate() {
        if count >= MAX_DISPLAY_CHARS {
            out.push('…');
            break;
        }
        let unsafe_char = character.is_control()
            || matches!(character, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}');
        out.push(if unsafe_char { '\u{FFFD}' } else { character });
    }
    out
}

fn or_unknown(value: Option<&String>, absent: &str) -> String {
    value.map_or_else(|| absent.to_owned(), |text| safe(text))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TabContent {
    /// Always-visible facts above the list, such as counters and failures.
    pub summary: Vec<String>,
    pub rows: Vec<String>,
    /// Shown when `rows` is empty.
    pub empty: String,
    /// Full detail for the selected row, for the side pane.
    pub detail: Vec<String>,
}

pub fn tab_content(model: &BoardModel, state: &BoardState) -> TabContent {
    match state.tab {
        Tab::Questions => questions(model, state.selected),
        Tab::Outstanding => outstanding(model),
        Tab::Coverage => coverage(model, state.selected),
        Tab::Spending => spending(model),
        Tab::Dependencies => dependencies(model, state),
    }
}

pub fn headline(model: &BoardModel) -> String {
    let progress = &model.progress;
    let mut parts = vec![
        progress.components_inspected.phrase("components inspected"),
        progress.questions_reviewed.phrase("questions reviewed"),
        progress.planned_work.phrase("planned cells done"),
    ];
    if !progress.failed_checks.is_empty() {
        parts.push(format!("{} failed checks", progress.failed_checks.len()));
    }
    parts.join(" | ")
}

fn questions(model: &BoardModel, selected: usize) -> TabContent {
    let undeclared = model.assessments.iter().filter(|a| !a.declared).count();
    let mut summary = vec![format!(
        "{} questions, {} without a declaration. Basis {} -> {}.",
        model.assessments.len(),
        undeclared,
        safe(&model.reviewed_basis),
        safe(&model.target_basis)
    )];
    summary.push(format!(
        "Supported properties: {}. Open evidence without review: {}.",
        model.progress.supported_properties.label(),
        list_or(
            &model.progress.open_evidence,
            "none",
            model.reviews_supplied
        )
    ));
    let rows = model
        .assessments
        .iter()
        .map(|a| {
            format!(
                "{}  [{}] need {}  {}",
                safe(&a.question),
                label(&a.support),
                label(&a.need),
                safe(&a.objective)
            )
        })
        .collect();
    let detail = model
        .assessments
        .get(selected)
        .zip(model.questions.get(selected))
        .map(|(a, q)| {
            vec![
                format!("Question {}", safe(&a.question)),
                format!("Objective: {}", safe(&a.objective)),
                format!("State: {}", label(&a.objective_state)),
                format!(
                    "Owner: {}",
                    or_unknown(q.owner.as_ref(), "unknown ownership")
                ),
                format!("Component: {}", or_unknown(q.component.as_ref(), "unknown")),
                format!("Finding: {}", or_unknown(a.finding.as_ref(), "none linked")),
                format!(
                    "Declared: {}",
                    if a.declared {
                        "yes"
                    } else {
                        "no, coverage unknown"
                    }
                ),
                format!("Requirements: {}", a.requirements.len()),
                format!("Alignment: {}", label(&a.alignment)),
                format!("Support: {}. Need: {}.", label(&a.support), label(&a.need)),
                format!("Reasons recorded: {}", a.reasons.len()),
            ]
        })
        .unwrap_or_default();
    TabContent {
        summary,
        rows,
        empty: "No questions declared.".to_owned(),
        detail,
    }
}

fn list_or(items: &[String], empty: &str, known: bool) -> String {
    if !known {
        return "unknown (no review records supplied)".to_owned();
    }
    if items.is_empty() {
        return empty.to_owned();
    }
    items
        .iter()
        .map(|item| safe(item))
        .collect::<Vec<_>>()
        .join(", ")
}

fn outstanding(model: &BoardModel) -> TabContent {
    let affected = &model.affected;
    let mut summary = vec![format!(
        "Declared changes reach {} questions{}.",
        affected.affected.len(),
        if affected.truncated {
            " (walk truncated, more may be affected)"
        } else {
            ""
        }
    )];
    if !affected.unknown_inputs.is_empty() {
        summary.push(format!(
            "Unmapped inputs. Inspect all questions: {}",
            list_or(&affected.unknown_inputs, "none", true)
        ));
    }
    if !affected.undeclared_questions.is_empty() {
        summary.push(format!(
            "Questions without declarations cannot be traced: {}",
            list_or(&affected.undeclared_questions, "none", true)
        ));
    }
    let rows = model
        .outstanding
        .iter()
        .map(|row| {
            format!(
                "{}  {}  {}",
                safe(&row.question),
                row.input
                    .as_deref()
                    .map_or_else(|| "(no declaration)".to_owned(), safe),
                safe(&row.state)
            )
        })
        .collect();
    TabContent {
        summary,
        rows,
        empty: "No outstanding requirements. Every declared input matched the reviewed basis."
            .to_owned(),
        detail: Vec::new(),
    }
}

fn coverage(model: &BoardModel, selected: usize) -> TabContent {
    let progress = &model.progress;
    let scope_note = if model.components_supplied {
        ""
    } else {
        " (no component scope supplied)"
    };
    let mut summary = vec![format!(
        "Components inspected: {}{scope_note}. Planned work: {}.",
        progress.components_inspected.label(),
        progress.planned_work.label()
    )];
    summary.push(format!(
        "Failed checks: {}",
        list_or(&progress.failed_checks, "none", true)
    ));
    if !progress.recovered_checks.is_empty() {
        summary.push(format!(
            "Recovered after failure: {}",
            list_or(&progress.recovered_checks, "none", true)
        ));
    }
    let (rows, detail, empty) = match &model.coverage {
        CoverageState::PlanMissing { attempts } => (
            Vec::new(),
            Vec::new(),
            format!(
                "No coverage plan supplied. Planned work is unknown ({attempts} attempts recorded)."
            ),
        ),
        CoverageState::Projected(projection) => {
            summary.push(format!(
                "Plan {}. Exclusions: {}. Repeated: {}. Orphan attempts: {}. Invalid cells: {}.",
                safe(&projection.plan),
                projection.exclusions.label(),
                projection.repeated.len(),
                projection.orphan_attempts.len(),
                if projection.invalid_cells.is_empty() {
                    "none".to_owned()
                } else {
                    list_or(&projection.invalid_cells, "none", true)
                }
            ));
            let rows = projection.cells.iter().map(cell_row).collect();
            let detail = projection
                .cells
                .get(selected)
                .map(cell_detail)
                .unwrap_or_default();
            (rows, detail, "The coverage plan has no cells.".to_owned())
        }
    };
    TabContent {
        summary,
        rows,
        empty,
        detail,
    }
}

fn cell_row(view: &CellView) -> String {
    format!(
        "{}  {}  {}  [{}] {}  attempts {}",
        safe(&view.cell.id),
        or_unknown(view.cell.component.as_ref(), "no component"),
        safe(&view.cell.check),
        label(&view.cell.role),
        label(&view.status),
        view.attempts.len()
    )
}

fn cell_detail(view: &CellView) -> Vec<String> {
    let mut lines = vec![
        format!("Cell {}", safe(&view.cell.id)),
        format!("Subject: {}", safe(&view.cell.subject)),
        format!("Check: {}", safe(&view.cell.check)),
        format!("Configuration: {}", safe(&view.cell.configuration)),
        format!("Basis: {}", safe(&view.cell.basis)),
        format!("Status: {}", label(&view.status)),
        "Attempts (all kept):".to_owned(),
    ];
    lines.extend(view.attempts.iter().map(|attempt| {
        format!(
            "  #{} {} {} receipt {}",
            attempt.sequence,
            safe(&attempt.id),
            label(&attempt.outcome),
            or_unknown(attempt.receipt.as_ref(), "none")
        )
    }));
    lines
}

/// Format an integer minor amount with its scale, without floating point.
pub fn format_minor(units: u64, scale: u8) -> String {
    if scale == 0 {
        return units.to_string();
    }
    if scale > 19 {
        return format!("{units}e-{scale}");
    }
    let digits = format!("{units:0>width$}", width = usize::from(scale) + 1);
    let split = digits.len() - usize::from(scale);
    format!("{}.{}", &digits[..split], &digits[split..])
}

fn spending(model: &BoardModel) -> TabContent {
    let spend = &model.progress.spending;
    let state = match spend.state {
        SpendState::NotRecorded => {
            "not recorded. No receipts were supplied; this is not a zero cost"
        }
        SpendState::Known => "known from recorded receipts",
        SpendState::PriceUnknown => {
            "unknown. At least one receipt has no price; totals are partial"
        }
        SpendState::Conflicting => "conflicting. Conflicting receipts are excluded from totals",
    };
    let mut summary = vec![
        format!("Spending: {state}."),
        format!(
            "Unique receipts: {}. Duplicate deliveries collapsed: {}.",
            spend.receipts, spend.duplicate_deliveries
        ),
    ];
    if !spend.unpriced.is_empty() {
        summary.push(format!(
            "Unpriced: {}",
            list_or(&spend.unpriced, "none", true)
        ));
    }
    if !spend.conflicting.is_empty() {
        summary.push(format!(
            "Conflicting: {}",
            list_or(&spend.conflicting, "none", true)
        ));
    }
    let partial = if spend.state == SpendState::Known {
        ""
    } else {
        " (partial)"
    };
    let rows = spend
        .totals
        .iter()
        .map(|total| {
            format!(
                "{} {}{partial}",
                safe(&total.currency),
                format_minor(total.units, total.scale)
            )
        })
        .collect();
    TabContent {
        summary,
        rows,
        empty: "No priced totals.".to_owned(),
        detail: Vec::new(),
    }
}

fn dependencies(model: &BoardModel, state: &BoardState) -> TabContent {
    let list = model.dependencies(&state.filter);
    let coverage = match &list.coverage {
        DeclarationCoverage::Declared { questions } => {
            format!("declared for all {questions} matching questions")
        }
        DeclarationCoverage::Unknown { undeclared } => format!(
            "unknown, no declaration for {}",
            list_or(undeclared, "none", true)
        ),
    };
    let change = state
        .filter
        .change
        .map_or_else(|| "any".to_owned(), |change| label(&change));
    let summary = vec![
        format!(
            "Filter component: {} | owner: {} | change: {}",
            state
                .filter
                .component
                .as_deref()
                .map_or_else(|| "any".to_owned(), safe),
            safe(&state.owner_label()),
            change
        ),
        format!(
            "Showing {} of {} declared rows.",
            list.rows.len(),
            list.unfiltered_rows
        ),
        format!("Dependency coverage: {coverage}."),
    ];
    let rows = list.rows.iter().map(dependency_row).collect();
    let detail = list
        .rows
        .get(state.selected)
        .map(dependency_detail)
        .unwrap_or_default();
    TabContent {
        summary,
        rows,
        empty: "No declared dependencies match this filter. Press r to reset.".to_owned(),
        detail,
    }
}

fn dependency_row(row: &DeclaredDependency) -> String {
    format!(
        "{}  {}  [{}] owner {}  {}",
        safe(&row.question),
        safe(&row.input),
        label(&row.role),
        or_unknown(row.owner.as_ref(), "unknown"),
        label(&row.change)
    )
}

fn dependency_detail(row: &DeclaredDependency) -> Vec<String> {
    let line = row
        .declared_by
        .line
        .map_or_else(String::new, |line| format!(":{line}"));
    vec![
        format!("Question {}", safe(&row.question)),
        format!("Input: {}", safe(&row.input)),
        format!("Role: {}", label(&row.role)),
        format!(
            "Component: {}",
            or_unknown(row.component.as_ref(), "unknown")
        ),
        format!(
            "Owner: {}",
            or_unknown(row.owner.as_ref(), "unknown ownership")
        ),
        format!("Change: {}", label(&row.change)),
        format!("Declared in: {}{line}", safe(&row.declared_by.file)),
        format!(
            "Cited helper: {}",
            or_unknown(row.declared_by.cited_helper.as_ref(), "none cited")
        ),
    ]
}
