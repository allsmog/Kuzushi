use super::{keybinds, screen_footer, screen_status, ScreenFooter, ScreenStatus};
use crate::app::{PaletteEntry, PaletteEntryKind};
use crate::ShellApp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PaletteSpace {
    Setup,
    Map,
    Scan,
    Review,
    Prove,
    Fix,
    Report,
    DrawersAndTools,
}

impl PaletteSpace {
    pub(crate) const ORDER: [PaletteSpace; 8] = [
        PaletteSpace::Setup,
        PaletteSpace::Map,
        PaletteSpace::Scan,
        PaletteSpace::Review,
        PaletteSpace::Prove,
        PaletteSpace::Fix,
        PaletteSpace::Report,
        PaletteSpace::DrawersAndTools,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Setup => "Setup",
            Self::Map => "Map (1)",
            Self::Scan => "Scan (2)",
            Self::Review => "Review (3)",
            Self::Prove => "Prove (4)",
            Self::Fix => "Fix (5)",
            Self::Report => "Report (6)",
            Self::DrawersAndTools => "Drawers & Tools",
        }
    }

    pub(crate) fn matches_query(self, query: &str) -> bool {
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return false;
        }
        self.label().to_ascii_lowercase().contains(&needle)
            || self
                .search_keywords()
                .iter()
                .any(|keyword| keyword.contains(&needle))
    }

    fn search_keywords(self) -> &'static [&'static str] {
        match self {
            Self::Setup => &["setup", "target", "model", "auth", "config"],
            Self::Map => &["map", "1", "threats", "context", "recon"],
            Self::Scan => &["scan", "2", "hunt", "batch", "tasks"],
            Self::Review => &["review", "3", "findings", "triage", "dismiss"],
            Self::Prove => &["prove", "4", "verify", "proof"],
            Self::Fix => &["fix", "5", "patch", "remediate"],
            Self::Report => &["report", "6", "export", "handoff"],
            Self::DrawersAndTools => &["drawers", "tools", "modules", "logs", "help"],
        }
    }
}

pub(crate) fn palette_space_for_entry(entry: &PaletteEntry) -> PaletteSpace {
    match entry.kind {
        PaletteEntryKind::Command => space_for_command(&entry.label),
        PaletteEntryKind::Tool | PaletteEntryKind::Module => space_for_tool_or_module(&entry.label),
    }
}

pub(crate) fn palette_space_label(entry: &PaletteEntry) -> &'static str {
    palette_space_for_entry(entry).label()
}

pub(crate) fn palette_entries_by_space(
    entries: &[PaletteEntry],
) -> Vec<(PaletteSpace, Vec<PaletteEntry>)> {
    PaletteSpace::ORDER
        .into_iter()
        .filter_map(|space| {
            let grouped = entries
                .iter()
                .filter(|entry| palette_space_for_entry(entry) == space)
                .cloned()
                .collect::<Vec<_>>();
            (!grouped.is_empty()).then_some((space, grouped))
        })
        .collect()
}

fn space_for_command(command: &str) -> PaletteSpace {
    let normalized = command.trim();
    if normalized.starts_with("findings export") {
        return PaletteSpace::Report;
    }
    if normalized.starts_with("recon:") {
        return PaletteSpace::Map;
    }
    let head = normalized.split_whitespace().next().unwrap_or(normalized);
    space_for_command_head(head)
}

fn space_for_command_head(head: &str) -> PaletteSpace {
    match head {
        "setup" | "quickstart" | "target" | "auth" | "provider" | "backend" | "model"
        | "config" | "permissions" | "doctor" | "workspace" | "scopes" | "boot" | "update" => {
            PaletteSpace::Setup
        }
        "map" | "threats" | "context" | "project" | "aim" | "kb" | "attach" | "files"
        | "detach" | "reparse" | "recommend" | "recommendations" => PaletteSpace::Map,
        "scan" | "full" | "demo" | "run" | "queue" | "batch" | "campaign" | "coverage"
        | "tasks" | "task" | "strategy" | "jobs" | "runs" | "replay" | "trace" | "activity"
        | "pause" | "cancel" | "resume" | "retry" | "plan" | "autonomy" | "options" | "set"
        | "setg" | "unset" | "unsetg" => PaletteSpace::Scan,
        _ => space_for_late_stage_command_head(head),
    }
}

fn space_for_late_stage_command_head(head: &str) -> PaletteSpace {
    match head {
        "review" | "findings" | "open" | "decision" | "dismiss" | "suppress" | "component"
        | "relationships" | "goals" | "lessons" | "groups" | "worklist" | "answers" | "ask"
        | "yes" | "no" | "workbench" => PaletteSpace::Review,
        "prove" | "verify" | "proof" => PaletteSpace::Prove,
        "fix" | "patch" => PaletteSpace::Fix,
        "report" | "handoff" | "story" => PaletteSpace::Report,
        _ => PaletteSpace::DrawersAndTools,
    }
}

fn space_for_tool_or_module(label: &str) -> PaletteSpace {
    let prefix = label.split(':').next().unwrap_or(label);
    match prefix {
        "threat-model"
        | "context"
        | "attack-surface"
        | "recon"
        | "repository-inventory"
        | "module-recommender"
        | "x-ray" => PaletteSpace::Map,
        "sast"
        | "secret-scan"
        | "dep-hygiene"
        | "iac-scan"
        | "license-scan"
        | "sbom-scan"
        | "taint-iris-next"
        | "systems-hunt"
        | "carlini-threat-hunt"
        | "whitebox-static" => PaletteSpace::Scan,
        "triage" => PaletteSpace::Review,
        "verify" => PaletteSpace::Prove,
        "patch" => PaletteSpace::Fix,
        "report" | "pr-comment" => PaletteSpace::Report,
        _ => PaletteSpace::DrawersAndTools,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandPaletteModel {
    pub(crate) status: ScreenStatus,
    pub(crate) rows: Vec<PaletteRow>,
    pub(crate) footer: ScreenFooter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PaletteRow {
    Query(String),
    Summary(String),
    Section(&'static str),
    Match {
        label: String,
        kind: &'static str,
        description: String,
        hint: String,
        selected: bool,
    },
    Empty(String),
    Guidance(String),
    Blank,
}

pub(crate) fn command_palette_model(app: &ShellApp) -> CommandPaletteModel {
    CommandPaletteModel {
        status: screen_status(app, "palette"),
        rows: default_rows(app),
        footer: default_footer(app),
    }
}

fn default_rows(app: &ShellApp) -> Vec<PaletteRow> {
    let query = app.router.command_palette().query();
    let matches = app.palette_matches();
    let cursor = app
        .router
        .command_palette()
        .cursor()
        .min(matches.len().saturating_sub(1));
    let window_start = cursor.saturating_sub(6);
    let browsing = query.is_empty();
    let mut rows = palette_header_rows(query, &matches, browsing);
    rows.extend(palette_entry_rows(&matches, cursor, window_start, browsing));
    if matches.is_empty() {
        rows.push(PaletteRow::Empty("no matching commands".to_string()));
    }
    rows.extend(palette_guidance_rows());
    rows
}

fn palette_header_rows(query: &str, matches: &[PaletteEntry], browsing: bool) -> Vec<PaletteRow> {
    let mut rows = vec![
        PaletteRow::Query(query.to_string()),
        PaletteRow::Summary(palette_match_count_row(matches, query)),
        PaletteRow::Blank,
    ];
    if !browsing {
        // Filtered results are rank-ordered, so a single flat section is
        // honest; browsing gets per-category sections instead.
        rows.push(PaletteRow::Section("MATCHES"));
    }
    rows
}

fn palette_entry_rows(
    matches: &[PaletteEntry],
    cursor: usize,
    window_start: usize,
    browsing: bool,
) -> Vec<PaletteRow> {
    let mut rows = Vec::new();
    let mut current_section: Option<&'static str> = None;
    for (index, entry) in matches.iter().enumerate().skip(window_start).take(7) {
        if browsing && current_section != Some(entry.category) {
            current_section = Some(entry.category);
            rows.push(PaletteRow::Section(entry.category));
        }
        rows.push(PaletteRow::Match {
            label: entry.label.clone(),
            kind: entry.kind.label(),
            description: format!("[{}] {}", palette_space_label(entry), entry.description),
            hint: entry.hint.clone(),
            selected: index == cursor,
        });
    }
    rows
}

fn palette_guidance_rows() -> Vec<PaletteRow> {
    vec![
        PaletteRow::Blank,
        PaletteRow::Guidance(
            "Enter run/load · ↑/↓ move · Esc close · Setup · 1 Map · 2 Scan · 3 Review · 4 Prove · 5 Fix · 6 Report · Drawers & Tools"
                .to_string(),
        ),
    ]
}

fn palette_match_count_row(matches: &[PaletteEntry], query: &str) -> String {
    let match_count = matches.len();
    let shown = match_count.min(7);
    let matched_spaces = matching_palette_spaces(query);
    if !matched_spaces.is_empty() {
        return format!(
            "  matches {match_count}  ·  shown {shown}  ·  spaces: {}",
            matched_spaces.join(", ")
        );
    }
    let space_count = palette_entries_by_space(matches).len();
    format!("  matches {match_count}  ·  shown {shown}  ·  {space_count} spaces (Setup, 1-6, Drawers & Tools)")
}

fn matching_palette_spaces(query: &str) -> Vec<&'static str> {
    PaletteSpace::ORDER
        .into_iter()
        .filter(|space| space.matches_query(query))
        .map(PaletteSpace::label)
        .collect()
}

fn default_footer(app: &ShellApp) -> ScreenFooter {
    let stage = format!(
        "palette · \"{}\" · {} commands",
        app.router.command_palette().query(),
        app.palette_entry_count()
    );
    let binds = keybinds(&[("↑/↓", "match"), ("enter", "load"), ("Esc", "close")]);
    screen_footer(app, stage, binds, Some("palette"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuzushi_core::V2Config;

    #[test]
    fn recon_query_includes_ranked_tool_and_module_entries() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        for ch in "recon".chars() {
            app.palette_input(ch);
        }

        let matches = app.palette_matches();
        assert!(matches
            .iter()
            .any(|entry| entry.kind.label() == "tool" && entry.label == "recon:import"));
        assert!(matches
            .iter()
            .any(|entry| entry.kind.label() == "module" && entry.label == "recon"));
        assert!(matches
            .first()
            .is_some_and(|entry| entry.label.to_ascii_lowercase().starts_with("recon")));
    }

    #[test]
    fn palette_omits_labs_while_exact_dispatch_stays_registered() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();

        let matches = app.palette_matches();
        assert!(matches.iter().all(|entry| entry.label != "fuzz"));
        assert!(matches.iter().all(|entry| entry.label != "fuzz:run"));
        assert!(app.registry().resolve_tool("fuzz:run").is_some());
    }

    #[test]
    fn selected_palette_row_stays_windowed_and_has_non_color_marker() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        for _ in 0..14 {
            app.palette_move(1);
        }

        let model = command_palette_model(&app);
        let selected = model
            .rows
            .iter()
            .filter(|row| matches!(row, PaletteRow::Match { selected: true, .. }))
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1, "{:?}", model.rows);
    }

    #[test]
    fn accepting_a_zero_arg_command_executes_it_directly() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        for ch in "help".chars() {
            app.palette_input(ch);
        }

        app.accept_palette();

        assert_eq!(app.shell_view(), crate::ShellView::Help);
        assert!(app.input().is_empty(), "execute must not load the prompt");
    }

    #[test]
    fn accepting_an_arg_taking_entry_loads_the_prompt_instead() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        for ch in "recon:import".chars() {
            app.palette_input(ch);
        }
        let selected = app.palette_matches()[0].clone();
        assert!(selected.label.starts_with("recon:import"));
        assert!(!selected.executes, "arg-taking entries must not execute");

        app.accept_palette();

        assert_ne!(app.shell_view(), crate::ShellView::CommandPalette);
        assert!(app.input().starts_with("recon:import"));
    }

    #[test]
    fn browsing_groups_matches_under_category_sections() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();

        let model = command_palette_model(&app);
        assert!(
            model
                .rows
                .iter()
                .any(|row| matches!(row, PaletteRow::Section("NAVIGATION"))),
            "{:?}",
            model.rows
        );
    }

    #[test]
    fn filtered_matches_stay_flat_and_rank_ordered() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        app.palette_input('h');

        let model = command_palette_model(&app);
        assert!(model
            .rows
            .iter()
            .all(|row| !matches!(row, PaletteRow::Section("NAVIGATION"))));
    }

    #[test]
    fn help_row_advertises_its_shortest_alias() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        for ch in "help".chars() {
            app.palette_input(ch);
        }

        let matches = app.palette_matches();
        let help = matches
            .iter()
            .find(|entry| entry.label == "help")
            .expect("help entry");
        assert_eq!(help.hint, "h");
    }

    #[test]
    fn palette_entries_snapshot_once_at_open() {
        let mut app = ShellApp::new(V2Config::default(), None);
        assert_eq!(app.palette_entry_count(), 0, "no snapshot before open");

        app.open_command_palette();
        assert!(app.palette_entry_count() > 0);
    }

    #[test]
    fn palette_space_labels_cover_six_spaces_setup_and_drawers() {
        let labels = PaletteSpace::ORDER
            .into_iter()
            .map(PaletteSpace::label)
            .collect::<Vec<_>>();
        assert_eq!(
            labels,
            vec![
                "Setup",
                "Map (1)",
                "Scan (2)",
                "Review (3)",
                "Prove (4)",
                "Fix (5)",
                "Report (6)",
                "Drawers & Tools",
            ]
        );
    }

    #[test]
    fn palette_space_maps_commands_into_six_space_mental_model() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        let entries = app.palette_matches();
        let lookup = |label: &str| {
            let entry = entries
                .iter()
                .find(|entry| entry.label == label || entry.label.starts_with(label))
                .unwrap_or_else(|| panic!("missing palette entry {label}"));
            palette_space_label(entry)
        };

        assert_eq!(lookup("setup"), "Setup");
        assert_eq!(lookup("auth"), "Setup");
        assert_eq!(lookup("map"), "Map (1)");
        assert_eq!(lookup("threats"), "Map (1)");
        assert_eq!(lookup("scan"), "Scan (2)");
        assert_eq!(lookup("review"), "Review (3)");
        assert_eq!(lookup("findings export"), "Report (6)");
        assert_eq!(lookup("prove"), "Prove (4)");
        assert_eq!(lookup("fix"), "Fix (5)");
        assert_eq!(lookup("report"), "Report (6)");
        assert_eq!(lookup("help"), "Drawers & Tools");
    }

    #[test]
    fn palette_entries_by_space_preserves_order_and_all_entries() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        let entries = app.palette_matches();
        let grouped = palette_entries_by_space(&entries);

        let total: usize = grouped.iter().map(|(_, items)| items.len()).sum();
        assert_eq!(total, entries.len());
        let spaces = grouped.iter().map(|(space, _)| *space).collect::<Vec<_>>();
        assert_eq!(spaces, PaletteSpace::ORDER.to_vec());
    }

    #[test]
    fn palette_match_rows_display_plain_english_space_prefix_and_query_hint() {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.open_command_palette();
        for ch in "report".chars() {
            app.palette_input(ch);
        }

        let model = command_palette_model(&app);
        assert!(model
            .rows
            .iter()
            .any(|row| matches!(row, PaletteRow::Summary(text) if text.contains("Report (6)"))));
        assert!(model.rows.iter().any(|row| matches!(
            row,
            PaletteRow::Match {
                label,
                description,
                ..
            } if label == "report" && description.starts_with("[Report (6)] ")
        )));
    }

    #[test]
    fn palette_space_matches_query_supports_plain_english_and_numbers() {
        assert!(PaletteSpace::Map.matches_query("1"));
        assert!(PaletteSpace::Map.matches_query("map"));
        assert!(PaletteSpace::Review.matches_query("review"));
        assert!(PaletteSpace::Review.matches_query("3"));
        assert!(PaletteSpace::DrawersAndTools.matches_query("drawers"));
        assert!(PaletteSpace::DrawersAndTools.matches_query("tools"));
        assert!(!PaletteSpace::Setup.matches_query(""));
    }
}
