//! Regression tests for the review board. All data is synthetic and offline.
use super::content::{format_minor, safe};
use super::state::{Flow, Tab};
use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use kuzushi_core::review_inputs::{Counter, OwnerFilter, SpendState};
use ratatui::backend::TestBackend;
use serde_json::{json, Value};

const INPUTS_EXAMPLE: &[u8] = include_bytes!("../../../../docs/examples/review-inputs.json");
const BOARD_EXAMPLE: &[u8] = include_bytes!("../../../../docs/examples/review-board.json");
const DIGEST: &str = "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed";

fn screen(board: &Board, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| board.draw(frame)).unwrap();
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn press(board: &mut Board, code: KeyCode) -> Flow {
    board.key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn manifest(basis: &str) -> Value {
    json!({"schema":"kuzushi.input-manifest/1","basis":basis,"dirty":false,
        "inclusionPolicy":{"state":"present","value":"v1"},
        "contextVersion":{"state":"present","value":"1"},
        "entries":[{"key":"src/a.rs","role":"source","locator":"src/a.rs",
            "digest":{"state":"present","value":{"domain":"sha256.raw-bytes","value":DIGEST}},
            "version":{"state":"not_recorded"}}]})
}

fn question(id: &str, objective: &str, declared: bool) -> Value {
    let requirements = declared.then(|| {
        json!([{"input":"src/a.rs","role":"source","expected":"present","evidence":"locator",
            "declaredBy":{"file":"q.json","line":3,"citedHelper":"check_a"}}])
    });
    json!({"id":id,"objective":objective,"owner":"team","component":"core",
        "finding":null,"requirements":requirements})
}

fn inputs_document(questions: Vec<Value>) -> Vec<u8> {
    json!({"format":"kuzushi.review-inputs/1","reviewed":manifest("r1"),"target":manifest("r2"),
        "questions":questions,"derivations":[],"changedInputs":[]})
    .to_string()
    .into_bytes()
}

#[test]
fn legacy_review_inputs_example_opens_with_unknown_counters() {
    let board = Board::from_bytes(INPUTS_EXAMPLE).unwrap();
    let progress = &board.model.progress;
    assert_eq!(progress.questions_reviewed, Counter::Unknown);
    assert_eq!(progress.components_inspected, Counter::Unknown);
    assert_eq!(progress.planned_work, Counter::Unknown);
    assert_eq!(progress.spending.state, SpendState::NotRecorded);
    assert!(!board.model.reviews_supplied);
    let text = screen(&board, 100, 24);
    assert!(text.contains("questions reviewed: unknown"), "{text}");
    assert!(text.contains("Q-1"), "{text}");
}

#[test]
fn legacy_format_rejects_board_only_sections() {
    let mut value: Value = serde_json::from_slice(INPUTS_EXAMPLE).unwrap();
    value["receipts"] = json!([]);
    let error = parse_document(value.to_string().as_bytes()).unwrap_err();
    assert!(error.to_string().contains(REVIEW_BOARD_FORMAT));
}

#[test]
fn board_example_shows_separate_denominators_failures_and_unknown_price() {
    let board = Board::from_bytes(BOARD_EXAMPLE).unwrap();
    let progress = &board.model.progress;
    assert_eq!(progress.components_inspected.label(), "3 of 3");
    assert_eq!(progress.questions_reviewed.label(), "3 of 4");
    assert_eq!(progress.failed_checks, vec!["C-4".to_owned()]);
    assert_eq!(progress.recovered_checks, vec!["C-2".to_owned()]);
    assert_eq!(progress.open_evidence, vec!["Q-4".to_owned()]);
    assert_eq!(progress.spending.state, SpendState::PriceUnknown);
    let text = screen(&board, 140, 30);
    assert!(text.contains("3 of 3 components inspected"), "{text}");
    assert!(text.contains("3 of 4 questions reviewed"), "{text}");
    assert!(text.contains("1 failed checks"), "{text}");
}

#[test]
fn unsupported_format_and_bad_json_fail_without_echoing_content() {
    let error = parse_document(br#"{"format":"secret-looking-value"}"#).unwrap_err();
    assert!(!format!("{error:#}").contains("secret-looking-value"));
    let error =
        parse_document(b"{\"format\": \"kuzushi.review-board/1\", \"zzz-marker\": 1}").unwrap_err();
    assert!(!format!("{error:#}").contains("zzz-marker"), "{error:#}");
    assert!(parse_document(&vec![b' '; MAX_BYTES_PLUS_ONE]).is_err());
}

const MAX_BYTES_PLUS_ONE: usize = 512 * 1024 + 1;

#[test]
fn duplicate_or_unknown_review_records_are_rejected() {
    let mut value: Value = serde_json::from_slice(BOARD_EXAMPLE).unwrap();
    value["reviews"] = json!([
        {"question":"Q-1","assigned":true,"decision":null,"evidence":0},
        {"question":"Q-1","assigned":true,"decision":null,"evidence":0}
    ]);
    assert!(parse_document(value.to_string().as_bytes()).is_err());
    value["reviews"] = json!([{"question":"Q-9","assigned":true,"decision":null,"evidence":0}]);
    assert!(parse_document(value.to_string().as_bytes()).is_err());
}

#[test]
fn tiny_screens_show_a_resize_message_instead_of_clipped_counters() {
    let board = Board::from_bytes(BOARD_EXAMPLE).unwrap();
    for (width, height) in [(1, 1), (20, 5), (39, 30), (80, 9)] {
        let text = screen(&board, width, height);
        assert!(!text.contains("of 4"), "{width}x{height}: {text}");
    }
    assert!(screen(&board, 39, 12).contains("Terminal"));
}

#[test]
fn every_tab_renders_at_minimum_and_large_sizes() {
    let mut board = Board::from_bytes(BOARD_EXAMPLE).unwrap();
    for tab in 0..Tab::ALL.len() {
        let digit = char::from(b'1' + tab as u8);
        press(&mut board, KeyCode::Char(digit));
        assert_eq!(board.state.tab, Tab::ALL[tab]);
        let small = screen(&board, view::MIN_WIDTH, view::MIN_HEIGHT);
        assert!(small.contains(Tab::ALL[tab].title()) || small.contains("Question"));
        let large = screen(&board, 240, 80);
        assert!(large.contains(Tab::ALL[tab].title()), "{large}");
    }
}

#[test]
fn wide_screens_show_detail_with_unknown_ownership_and_cited_helper() {
    let mut board = Board::from_bytes(BOARD_EXAMPLE).unwrap();
    press(&mut board, KeyCode::Char('5'));
    // Rows sort by question id; Q-3 has no owner.
    let mut found = false;
    for _ in 0..4 {
        let text = screen(&board, 160, 40);
        if text.contains("Owner: unknown ownership") {
            assert!(text.contains("Cited helper: session_guard"), "{text}");
            assert!(text.contains("Declared in: questions.json:34"), "{text}");
            found = true;
            break;
        }
        press(&mut board, KeyCode::Down);
    }
    assert!(found, "unknown ownership row was never shown");
    let narrow = screen(&board, 80, 40);
    assert!(!narrow.contains("Detail"), "{narrow}");
}

#[test]
fn document_text_cannot_inject_terminal_controls() {
    let hostile = "ok\u{1b}[2J\u{1b}]0;title\u{7}\u{202E}gnp.exe\r\nnext";
    let bytes = inputs_document(vec![question("Q-1", hostile, true)]);
    let board = Board::from_bytes(&bytes).unwrap();
    let text = screen(&board, 160, 30);
    for forbidden in ['\u{1b}', '\u{7}', '\u{202E}', '\r'] {
        assert!(
            !text.contains(forbidden),
            "{forbidden:?} reached the screen"
        );
    }
    assert!(text.contains('\u{FFFD}'));
    let long = "x".repeat(10_000);
    assert!(safe(&long).chars().count() <= 241);
}

#[test]
fn keyboard_navigation_clamps_and_ignores_releases() {
    let mut board = Board::from_bytes(BOARD_EXAMPLE).unwrap();
    for _ in 0..50 {
        press(&mut board, KeyCode::Down);
    }
    assert_eq!(board.state.selected, 3);
    press(&mut board, KeyCode::PageUp);
    assert_eq!(board.state.selected, 0);
    press(&mut board, KeyCode::End);
    assert_eq!(board.state.selected, 3);
    press(&mut board, KeyCode::Tab);
    assert_eq!(board.state.tab, Tab::Outstanding);
    assert_eq!(board.state.selected, 0);
    press(&mut board, KeyCode::BackTab);
    press(&mut board, KeyCode::BackTab);
    assert_eq!(board.state.tab, Tab::Dependencies);
    let release = KeyEvent::new_with_kind(
        KeyCode::Char('q'),
        KeyModifiers::NONE,
        KeyEventKind::Release,
    );
    assert_eq!(board.key(release), Flow::Continue);
    press(&mut board, KeyCode::Char('?'));
    assert!(screen(&board, 100, 30).contains("Help"));
    assert_eq!(press(&mut board, KeyCode::Char('j')), Flow::Continue);
    assert!(!board.state.help);
    assert_eq!(press(&mut board, KeyCode::Esc), Flow::Quit);
    let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert_eq!(board.key(ctrl_c), Flow::Quit);
}

#[test]
fn owner_component_and_change_filters_keep_unknown_ownership_reachable() {
    let mut board = Board::from_bytes(BOARD_EXAMPLE).unwrap();
    // Owners are ingest, reporting; the cycle then reaches unknown.
    press(&mut board, KeyCode::Char('o'));
    assert_eq!(board.state.tab, Tab::Dependencies);
    assert_eq!(
        board.state.filter.owner,
        OwnerFilter::Owner("ingest".to_owned())
    );
    press(&mut board, KeyCode::Char('o'));
    press(&mut board, KeyCode::Char('o'));
    assert_eq!(board.state.filter.owner, OwnerFilter::Unknown);
    let rows = board.model.dependencies(&board.state.filter).rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].question, "Q-3");
    press(&mut board, KeyCode::Char('o'));
    assert_eq!(board.state.filter.owner, OwnerFilter::Any);

    press(&mut board, KeyCode::Char('c'));
    assert_eq!(board.state.filter.component.as_deref(), Some("auth"));
    press(&mut board, KeyCode::Char('c'));
    assert_eq!(board.state.filter.component.as_deref(), Some("export"));
    let text = screen(&board, 120, 30);
    // Q-4 is in `export` and has no declaration, so coverage is unknown.
    assert!(text.contains("unknown, no declaration for Q-4"), "{text}");

    press(&mut board, KeyCode::Char('r'));
    press(&mut board, KeyCode::Char('x'));
    assert_eq!(
        board.state.filter.change,
        Some(kuzushi_core::review_inputs::ChangeState::Changed)
    );
    let changed = board.model.dependencies(&board.state.filter).rows;
    assert!(changed.iter().all(|row| row.input == "src/helper.rs"));
    assert_eq!(changed.len(), 2);
}

#[test]
fn empty_states_say_why_nothing_is_listed() {
    let matched = inputs_document(vec![question("Q-1", "Check a", true)]);
    let mut board = Board::from_bytes(&matched).unwrap();
    // Same digest on both sides: nothing outstanding.
    press(&mut board, KeyCode::Char('2'));
    assert!(screen(&board, 120, 30).contains("No outstanding requirements"));
    press(&mut board, KeyCode::Char('3'));
    assert!(screen(&board, 120, 30).contains("No coverage plan supplied"));
    press(&mut board, KeyCode::Char('4'));
    assert!(screen(&board, 120, 30).contains("this is not a zero cost"));
    press(&mut board, KeyCode::Char('x'));
    assert!(screen(&board, 120, 30).contains("No declared dependencies match"));

    let undeclared = inputs_document(vec![question("Q-1", "Check a", false)]);
    let mut board = Board::from_bytes(&undeclared).unwrap();
    press(&mut board, KeyCode::Char('2'));
    assert!(screen(&board, 120, 30).contains("no declaration, coverage unknown"));
    press(&mut board, KeyCode::Char('5'));
    assert!(screen(&board, 120, 30).contains("unknown, no declaration for Q-1"));
}

#[test]
fn minor_amounts_format_without_floating_point() {
    assert_eq!(format_minor(125, 2), "1.25");
    assert_eq!(format_minor(5, 2), "0.05");
    assert_eq!(format_minor(7, 0), "7");
    assert_eq!(format_minor(1, 30), "1e-30");
}
