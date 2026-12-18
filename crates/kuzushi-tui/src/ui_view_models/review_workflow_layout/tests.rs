use super::*;

#[test]
fn six_design_sizes_select_their_documented_tiers() {
    let expected = [
        ((40, 12), ReviewLayoutTier::Card),
        ((60, 20), ReviewLayoutTier::Rows),
        ((80, 24), ReviewLayoutTier::Split),
        ((96, 89), ReviewLayoutTier::Tall),
        ((120, 36), ReviewLayoutTier::Wide),
        ((160, 48), ReviewLayoutTier::Triple),
    ];
    for ((columns, rows), tier) in expected {
        assert_eq!(review_layout(columns, rows).tier, tier, "{columns}x{rows}");
    }
}

#[test]
fn below_the_floor_the_layout_asks_for_a_resize() {
    for (columns, rows) in [(35, 24), (80, 9), (0, 0), (20, 5)] {
        assert_eq!(
            review_layout(columns, rows).tier,
            ReviewLayoutTier::TooSmall
        );
    }
}

#[test]
fn compact_card_keeps_two_action_rows_and_a_body() {
    let layout = review_layout(40, 12);
    assert_eq!(layout.footer_rows, 2);
    assert_eq!(layout.body_rows, 8);
    assert_eq!(layout.queue_width, 0);
}

#[test]
fn split_panes_meet_their_content_minima() {
    for (columns, rows) in [(80, 24), (96, 89), (120, 36), (160, 48), (77, 30)] {
        let layout = review_layout(columns, rows);
        assert!(!layout.tier.is_single_pane(), "{columns}x{rows}");
        assert!(layout.queue_width >= QUEUE_MIN);
        assert!(layout.detail_width() >= DETAIL_MIN, "{columns}x{rows}");
        let used = layout.queue_width + layout.detail_width() + layout.context_width;
        assert!(used < columns, "{columns}x{rows}");
    }
}

#[test]
fn triple_requires_both_width_and_height() {
    assert_eq!(review_layout(160, 30).tier, ReviewLayoutTier::Wide);
    assert!(review_layout(160, 48).context_width >= CONTEXT_MIN);
}

#[test]
fn fit_width_counts_cells_and_respects_grapheme_boundaries() {
    assert_eq!(fit_width("abc", 3), "abc");
    assert_eq!(fit_width("abcdef", 4), "abc…");
    // Double-width glyphs never split; the ellipsis fits inside the budget.
    let fitted = fit_width("漢字漢字", 5);
    assert_eq!(fitted, "漢字…");
    assert!(UnicodeWidthStr::width(fitted.as_str()) <= 5);
    // Combining marks stay attached to their base character.
    let combining = "e\u{301}e\u{301}e\u{301}";
    assert_eq!(fit_width(combining, 2), "e\u{301}…");
    assert_eq!(fit_width("anything", 0), "");
}

#[test]
fn wrap_width_never_exceeds_the_row_budget() {
    let rows = wrap_width("src/very/long/path/漢字/defaults.rs:8", 7);
    assert!(rows.len() > 1);
    for row in rows {
        assert!(UnicodeWidthStr::width(row.as_str()) <= 7, "{row}");
    }
    assert!(wrap_width("x", 0).is_empty());
}

#[test]
fn wrap_width_breaks_between_words_when_it_can() {
    assert_eq!(
        wrap_width("Headers do not count.", 10),
        ["Headers do", "not count."]
    );
    assert_eq!(wrap_width("", 10), [""]);
}

#[test]
fn pad_width_produces_exact_cell_counts() {
    assert_eq!(UnicodeWidthStr::width(pad_width("漢", 5).as_str()), 5);
    assert_eq!(UnicodeWidthStr::width(pad_width("漢字漢字", 5).as_str()), 5);
}
