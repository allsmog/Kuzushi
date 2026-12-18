//! KZ-21 immutable graph refs, KZ-22 shared origin, KZ-23 scoped contradictions.
use super::fixtures::strings;
use crate::findings::assess_case::{
    assess_case, Assessment, CaseFacts, CasePolicy, ComparedTarget, EvidenceKind, EvidenceNode,
    InputComparison, InputStatus, PropertyQuestion, ReasonCode, RecordedSourceStatus, Support,
    TargetComparison,
};
use crate::review_inputs::{
    map_graph, resolve_scoped_contradictions, trace_lineage, Assertion, BindingGap, ClaimScope,
    DigestRef, EdgeKind, EndpointState, LegacyGraphEdge, LegacyGraphNode, LineageRecord,
    OccurrenceKey, Polarity, PriorDecision, ScopeState, ScopedClaim, SubjectBinding,
};

const BASIS: &str = "snapshot-r18";

fn assess(evidence: Vec<EvidenceNode>) -> Assessment {
    let facts = CaseFacts {
        decision: None,
        recorded_source: RecordedSourceStatus::NoDecision,
        target: TargetComparison::Compared(ComparedTarget {
            target_id: BASIS.to_owned(),
            dirty: Some(false),
            requirements_declared: true,
            inputs: vec![InputComparison {
                input: "src/helper.rs".to_owned(),
                status: InputStatus::Changed,
            }],
            undeclared_change: false,
            context_caution: false,
        }),
        checkout: TargetComparison::NotRequested,
        question: Some(PropertyQuestion {
            id: "Q-1".to_owned(),
            expected_count: 0,
        }),
        evidence,
    };
    assess_case(&facts, &CasePolicy::v1())
}

fn node(id: &str, path: Option<&str>, range: Option<(u64, u64)>) -> LegacyGraphNode {
    LegacyGraphNode {
        legacy_id: id.to_owned(),
        kind: "span".to_owned(),
        path: path.map(str::to_owned),
        blob: Some(DigestRef::new("git.blob-sha1", "b10b")),
        byte_start: range.map(|r| r.0),
        byte_end: range.map(|r| r.1),
        blob_len: Some(100),
    }
}

fn edge(from: &str, to: &str, kind: EdgeKind) -> LegacyGraphEdge {
    LegacyGraphEdge {
        from: from.to_owned(),
        to: to.to_owned(),
        kind,
    }
}

fn graph_nodes() -> Vec<LegacyGraphNode> {
    vec![
        node("N-1", Some("src/helper.rs"), Some((10, 40))),
        node("N-2", Some("src/helper.rs"), None),
        node("N-3", Some("../outside.rs"), Some((1, 2))),
        node("N-4", Some("src/a.rs"), Some((9, 9))),
        node("N-5", Some("src/a.rs"), Some((90, 120))),
        node("N-6", Some("src/b.rs"), Some((1, 2))),
        node("N-6", Some("src/c.rs"), Some((1, 2))),
    ]
}

fn gap_of(map: &crate::review_inputs::GraphRefMap, id: &str) -> Option<BindingGap> {
    match &map.node(id)?.binding {
        SubjectBinding::Unbound { gap } => Some(*gap),
        SubjectBinding::Bound { .. } => None,
    }
}

#[test]
fn legacy_ids_are_preserved_and_unbound_spans_name_their_gap() {
    let map = map_graph(BASIS, &graph_nodes(), &[]);
    assert_eq!(map.nodes.len(), 7);
    assert!(map.node("N-1").expect("N-1").is_bound());
    assert_eq!(gap_of(&map, "N-2"), Some(BindingGap::MissingRange));
    assert_eq!(gap_of(&map, "N-3"), Some(BindingGap::UnsafePath));
    assert_eq!(gap_of(&map, "N-4"), Some(BindingGap::InvalidRange));
    assert_eq!(gap_of(&map, "N-5"), Some(BindingGap::InvalidRange));
    assert_eq!(gap_of(&map, "N-6"), Some(BindingGap::DuplicateLegacyId));
    assert_eq!(map.evidence_binding("N-1").as_deref(), Some(BASIS));
    assert_eq!(map.evidence_binding("N-2"), None);
}

#[test]
fn subject_digests_are_order_independent_and_basis_bound() {
    let mut reversed = graph_nodes();
    reversed.reverse();
    assert_eq!(
        map_graph(BASIS, &graph_nodes(), &[]),
        map_graph(BASIS, &reversed, &[])
    );
    let other = map_graph("snapshot-r17", &graph_nodes(), &[]);
    assert_ne!(
        other.node("N-1").expect("N-1").binding,
        map_graph(BASIS, &graph_nodes(), &[])
            .node("N-1")
            .expect("N-1")
            .binding
    );
}

#[test]
fn missing_endpoints_stay_inspectable_and_keep_ancestry_unknown() {
    let edges = [
        edge("N-1", "N-9", EdgeKind::DerivedFrom),
        edge("N-1", "N-2", EdgeKind::Cites),
    ];
    let map = map_graph(BASIS, &graph_nodes(), &edges);
    assert_eq!(
        map.edges[0].endpoints,
        EndpointState::UnboundEndpoint {
            unbound: strings(&["N-2"])
        }
    );
    assert_eq!(
        map.edges[1].endpoints,
        EndpointState::MissingEndpoint {
            missing: strings(&["N-9"])
        }
    );
    assert_eq!(map.provenance_parents("N-1"), strings(&["N-9"]));
    let measured = EvidenceNode {
        id: "N-1".to_owned(),
        kind: EvidenceKind::Measurement,
        question: Some("Q-1".to_owned()),
        bound_to: map.evidence_binding("N-1"),
        measured_count: Some(1),
        parents: map.provenance_parents("N-1"),
    };
    let assessment = assess(vec![measured]);
    assert_eq!(assessment.evidence.primary_roots, None);
    assert!(assessment
        .reasons
        .iter()
        .any(|r| r.code == ReasonCode::AncestryUnknown));
}

#[test]
fn an_unbound_span_cannot_promote_a_claim() {
    let map = map_graph(BASIS, &graph_nodes(), &[]);
    let unbound = EvidenceNode {
        id: "N-2".to_owned(),
        kind: EvidenceKind::Measurement,
        question: Some("Q-1".to_owned()),
        bound_to: map.evidence_binding("N-2"),
        measured_count: Some(1),
        parents: Vec::new(),
    };
    let assessment = assess(vec![unbound]);
    assert_eq!(assessment.support, Support::Indeterminate);
    assert_eq!(assessment.evidence.qualified, 0);
}

fn key(producer: &str, invocation: &str, ordinal: u64) -> OccurrenceKey {
    OccurrenceKey {
        producer: producer.to_owned(),
        invocation: invocation.to_owned(),
        output: DigestRef::new("sha256.raw-bytes", format!("{producer}-{invocation}")),
        ordinal,
    }
}

fn record(delivery: &str, occurrence: OccurrenceKey, assertion: Assertion) -> LineageRecord {
    LineageRecord {
        delivery: delivery.to_owned(),
        occurrence,
        assertion,
        derived_from: Vec::new(),
    }
}

fn measured(count: u64) -> Assertion {
    Assertion::Measurement {
        question: "Q-1".to_owned(),
        bound_to: Some(BASIS.to_owned()),
        measured_count: count,
    }
}

fn shared_origin_records(summary: Assertion) -> Vec<LineageRecord> {
    let scanner = key("scanner.example", "run-7", 0);
    let mut first = record("model/H-1", key("model.summary", "s-1", 0), summary.clone());
    first.derived_from = vec![scanner.clone()];
    let mut second = record("model/H-2", key("model.summary", "s-2", 0), summary);
    second.derived_from = vec![scanner.clone()];
    vec![
        record("export-a/O-1", scanner.clone(), measured(1)),
        record("export-b/O-1", scanner, measured(1)),
        first,
        second,
    ]
}

#[test]
fn repeated_exports_and_two_summaries_share_one_decisive_root() {
    let summary = Assertion::Interpretation {
        question: Some("Q-1".to_owned()),
    };
    let trace = trace_lineage(&shared_origin_records(summary)).expect("trace");
    assert_eq!(trace.nodes.len(), 4);
    assert_eq!(trace.occurrences.len(), 3);
    assert!(trace.occurrences.iter().any(|o| o.deliveries.len() == 2));
    let assessment = assess(trace.nodes);
    assert_eq!(assessment.evidence.deliveries, 4);
    assert_eq!(assessment.evidence.unique_observations, 3);
    assert_eq!(assessment.evidence.qualified, 1);
    assert_eq!(assessment.evidence.primary_roots, Some(1));
    assert_eq!(assessment.support, Support::Contradicted);
}

#[test]
fn summaries_restating_the_measurement_add_no_independent_root() {
    let trace = trace_lineage(&shared_origin_records(measured(1))).expect("trace");
    let assessment = assess(trace.nodes);
    assert_eq!(assessment.evidence.qualified, 3);
    assert_eq!(assessment.evidence.primary_roots, Some(1));
    assert!(assessment
        .reasons
        .iter()
        .any(|r| r.code == ReasonCode::CommonOrigin));
}

#[test]
fn conflicting_copies_of_one_occurrence_are_quarantined_and_order_is_irrelevant() {
    let scanner = key("scanner.example", "run-7", 0);
    let records = [
        record("export-a/O-1", scanner.clone(), measured(1)),
        record("export-b/O-1", scanner, measured(0)),
    ];
    let mut reversed = records.clone();
    reversed.reverse();
    let trace = trace_lineage(&records).expect("trace");
    assert_eq!(trace, trace_lineage(&reversed).expect("trace"));
    let assessment = assess(trace.nodes);
    assert!(assessment
        .reasons
        .iter()
        .any(|r| r.code == ReasonCode::IntegrityFailed));
    assert_ne!(assessment.support, Support::Supported);
}

fn claim(
    id: &str,
    question: &str,
    basis: &str,
    model: Option<&str>,
    polarity: Polarity,
) -> ScopedClaim {
    ScopedClaim {
        id: id.to_owned(),
        scope: ClaimScope {
            question_key: question.to_owned(),
            basis: basis.to_owned(),
            model_scope: model.map(str::to_owned),
            assumptions: Vec::new(),
        },
        polarity,
    }
}

#[test]
fn current_counterexample_opens_a_question_and_keeps_the_decision() {
    let claims = [
        claim("O-18", "rows-zero", BASIS, None, Polarity::Violated),
        claim("O-17", "rows-zero", "snapshot-r17", None, Polarity::Holds),
        claim(
            "P-03",
            "rows-zero",
            BASIS,
            Some("model:v1"),
            Polarity::Holds,
        ),
    ];
    let decisions = [PriorDecision {
        id: "D-17".to_owned(),
        question_key: "rows-zero".to_owned(),
        model_scope: None,
        concluded: Polarity::Holds,
    }];
    let report = resolve_scoped_contradictions(&claims, &decisions, BASIS);
    assert_eq!(
        report.rows.len(),
        3,
        "differing basis and model scope stay separate"
    );
    assert_eq!(report.unresolved.len(), 1);
    let open = &report.unresolved[0];
    assert_eq!(open.reason, ReasonCode::ContraryObservation);
    assert_eq!(open.counterexamples, strings(&["O-18"]));
    assert_eq!(open.decisions, strings(&["D-17"]));
    assert_eq!(report.decisions, decisions.to_vec(), "no auto-dismissal");
    assert!(report
        .rows
        .iter()
        .all(|row| row.state != ScopeState::Contested));
}

#[test]
fn opposite_claims_in_one_scope_are_contested_and_assumptions_separate_scopes() {
    let mut first = claim("A-1", "auth", BASIS, None, Polarity::Holds);
    first.scope.assumptions = strings(&["b", "a"]);
    let mut second = claim("A-2", "auth", BASIS, None, Polarity::Violated);
    second.scope.assumptions = strings(&["a", "b", "a"]);
    let mut third = claim("A-3", "auth", BASIS, None, Polarity::Violated);
    third.scope.assumptions = strings(&["c"]);
    let report = resolve_scoped_contradictions(&[first, second, third], &[], BASIS);
    assert_eq!(report.rows.len(), 2);
    let reasons = report
        .unresolved
        .iter()
        .map(|q| q.reason)
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        vec![
            ReasonCode::ConflictingEvidence,
            ReasonCode::ContraryObservation
        ]
    );
    assert_eq!(report.unresolved[0].supporting, strings(&["A-1"]));
}
