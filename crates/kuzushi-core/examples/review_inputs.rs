//! Offline demo of the pure review-inputs API on benign synthetic data.
//!
//! Builds two input manifests for a fictional invoice service, assesses one
//! question against a changed helper, lists declared dependencies, walks the
//! reverse dependency view, projects plan coverage with spending, resolves
//! external observation identity and measures closure recall. Nothing is
//! read from disk, written, executed or sent anywhere.
//!
//! ```text
//! cargo run -p kuzushi-core --example review_inputs
//! ```

use kuzushi_core::findings::assess_case::{CasePolicy, PropertyQuestion, Support};
use kuzushi_core::findings::ReviewDecisionVerdict as Verdict;
use kuzushi_core::review_inputs::*;
use std::error::Error;

type DemoResult = Result<(), Box<dyn Error>>;

fn main() -> DemoResult {
    let (reviewed, target) = manifests();
    let questions = questions();
    show_manifest(&reviewed, &target)?;
    show_question(&questions[0], &reviewed, &target)?;
    show_declared(&questions, &reviewed, &target);
    show_reverse(&questions);
    show_progress();
    show_identity()?;
    Ok(())
}

fn digest(value: &str) -> Recorded<DigestRef> {
    Recorded::Present(DigestRef::new("sha256.raw-bytes", value))
}

fn entry(key: &str, role: InputRole, value: &str) -> ManifestEntry {
    ManifestEntry {
        key: key.to_owned(),
        role,
        locator: Some(key.to_owned()),
        digest: digest(value),
        version: Recorded::NotRecorded,
    }
}

fn manifests() -> (InputManifest, InputManifest) {
    let reviewed = InputManifest {
        schema: INPUT_MANIFEST_SCHEMA.to_owned(),
        basis: "snapshot-r17".to_owned(),
        inclusion_policy: Recorded::Present("policy/1".to_owned()),
        context_version: Recorded::Present("context/1".to_owned()),
        dirty: Some(false),
        entries: vec![
            entry("src/invoice.rs", InputRole::Source, "a1"),
            entry("src/rows.rs", InputRole::Helper, "b1"),
            entry("config/invoice.toml", InputRole::Config, "c1"),
        ],
    };
    let mut target = reviewed.clone();
    target.basis = "snapshot-r18".to_owned();
    target.entries[1].digest = digest("b2");
    (reviewed, target)
}

fn requirement(input: &str, role: InputRole, helper: Option<&str>) -> Requirement {
    Requirement {
        input: input.to_owned(),
        role,
        expected: ExpectedPresence::Present,
        evidence: RequiredEvidence::Measurement,
        declared_by: DeclarationSource {
            file: "review/questions.json".to_owned(),
            line: Some(3),
            cited_helper: helper.map(str::to_owned),
        },
    }
}

fn question(
    id: &str,
    owner: Option<&str>,
    requirements: Option<Vec<Requirement>>,
) -> ReviewQuestion {
    ReviewQuestion {
        id: id.to_owned(),
        objective: format!("{id}: no rows leak across tenants"),
        component: Some("billing".to_owned()),
        owner: owner.map(str::to_owned),
        finding: None,
        requirements,
    }
}

/// Q-2 has no owner and Q-3 has no declaration; both stay visible.
fn questions() -> Vec<ReviewQuestion> {
    let invoice = vec![
        requirement("src/invoice.rs", InputRole::Source, None),
        requirement(
            "src/rows.rs",
            InputRole::Helper,
            Some("rows::filter_tenant"),
        ),
    ];
    let config = vec![requirement("config/invoice.toml", InputRole::Config, None)];
    vec![
        question("Q-1", Some("team-ledger"), Some(invoice)),
        question("Q-2", None, Some(config)),
        question("Q-3", Some("team-ledger"), None),
    ]
}

fn print_json(title: &str, value: &impl serde::Serialize) -> DemoResult {
    println!("== {title}\n{}\n", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn show_manifest(reviewed: &InputManifest, target: &InputManifest) -> DemoResult {
    println!("manifest r17 digest: {}", manifest_digest(reviewed)?.value);
    println!("manifest r18 digest: {}\n", manifest_digest(target)?.value);
    print_json("manifest gaps (r18)", &manifest_gaps(target))
}

/// One scanner emission exported twice plus one model summary of it.
fn lineage_records() -> Vec<LineageRecord> {
    let scanner = OccurrenceKey {
        producer: "scanner.example".to_owned(),
        invocation: "run-18".to_owned(),
        output: DigestRef::new("sha256.raw-bytes", "o18"),
        ordinal: 0,
    };
    let measured = Assertion::Measurement {
        question: "Q-1".to_owned(),
        bound_to: Some("snapshot-r18".to_owned()),
        measured_count: 1,
    };
    let summary = LineageRecord {
        delivery: "model/H-18".to_owned(),
        occurrence: OccurrenceKey {
            producer: "model.summary".to_owned(),
            invocation: "s-1".to_owned(),
            output: DigestRef::new("sha256.raw-bytes", "h18"),
            ordinal: 0,
        },
        assertion: Assertion::Interpretation {
            question: Some("Q-1".to_owned()),
        },
        derived_from: vec![scanner.clone()],
    };
    let export = |delivery: &str| LineageRecord {
        delivery: delivery.to_owned(),
        occurrence: scanner.clone(),
        assertion: measured.clone(),
        derived_from: Vec::new(),
    };
    vec![export("export-a/O-18"), export("export-b/O-18"), summary]
}

fn show_question(
    question: &ReviewQuestion,
    reviewed: &InputManifest,
    target: &InputManifest,
) -> DemoResult {
    let trace = trace_lineage(&lineage_records())?;
    let property = PropertyQuestion {
        id: "Q-1".to_owned(),
        expected_count: 0,
    };
    let context = QuestionContext {
        reviewed: Some(reviewed),
        target: Some(target),
        property: Some(&property),
        evidence: &trace.nodes,
    };
    let assessment = assess_question(question, context, &CasePolicy::v1());
    print_json("question Q-1", &assessment)
}

fn show_declared(questions: &[ReviewQuestion], reviewed: &InputManifest, target: &InputManifest) {
    let required = ["src/invoice.rs", "src/rows.rs", "config/invoice.toml"].map(str::to_owned);
    let comparison = compare_manifests(reviewed, target, &required);
    let list = list_declared_dependencies(questions, &comparison, &DependencyFilter::default());
    println!("== declared dependencies ({} rows)", list.rows.len());
    for row in &list.rows {
        let owner = row.owner.as_deref().unwrap_or("unknown owner");
        let helper = row.declared_by.cited_helper.as_deref().unwrap_or("-");
        println!(
            "{} {} [{:?}] owner={owner} helper={helper} from={}",
            row.question, row.input, row.change, row.declared_by.file
        );
    }
    println!("coverage: {:?}\n", list.coverage);
}

fn show_reverse(questions: &[ReviewQuestion]) {
    let derivations = [InputDerivation {
        from: "config/invoice.toml".to_owned(),
        to: "src/rows.rs".to_owned(),
    }];
    let index = DependencyIndex::new(questions, &derivations);
    let changed = ["config/invoice.toml".to_owned()];
    let view = index.reverse_view(&changed, ReverseLimits::default());
    println!("== reverse view from config/invoice.toml");
    for row in &view.affected {
        println!("{} via {:?} at depth {}", row.question, row.via, row.depth);
    }
    println!(
        "undeclared (unknown exposure): {:?}",
        view.undeclared_questions
    );
    let mutations = [FixtureMutation {
        id: "M-1".to_owned(),
        changed_input: "config/invoice.toml".to_owned(),
        relevant_questions: vec!["Q-2".to_owned(), "Q-3".to_owned()],
    }];
    let report = measure_closure_recall(&index, &mutations, ReverseLimits::default());
    println!(
        "recall {} | precision {}\n",
        report.recall.label(),
        report.flag_precision.label()
    );
}

fn cell(id: &str, component: &str) -> PlanCell {
    PlanCell {
        id: id.to_owned(),
        subject: format!("component:{component}"),
        component: Some(component.to_owned()),
        check: "inspect".to_owned(),
        configuration: "default".to_owned(),
        basis: "snapshot-r18".to_owned(),
        role: CellRole::Required,
    }
}

fn attempt(id: &str, cell: &str, sequence: u64, outcome: AttemptOutcome) -> CellAttempt {
    CellAttempt {
        id: id.to_owned(),
        cell: cell.to_owned(),
        sequence,
        outcome,
        receipt: None,
    }
}

fn review(id: &str, decision: Option<Verdict>, support: Support) -> QuestionReview {
    QuestionReview {
        question: id.to_owned(),
        assigned: true,
        decision,
        support,
        evidence: 1,
    }
}

/// Three required inspections; the first fails once and is retried.
fn demo_coverage() -> CoverageState {
    let plan = CoveragePlan {
        id: "P-18".to_owned(),
        cells: vec![
            cell("C-1", "billing"),
            cell("C-2", "ledger"),
            cell("C-3", "export"),
        ],
    };
    let attempts = [
        attempt("A-1", "C-1", 1, AttemptOutcome::Failed),
        attempt("A-2", "C-1", 2, AttemptOutcome::Completed),
        attempt("A-3", "C-2", 3, AttemptOutcome::Completed),
        attempt("A-4", "C-3", 4, AttemptOutcome::Completed),
    ];
    project_coverage(Some(&plan), &attempts)
}

fn show_progress() {
    let coverage = demo_coverage();
    let scope = ["billing", "ledger", "export"].map(str::to_owned);
    let questions = [
        review("Q-1", Some(Verdict::Confirmed), Support::Contradicted),
        review("Q-2", Some(Verdict::AcceptedRisk), Support::Unassessed),
        review(
            "Q-3",
            Some(Verdict::RejectedFalsePositive),
            Support::Unassessed,
        ),
        review("Q-4", None, Support::Indeterminate),
    ];
    let receipts = [UsageReceipt {
        provider: "provider-a".to_owned(),
        receipt: "r-1".to_owned(),
        amount: None,
    }];
    let progress = review_progress(ProgressInputs {
        components_in_scope: Some(scope.as_slice()),
        coverage: &coverage,
        questions: &questions,
        receipts: &receipts,
    });
    println!("== progress\n{}", progress.headline);
    println!("recovered checks: {:?}", progress.recovered_checks);
    println!("open evidence: {:?}", progress.open_evidence);
    println!(
        "spending: {:?} unpriced={:?}\n",
        progress.spending.state, progress.spending.unpriced
    );
}

fn external(delivery: &str, start: u64, fingerprint: &str) -> ExternalObservation {
    ExternalObservation {
        delivery: delivery.to_owned(),
        repository: "example/invoice".to_owned(),
        engine: "scanner".to_owned(),
        rule: "tenant-filter".to_owned(),
        fingerprint: Some(fingerprint.to_owned()),
        path: "src/rows.rs".to_owned(),
        previous_path: None,
        range: Some(ByteRange {
            start,
            end: start + 12,
        }),
        ordinal: Some(start),
        invocation: Some("run-18".to_owned()),
        output: Some(DigestRef::new("sha256.raw-bytes", "o18")),
        derived_from_engine: None,
    }
}

fn show_identity() -> DemoResult {
    let observations = [
        external("sarif-a", 40, "0000"),
        external("sarif-b", 40, "0000"),
        external("sarif-c", 90, "0000"),
    ];
    print_json(
        "external identity",
        &resolve_observation_identity(&observations)?,
    )
}
