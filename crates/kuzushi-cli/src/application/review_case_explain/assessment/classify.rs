//! Independent per-case signals for the comparison artifact. A case may
//! appear in several lists; each list answers exactly one question and none
//! of them infers a fix.
use super::manifest::ManifestCase;
use serde_json::Value;

/// Direct contradiction or integrity failure (reason rank 0 or 1).
const FAILED_CODES: &[&str] = &[
    "CONTRARY_OBSERVATION",
    "CONFLICTING_EVIDENCE",
    "DECISION_CONFLICT",
    "INTEGRITY_FAILED",
];

/// A dependency of the recorded decision changed (reason rank 2).
const CHANGED_CODES: &[&str] = &["SOURCE_CHANGED", "RULESET_CHANGED", "ASSUMPTION_EXPIRED"];

/// The check could not be completed; the answer is unknown, not favorable.
const INCOMPLETE_CODES: &[&str] = &[
    "AMBIGUOUS_SUBJECT",
    "INDEX_UNAVAILABLE",
    "PROJECTION_BEHIND",
    "CHANGED_DURING_READ",
    "DIRTY_STATE_UNKNOWN",
    "INPUT_MISSING",
    "INPUT_EXCLUDED",
    "RUN_LOOKUP_LIMIT",
    "ANCESTRY_UNKNOWN",
    "OBSERVATION_MISSING",
];

/// Availability states and path states that can be `withheld`.
const WITHHELD_POINTERS: &[&str] = &[
    "/disposition/state",
    "/sourceBasis/observed/state",
    "/sourceBasis/laterObservation/state",
    "/sourceBasis/reviewed/state",
    "/sourceBasis/reviewed/citedPathState",
    "/subject/filePathState",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Signal {
    pub(super) codes: Vec<String>,
    pub(super) inputs: Vec<String>,
}

impl Signal {
    pub(super) fn code(code: &str) -> Self {
        Self {
            codes: vec![code.to_owned()],
            inputs: Vec::new(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.codes.is_empty() && self.inputs.is_empty()
    }

    pub(super) fn push_if(&mut self, condition: bool, code: &str) {
        if condition {
            self.codes.push(code.to_owned());
        }
    }

    /// Sorted and deduplicated, so list contents never depend on input order.
    pub(super) fn normalized(mut self) -> Self {
        for values in [&mut self.codes, &mut self.inputs] {
            values.sort();
            values.dedup();
        }
        self
    }
}

pub(super) fn failed_signal(case: &Value) -> Signal {
    let mut signal = reason_signal(case, FAILED_CODES);
    let support = text(&case["assessment"]["support"]);
    signal.push_if(support == "contradicted", "SUPPORT_CONTRADICTED");
    signal.push_if(support == "contested", "SUPPORT_CONTESTED");
    signal
}

pub(super) fn inconclusive_signal(case: &Value) -> Signal {
    let mut signal = reason_signal(case, INCOMPLETE_CODES);
    signal.push_if(
        case["assessment"]["need"] == "unresolved",
        "NEED_UNRESOLVED",
    );
    signal.push_if(
        case["assessment"]["support"] == "indeterminate",
        "SUPPORT_INDETERMINATE",
    );
    signal.push_if(
        case["comparison"]["alignment"] == "unknown",
        "ALIGNMENT_UNKNOWN",
    );
    signal
}

/// Withheld evidence names the withheld field pointers as its inputs.
pub(super) fn withheld_signal(case: &Value) -> Signal {
    let mut signal = reason_signal(case, &["WITHHELD"]);
    signal.inputs.extend(
        WITHHELD_POINTERS
            .iter()
            .filter(|pointer| case.pointer(pointer).and_then(Value::as_str) == Some("withheld"))
            .map(|pointer| (*pointer).to_owned()),
    );
    signal.push_if(!signal.inputs.is_empty(), "WITHHELD");
    signal
}

/// Differences between two comparable cases plus the head's own changed inputs.
pub(super) fn changed_signal(base: &ManifestCase, head: &ManifestCase) -> Signal {
    let mut signal = reason_signal(&head.case, CHANGED_CODES);
    signal.push_if(
        base.reproduced_digest != head.reproduced_digest,
        "CASE_DIGEST_CHANGED",
    );
    for (field, code) in [
        ("disposition", "DISPOSITION_CHANGED"),
        ("blockers", "BLOCKERS_CHANGED"),
        ("sourceBasis", "SOURCE_BASIS_CHANGED"),
    ] {
        signal.push_if(base.case[field] != head.case[field], code);
    }
    signal.push_if(
        base.case["assessment"]["need"] != head.case["assessment"]["need"],
        "NEED_CHANGED",
    );
    signal.inputs.extend(changed_comparison_inputs(&head.case));
    signal
}

fn changed_comparison_inputs(case: &Value) -> Vec<String> {
    case["comparison"]["inputs"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter(|input| input["status"] == "changed")
        .filter_map(|input| input["input"].as_str().map(str::to_owned))
        .collect()
}

fn reason_signal(case: &Value, codes: &[&str]) -> Signal {
    let mut signal = Signal::default();
    let reasons = case["reasons"].as_array().map_or(&[][..], Vec::as_slice);
    for reason in reasons.iter().filter(|r| codes.contains(&text(&r["code"]))) {
        signal.codes.push(text(&reason["code"]).to_owned());
        signal.inputs.extend(strings(&reason["inputs"]));
    }
    signal
}

fn strings(value: &Value) -> impl Iterator<Item = String> + '_ {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_owned))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signals_read_reason_codes_and_states_independently() {
        let case = json!({
            "assessment": {"support": "contradicted", "need": "unresolved"},
            "comparison": {"alignment": "unknown", "inputs": [
                {"input": "src/a.rs", "status": "changed"},
                {"input": "src/b.rs", "status": "matched"},
            ]},
            "reasons": [
                {"code": "DECISION_CONFLICT", "inputs": []},
                {"code": "INPUT_MISSING", "inputs": ["cfg/x.toml"]},
                {"code": "WITHHELD", "inputs": []},
            ],
            "sourceBasis": {"observed": {"state": "withheld"}},
            "subject": {"filePathState": "present"},
        });
        let failed = failed_signal(&case).normalized();
        assert_eq!(failed.codes, ["DECISION_CONFLICT", "SUPPORT_CONTRADICTED"]);
        let inconclusive = inconclusive_signal(&case).normalized();
        assert_eq!(
            inconclusive.codes,
            ["ALIGNMENT_UNKNOWN", "INPUT_MISSING", "NEED_UNRESOLVED"]
        );
        assert_eq!(inconclusive.inputs, ["cfg/x.toml"]);
        let withheld = withheld_signal(&case).normalized();
        assert_eq!(withheld.codes, ["WITHHELD"]);
        assert_eq!(withheld.inputs, ["/sourceBasis/observed/state"]);
        assert_eq!(changed_comparison_inputs(&case), ["src/a.rs"]);
    }

    #[test]
    fn a_quiet_case_produces_no_signal() {
        let case = json!({
            "assessment": {"support": "unassessed", "need": "no_new_blocker"},
            "comparison": {"alignment": "unchecked"},
            "reasons": [{"code": "NO_TARGET_REQUESTED", "inputs": []}],
        });
        assert!(failed_signal(&case).is_empty());
        assert!(inconclusive_signal(&case).is_empty());
        assert!(withheld_signal(&case).is_empty());
    }
}
