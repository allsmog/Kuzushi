use super::artifact_summary::{summarize_json_artifact, summarize_text_artifact};
use super::failure_handoff::load_report_failure_handoffs;
use super::investigation_trail::{
    append_investigation_trail_markdown, build_investigation_trail,
    ruled_out_entries_from_findings_json, scope_entry_from_run_summary, InvestigationTrail,
    InvestigationTrailInput, TrailCorrection,
};
use super::markdown::render_report_markdown;
use super::{CanonicalReportArtifact, RunReportBuild};
use crate::artifact_contract::{
    canonical_run_artifact_spec, declared_artifact_leaf, CanonicalRunArtifactSpec,
    CANONICAL_RUN_ARTIFACTS, OPTIONAL_RUN_ARTIFACTS, TOOL_INPUT_ARTIFACTS, TOOL_RESULT_ARTIFACTS,
};
use crate::run_artifacts::{
    list_run_summaries, load_run_artifacts, load_run_summary, read_run_artifact_text, run_dir,
    write_run_artifact_text, RunArtifact, RunArtifactRead, RunSummary,
};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn build_run_report(target: impl AsRef<Path>, run_id: Option<&str>) -> Result<RunReportBuild> {
    build_run_report_with_source_filter(target, run_id, &|_| true)
}

/// `is_analysis_tool` comes from the caller that owns tool classification, so
/// this reader never consults module policy. It only shapes the implicit
/// latest-run choice; an explicit `runId` can still name any run.
pub fn build_run_report_with_source_filter(
    target: impl AsRef<Path>,
    run_id: Option<&str>,
    is_analysis_tool: &dyn Fn(&str) -> bool,
) -> Result<RunReportBuild> {
    let corrections = persisted_trail_corrections(target.as_ref());
    build_run_report_with_trail(target, run_id, is_analysis_tool, &corrections)
}

fn persisted_trail_corrections(target: &Path) -> Vec<TrailCorrection> {
    let Ok(read) = crate::findings::read_contestations(target) else {
        return Vec::new();
    };
    read.records
        .iter()
        .map(contestation_to_trail_correction)
        .collect()
}

fn contestation_to_trail_correction(
    record: &crate::findings::ContestationRecord,
) -> TrailCorrection {
    let subject = if record.line > 0 {
        format!("{}:{}", record.file_path, record.line)
    } else {
        record.file_path.clone()
    };
    let note = record.note.trim();
    let operator_note = if note.is_empty() {
        record.scope.label().to_string()
    } else {
        format!("{note} ({})", record.scope.label())
    };
    TrailCorrection {
        subject,
        previous_claim: Some(record.reason.label().to_string()),
        operator_note,
        author: Some("operator".to_string()),
    }
}

pub fn build_run_report_with_trail(
    target: impl AsRef<Path>,
    run_id: Option<&str>,
    is_analysis_tool: &dyn Fn(&str) -> bool,
    corrections: &[TrailCorrection],
) -> Result<RunReportBuild> {
    let target = target.as_ref();
    let summary = source_summary(target, run_id, is_analysis_tool)?;
    let declared_artifacts = load_run_artifacts(target, &summary.run_id)?;
    let canonical_artifacts =
        load_canonical_artifacts(target, &summary.run_id, &declared_artifacts);
    let failure_handoffs = load_report_failure_handoffs(target, &summary.run_id)?;
    let base_markdown = render_report_markdown(
        &summary,
        &canonical_artifacts,
        &declared_artifacts,
        &failure_handoffs,
    );
    let trail = load_run_investigation_trail(target, &summary, corrections);
    let markdown = append_investigation_trail_markdown(base_markdown, &trail);
    let report_path = write_report_markdown(target, &summary.run_id, &markdown)?;
    Ok(RunReportBuild::new(
        summary,
        report_path.display().to_string(),
        markdown,
        canonical_artifacts,
        declared_artifacts,
        failure_handoffs,
    ))
}

fn load_run_investigation_trail(
    target: &Path,
    summary: &RunSummary,
    corrections: &[TrailCorrection],
) -> InvestigationTrail {
    let reader = ReportArtifactReader {
        target,
        run_id: &summary.run_id,
    };
    let ruled_out = match reader.read_json(Path::new("findings.json")) {
        JsonArtifactRead::Present(value) => ruled_out_entries_from_findings_json(&value),
        JsonArtifactRead::Malformed(_) | JsonArtifactRead::Missing => Vec::new(),
    };
    let audited_scopes = scope_entry_from_run_summary(summary).into_iter().collect();
    build_investigation_trail(&InvestigationTrailInput {
        audited_scopes,
        ruled_out,
        corrections: corrections.to_vec(),
    })
}

fn source_summary(
    target: &Path,
    run_id: Option<&str>,
    is_analysis_tool: &dyn Fn(&str) -> bool,
) -> Result<RunSummary> {
    match run_id.filter(|id| !id.trim().is_empty()) {
        Some(run_id) => load_run_summary(target, run_id.trim()),
        None => latest_report_source_summary(target, is_analysis_tool),
    }
}

fn latest_report_source_summary(
    target: &Path,
    is_analysis_tool: &dyn Fn(&str) -> bool,
) -> Result<RunSummary> {
    let mut candidates = list_run_summaries(target)?
        .into_iter()
        .filter(|summary| report_source_candidate(summary, is_analysis_tool))
        .collect::<Vec<_>>();
    candidates.sort_by_key(report_time_key);
    candidates
        .pop()
        .context("No completed Kuzushi run is available for report:build")
}

/// The implicit source is the latest finished analysis, never a prior report.
fn report_source_candidate(summary: &RunSummary, is_analysis_tool: &dyn Fn(&str) -> bool) -> bool {
    summary.status != "running"
        && summary
            .tool
            .as_deref()
            .is_none_or(|tool| tool != "report:build" && is_analysis_tool(tool))
}

fn report_time_key(summary: &RunSummary) -> (u64, u64, String) {
    (
        summary.completed_at_unix.unwrap_or(summary.started_at_unix),
        summary.started_at_unix,
        summary.run_id.clone(),
    )
}

fn load_canonical_artifacts(
    target: &Path,
    run_id: &str,
    declared_artifacts: &[RunArtifact],
) -> Vec<CanonicalReportArtifact> {
    let dir = run_dir(target, run_id);
    let reader = ReportArtifactReader { target, run_id };
    let mut artifacts = canonical_report_json_specs()
        .into_iter()
        .map(|spec| load_canonical_artifact(&reader, &dir, spec))
        .collect::<Vec<_>>();
    artifacts.extend(load_declared_json_artifacts(
        &reader,
        &dir,
        declared_artifacts,
    ));
    artifacts.extend(load_canonical_text_artifacts(&reader, &dir));
    artifacts.push(generated_report_artifact(&dir));
    artifacts.extend(load_optional_json_artifacts(&reader, &dir));
    artifacts.extend(load_optional_text_artifacts(&reader, &dir));
    artifacts
}

fn load_declared_json_artifacts(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
    artifacts: &[RunArtifact],
) -> Vec<CanonicalReportArtifact> {
    artifacts
        .iter()
        .filter(|artifact| artifact.kind == "json")
        .filter(|artifact| !is_shared_report_leaf(&artifact_leaf(&artifact.path)))
        .filter_map(|artifact| load_declared_json_artifact(reader, run_dir, artifact))
        .collect()
}

fn load_declared_json_artifact(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
    artifact: &RunArtifact,
) -> Option<CanonicalReportArtifact> {
    let path = declared_artifact_path(run_dir, &artifact.path);
    let file = artifact_leaf(&artifact.path);
    match reader.read_json(Path::new(&artifact.path)) {
        JsonArtifactRead::Present(value) => Some(CanonicalReportArtifact::present(
            file,
            artifact.label.clone(),
            path.display().to_string(),
            summarize_json_artifact(&value),
        )),
        JsonArtifactRead::Malformed(summary) => Some(CanonicalReportArtifact::present(
            file,
            artifact.label.clone(),
            path.display().to_string(),
            summary,
        )),
        JsonArtifactRead::Missing => None,
    }
}

fn declared_artifact_path(run_dir: &Path, path: &str) -> PathBuf {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        path
    } else {
        run_dir.join(path)
    }
}

fn artifact_leaf(path: &str) -> String {
    declared_artifact_leaf(path).to_string()
}

fn is_shared_report_leaf(leaf: &str) -> bool {
    CANONICAL_RUN_ARTIFACTS
        .iter()
        .chain(OPTIONAL_RUN_ARTIFACTS.iter())
        .chain(TOOL_INPUT_ARTIFACTS.iter())
        .chain(TOOL_RESULT_ARTIFACTS.iter())
        .any(|spec| spec.leaf == leaf)
}

fn load_canonical_artifact(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
    spec: &CanonicalRunArtifactSpec,
) -> CanonicalReportArtifact {
    let path = run_dir.join(spec.leaf);
    match reader.read_canonical_json(spec.leaf) {
        JsonArtifactRead::Present(value) => CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            summarize_json_artifact(&value),
        ),
        JsonArtifactRead::Malformed(summary) => CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            summary,
        ),
        JsonArtifactRead::Missing => {
            CanonicalReportArtifact::missing(spec.leaf, spec.label, path.display().to_string())
        }
    }
}

fn load_canonical_text_artifacts(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
) -> Vec<CanonicalReportArtifact> {
    canonical_report_text_specs()
        .into_iter()
        .map(|spec| load_canonical_text_artifact(reader, run_dir, spec))
        .collect()
}

fn load_canonical_text_artifact(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
    spec: &CanonicalRunArtifactSpec,
) -> CanonicalReportArtifact {
    let path = run_dir.join(spec.leaf);
    match reader.read_text(Path::new(spec.leaf)) {
        TextArtifactRead::Present(body) => CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            summarize_text_artifact(spec.leaf, &body),
        ),
        TextArtifactRead::Malformed(summary) => CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            summary,
        ),
        TextArtifactRead::Missing => {
            CanonicalReportArtifact::missing(spec.leaf, spec.label, path.display().to_string())
        }
    }
}

fn canonical_report_spec(file: &str) -> &'static CanonicalRunArtifactSpec {
    canonical_run_artifact_spec(file).expect("report canonical artifact must be in shared spec")
}

fn canonical_report_json_specs() -> Vec<&'static CanonicalRunArtifactSpec> {
    CANONICAL_RUN_ARTIFACTS
        .iter()
        .filter(|spec| spec.kind == "json")
        .collect()
}

fn canonical_report_text_specs() -> Vec<&'static CanonicalRunArtifactSpec> {
    CANONICAL_RUN_ARTIFACTS
        .iter()
        .filter(|spec| spec.kind == "jsonl")
        .collect()
}

fn load_optional_text_artifacts(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
) -> Vec<CanonicalReportArtifact> {
    OPTIONAL_RUN_ARTIFACTS
        .iter()
        .filter_map(|spec| load_optional_text_artifact(reader, run_dir, spec))
        .collect()
}

fn load_optional_json_artifacts(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
) -> Vec<CanonicalReportArtifact> {
    TOOL_INPUT_ARTIFACTS
        .iter()
        .chain(TOOL_RESULT_ARTIFACTS.iter())
        .filter_map(|spec| load_optional_json_artifact(reader, run_dir, spec))
        .collect()
}

fn load_optional_json_artifact(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
    spec: &CanonicalRunArtifactSpec,
) -> Option<CanonicalReportArtifact> {
    let path = run_dir.join(spec.leaf);
    match reader.read_json(Path::new(spec.leaf)) {
        JsonArtifactRead::Present(value) => Some(CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            summarize_json_artifact(&value),
        )),
        JsonArtifactRead::Malformed(summary) => Some(CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            summary,
        )),
        JsonArtifactRead::Missing => None,
    }
}

fn load_optional_text_artifact(
    reader: &ReportArtifactReader<'_>,
    run_dir: &Path,
    spec: &CanonicalRunArtifactSpec,
) -> Option<CanonicalReportArtifact> {
    let path = run_dir.join(spec.leaf);
    match reader.read_text(Path::new(spec.leaf)) {
        TextArtifactRead::Present(body) => Some(CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            optional_text_summary(spec.leaf, &body),
        )),
        TextArtifactRead::Malformed(summary) => Some(CanonicalReportArtifact::present(
            spec.leaf,
            spec.label,
            path.display().to_string(),
            summary,
        )),
        TextArtifactRead::Missing => None,
    }
}

fn optional_text_summary(file: &str, body: &str) -> String {
    match file {
        "report.sarif" => sarif_summary(body),
        "items.jsonl" => crate::report::artifact_summary::summarize_text_artifact(file, body),
        _ => "artifact present".to_string(),
    }
}

fn sarif_summary(body: &str) -> String {
    let value = match serde_json::from_str::<Value>(body) {
        Ok(value) => value,
        Err(error) => return format!("malformed SARIF JSON: {error}"),
    };
    let Some(runs) = value.get("runs").and_then(Value::as_array) else {
        return "malformed SARIF: missing runs array".to_string();
    };
    let results = sarif_results(runs);
    let mut parts = vec![format!(
        "SARIF report, {} run(s), {} result(s)",
        runs.len(),
        results.len()
    )];
    parts.extend(sarif_count_segment("levels", sarif_level_counts(&results)));
    parts.extend(sarif_count_segment("rules", sarif_rule_counts(&results)));
    parts.extend(sarif_count_segment("files", sarif_file_counts(&results)));
    parts.join(", ")
}

fn sarif_results<'a>(runs: &'a [Value]) -> Vec<&'a Value> {
    runs.iter()
        .filter_map(|run| run.get("results").and_then(Value::as_array))
        .flat_map(|results| results.iter())
        .collect()
}

fn sarif_level_counts(results: &[&Value]) -> BTreeMap<String, usize> {
    count_string_values(results.iter().filter_map(|result| result.get("level")))
}

fn sarif_rule_counts(results: &[&Value]) -> BTreeMap<String, usize> {
    count_string_values(results.iter().filter_map(|result| result.get("ruleId")))
}

fn sarif_file_counts(results: &[&Value]) -> BTreeMap<String, usize> {
    count_string_values(results.iter().flat_map(|result| sarif_result_uris(result)))
}

fn sarif_result_uris(result: &Value) -> Vec<&Value> {
    result
        .get("locations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|location| location.pointer("/physicalLocation/artifactLocation/uri"))
        .collect()
}

fn count_string_values<'a>(values: impl Iterator<Item = &'a Value>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for value in values
        .filter_map(Value::as_str)
        .filter(|value| !value.trim().is_empty())
    {
        *counts.entry(value.to_string()).or_insert(0) += 1;
    }
    counts
}

fn sarif_count_segment(label: &str, counts: BTreeMap<String, usize>) -> Option<String> {
    if counts.is_empty() {
        return None;
    }
    Some(format!(
        "{label} {}",
        sarif_count_segments(&counts).join(", ")
    ))
}

fn sarif_count_segments(counts: &BTreeMap<String, usize>) -> Vec<String> {
    counts
        .iter()
        .take(8)
        .map(|(value, count)| format!("{value}={count}"))
        .collect()
}

enum JsonArtifactRead {
    Present(Value),
    Malformed(String),
    Missing,
}

enum TextArtifactRead {
    Present(String),
    Malformed(String),
    Missing,
}

#[derive(Clone, Copy)]
struct ReportArtifactReader<'a> {
    target: &'a Path,
    run_id: &'a str,
}

impl ReportArtifactReader<'_> {
    fn read_json(&self, artifact: &Path) -> JsonArtifactRead {
        match self.read_text_with_label(artifact, "JSON") {
            TextArtifactRead::Present(body) => match serde_json::from_str(&body) {
                Ok(value) => JsonArtifactRead::Present(value),
                Err(error) => JsonArtifactRead::Malformed(format!("malformed JSON: {error}")),
            },
            TextArtifactRead::Malformed(error) => JsonArtifactRead::Malformed(error),
            TextArtifactRead::Missing => JsonArtifactRead::Missing,
        }
    }

    fn read_canonical_json(&self, file: &str) -> JsonArtifactRead {
        match self.read_json(Path::new(file)) {
            JsonArtifactRead::Present(value) if !value.is_object() => {
                JsonArtifactRead::Malformed("malformed JSON: expected object".to_string())
            }
            result => result,
        }
    }

    fn read_text(&self, artifact: &Path) -> TextArtifactRead {
        self.read_text_with_label(artifact, "text")
    }

    fn read_text_with_label(&self, artifact: &Path, label: &str) -> TextArtifactRead {
        let artifact = match self.relative_artifact_reference(artifact) {
            Ok(artifact) => artifact,
            Err(error) => {
                return TextArtifactRead::Malformed(format!("unsafe {label} artifact: {error}"))
            }
        };
        match read_run_artifact_text(self.target, self.run_id, artifact) {
            RunArtifactRead::Ready { value, .. } => TextArtifactRead::Present(value),
            RunArtifactRead::Missing { .. } => TextArtifactRead::Missing,
            RunArtifactRead::NonFile { .. } => {
                TextArtifactRead::Malformed(format!("{label} artifact is not a file"))
            }
            RunArtifactRead::Unsafe { error } => {
                TextArtifactRead::Malformed(format!("unsafe {label} artifact: {error}"))
            }
            RunArtifactRead::Unreadable { error, .. } => {
                TextArtifactRead::Malformed(format!("unreadable {label} artifact: {error}"))
            }
        }
    }

    fn relative_artifact_reference(&self, artifact: &Path) -> Result<PathBuf> {
        if artifact.is_relative() {
            return Ok(artifact.to_path_buf());
        }
        let run_dir = run_dir(self.target, self.run_id)
            .canonicalize()
            .context("Could not resolve report run directory")?;
        let parent = artifact
            .parent()
            .context("Declared run artifact has no parent")?
            .canonicalize()
            .context("Could not resolve declared run artifact directory")?;
        let leaf = artifact
            .file_name()
            .context("Declared run artifact has no file name")?;
        parent
            .join(leaf)
            .strip_prefix(run_dir)
            .map(Path::to_path_buf)
            .context("Declared run artifact is outside its run directory")
    }
}

fn generated_report_artifact(run_dir: &Path) -> CanonicalReportArtifact {
    let spec = canonical_report_spec("report.md");
    let path = run_dir.join(spec.leaf);
    CanonicalReportArtifact::present(
        spec.leaf,
        spec.label,
        path.display().to_string(),
        "generated report",
    )
}

fn write_report_markdown(target: &Path, run_id: &str, markdown: &str) -> Result<PathBuf> {
    let spec = canonical_report_spec("report.md");
    let artifact =
        write_run_artifact_text(target, run_id, spec.leaf, spec.label, spec.kind, markdown)?;
    Ok(PathBuf::from(artifact.path))
}

#[cfg(test)]
mod contestation_trail_tests {
    use super::*;

    #[test]
    fn persisted_contestations_project_into_plain_english_trail_corrections() {
        let root = tempfile::tempdir().unwrap();
        assert!(persisted_trail_corrections(root.path()).is_empty());

        let record = crate::findings::ContestationRecord::new(
            "fp-report-1",
            "src/webhook.rs",
            74,
            crate::findings::ContestationReason::GuardBypassable,
            crate::findings::ContestationScope::RepositoryFact,
            "Prefix check allows evil suffix",
        )
        .unwrap();
        crate::findings::append_contestation(root.path(), &record).unwrap();

        let corrections = persisted_trail_corrections(root.path());
        assert_eq!(corrections.len(), 1);
        assert_eq!(corrections[0].subject, "src/webhook.rs:74");
        assert!(corrections[0]
            .operator_note
            .contains("Prefix check allows evil suffix"));
        assert!(corrections[0].operator_note.contains("Whole repository"));
    }
}
