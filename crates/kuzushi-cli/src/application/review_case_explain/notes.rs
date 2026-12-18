//! Read-only note commands. Never call the writer or echo unverified note content.
use anyhow::{ensure, Result};
use kuzushi_core::{storage_v3::review_annotation as notes, WorkspaceTarget};
use serde_json::{json, Value};
use std::path::Path;

pub(super) fn preview(workspace: &WorkspaceTarget, file: &Path) -> Result<Value> {
    notes::preview_operator_note(workspace, file)
}

pub(super) fn list(workspace: &WorkspaceTarget, limit: usize) -> Result<Value> {
    ensure!(
        (1..=100).contains(&limit),
        "Choose a limit from 1 through 100"
    );
    let page = notes::list_review_annotations(workspace, limit)?;
    let rows=page.rows.into_iter().map(|row| {
        let mut item=json!({"sequence":row.seq,"integrity":row.integrity,"eventHash":row.event_hash});
        if row.integrity=="verified" {
            item["note"]=json!({"actorLabel":row.actor, "identityVerified":false, "body":row.body,
                "kind":row.kind.map(|k|k.as_str()),"requestId":row.request_id,
                "subjects":row.endpoints.iter().map(|x|json!({"subject":x.stable_fp,
                    "state":x.state,"version":x.pinned_version_seq,"changed":x.changed_since})).collect::<Vec<_>>()});
        }
        item
    }).collect::<Vec<_>>();
    Ok(
        json!({"format":"kuzushi.annotation-list/1","truncated":page.truncated,"rows":rows,"decisionChanged":false}),
    )
}
