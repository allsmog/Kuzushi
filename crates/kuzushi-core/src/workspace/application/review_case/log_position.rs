//! Read-only event log head, used only as a lag witness for the findings
//! projection. `EventLog::open` may create directories, so this reads the
//! newest non-empty segment tail directly: no lock, no repair, no torn-tail
//! truncation and no chain verification. Segment names follow
//! `event_log` (`events-NNNNNN.jsonl`).
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// One complete line plus one torn tail, each bounded by the log's 1 MiB line limit.
const TAIL_WINDOW_BYTES: u64 = 2 * 1024 * 1024 + 2;
const MAX_SEGMENTS: usize = 4_096;

#[derive(Deserialize)]
struct SeqOnly {
    seq: u64,
}

/// `Ok(None)` when no log exists or it holds no complete event. A present
/// but unsafe or unparsable log is an error, never an empty log.
pub(super) fn event_log_head(log_dir: &Path) -> Result<Option<u64>> {
    match fs::symlink_metadata(log_dir) {
        Ok(meta) => ensure!(
            meta.is_dir(),
            "event log path is a symlink or not a directory"
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).context("could not inspect the event log"),
    }
    for segment in segments_newest_first(log_dir)? {
        if let Some(seq) = segment_head(&segment)? {
            return Ok(Some(seq));
        }
    }
    Ok(None)
}

fn segments_newest_first(log_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(log_dir).context("could not list the event log")? {
        let entry = entry?;
        if let Some(index) = segment_index(&entry.file_name().to_string_lossy()) {
            segments.push((index, entry.path()));
        }
        ensure!(
            segments.len() <= MAX_SEGMENTS,
            "event log has too many segments"
        );
    }
    segments.sort_by(|left, right| right.0.cmp(&left.0));
    Ok(segments.into_iter().map(|(_, path)| path).collect())
}

fn segment_index(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("events-")?.strip_suffix(".jsonl")?;
    if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn segment_head(path: &Path) -> Result<Option<u64>> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file(), "event log segment is not a regular file");
    if meta.len() == 0 {
        return Ok(None);
    }
    let start = meta.len().saturating_sub(TAIL_WINDOW_BYTES);
    let mut file = fs::File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.take(TAIL_WINDOW_BYTES).read_to_end(&mut tail)?;
    last_complete_seq(&tail, start == 0)
}

/// The `seq` of the last complete, non-blank line. Bytes after the final
/// newline are a torn append and are ignored, exactly as the writer would.
fn last_complete_seq(tail: &[u8], window_starts_file: bool) -> Result<Option<u64>> {
    let Some(end) = tail.iter().rposition(|byte| *byte == b'\n') else {
        return Ok(None);
    };
    let lines: Vec<&[u8]> = tail[..end].split(|byte| *byte == b'\n').collect();
    for (index, line) in lines.iter().enumerate().rev() {
        if index == 0 && !window_starts_file {
            bail!("event log line exceeds the tail window");
        }
        if !line.trim_ascii().is_empty() {
            let parsed: SeqOnly =
                serde_json::from_slice(line).context("event log head is malformed")?;
            return Ok(Some(parsed.seq));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(seq: u64) -> String {
        format!("{{\"seq\":{seq},\"eventKind\":\"synthetic\"}}\n")
    }

    #[test]
    fn absent_log_is_unknown_and_never_created() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        assert_eq!(event_log_head(&log).unwrap(), None);
        assert!(!log.exists());
    }

    #[test]
    fn head_is_the_last_complete_line_of_the_newest_non_empty_segment() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("events-000000.jsonl"), line(1) + &line(2)).unwrap();
        fs::write(
            dir.path().join("events-000001.jsonl"),
            line(3) + &line(4) + "\n{\"seq\":5,\"torn",
        )
        .unwrap();
        fs::write(dir.path().join("events-000002.jsonl"), b"").unwrap();
        fs::write(dir.path().join("notes.txt"), b"ignored").unwrap();
        let before = fs::read(dir.path().join("events-000001.jsonl")).unwrap();
        assert_eq!(event_log_head(dir.path()).unwrap(), Some(4));
        assert_eq!(
            fs::read(dir.path().join("events-000001.jsonl")).unwrap(),
            before,
            "torn tail is ignored, never truncated"
        );
    }

    #[test]
    fn malformed_head_is_an_error_not_an_empty_log() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("events-000000.jsonl"), "not json\n").unwrap();
        assert!(event_log_head(dir.path()).is_err());
    }

    #[test]
    fn partial_window_never_parses_a_line_fragment() {
        assert!(last_complete_seq(b"\"seq\":9}\n", false).is_err());
        assert_eq!(
            last_complete_seq(&line(9).into_bytes(), true).unwrap(),
            Some(9)
        );
        assert_eq!(last_complete_seq(b"no newline yet", true).unwrap(), None);
    }

    #[test]
    fn segment_names_must_match_the_log_format() {
        assert_eq!(segment_index("events-000012.jsonl"), Some(12));
        assert_eq!(segment_index("events-12.jsonl"), None);
        assert_eq!(segment_index("events-00001a.jsonl"), None);
        assert_eq!(segment_index("checkpoints"), None);
    }
}
