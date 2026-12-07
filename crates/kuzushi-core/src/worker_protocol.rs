//! Kuzushi Worker Protocol (KWP) v0.1 host primitives.
//!
//! This module implements the policy/data surface for out-of-process modules:
//! digest-pinned trust, immutable grants, invocation-scoped broker checks,
//! host-mediated MCP composition, fuzz execution delegation, audit records,
//! JSON-RPC message shapes, and the Node worker host session.
//!
//! The submodules are one module split by concern; each starts with
//! `use super::*` and is re-exported here so `crate::worker_protocol::X`
//! paths stay stable.

mod audit_append;
mod audit_integrity;
mod audit_log;
mod audit_writer;
mod bounded_capture;
mod broker_requests;
mod bundle;
mod bus_writer;
mod cost_ledger;
mod deadline;
mod directory;
mod error;
mod fuzz;
mod fuzz_process;
mod grant;
mod host_artifacts;
mod host_fs;
mod host_session;
mod host_session_audit;
mod host_session_fs;
mod host_session_services;
mod jsonl;
mod lockfile;
mod mcp_broker;
mod mcp_grant;
mod mcp_rpc;
mod mcp_stdio;
mod meters;
mod net;
mod net_policy;
mod node_worker;
mod path_validation;
mod policy;
mod request_validation;
mod rpc;
mod runtime_request;
mod signature;
mod stderr;
mod worker_findings;
mod worker_handshake;
mod worker_loop;
mod worker_result;
mod worker_stdout;

use self::audit_writer::{KwpAuditReservation, KwpAuditWriterLease};
use self::bounded_capture::{BoundedCapture, FUZZ_STDERR_LIMIT, FUZZ_STDOUT_LIMIT};
use self::bus_writer::append_bounded_bus_event;
use self::cost_ledger::{RunCostLedgerLease, RuntimeCostReservation};
use self::deadline::{broker_timeout_before, milliseconds, seconds};
use self::directory::{read_bounded_directory, FS_LIST_MAX_BYTES, FS_LIST_MAX_ENTRIES};
use self::jsonl::{
    read_bounded_jsonl, serialize_bounded_jsonl, MissingFile, AUDIT_JSONL_LIMITS, BUS_JSONL_LIMITS,
};
#[cfg(test)]
use self::net::{effective_net_response_limit, read_net_response_body};
use self::net::{PinnedHttpClientPool, DEFAULT_NET_TIMEOUT};
use self::policy::{
    audit_decision, authorize_artifact_grant, authorize_bus_topic, authorize_findings_grant,
    authorize_fs_grant, authorize_fuzz_grant, authorize_mcp_grant, authorize_runtime_grant,
    reserve_fuzz_job as reserve_fuzz_job_in_meter, reserve_mcp_call as reserve_mcp_call_in_meter,
    reserve_mcp_result as reserve_mcp_result_in_meter, validate_bus_topic, validate_fs_path,
    FsPolicyAction,
};
use self::stderr::{escape_child_diagnostic, SupervisedStderr};

pub use self::audit_integrity::*;
pub use self::audit_log::*;
pub use self::broker_requests::*;
pub use self::bundle::*;
pub use self::error::*;
pub use self::fuzz::*;
pub use self::grant::*;
pub use self::lockfile::*;
pub use self::mcp_broker::*;
pub use self::mcp_grant::*;
pub use self::node_worker::*;
pub use self::path_validation::*;
pub use self::rpc::*;
pub use self::signature::*;

use self::audit_append::*;
use self::fuzz_process::*;
use self::host_artifacts::*;
use self::host_fs::*;
use self::host_session::*;
use self::mcp_rpc::*;
use self::mcp_stdio::*;
use self::meters::*;
use self::net_policy::*;
use self::request_validation::*;
use self::runtime_request::*;
use self::worker_findings::*;
use self::worker_handshake::*;
use self::worker_loop::*;
use self::worker_result::*;
use self::worker_stdout::*;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use url::Url;

pub const KWP_VERSION: &str = "0.1.0";
pub const METHOD_MCP_CALL: &str = "kuzushi/mcp/call";
pub const METHOD_FUZZ_RUN: &str = "kuzushi/fuzz/run";
pub const METHOD_FS_READ: &str = "kuzushi/fs/read";
pub const METHOD_FS_WRITE: &str = "kuzushi/fs/write";
pub const METHOD_FS_LIST: &str = "kuzushi/fs/list";
pub const METHOD_FS_STAT: &str = "kuzushi/fs/stat";
pub const METHOD_FS_REMOVE: &str = "kuzushi/fs/remove";
pub const METHOD_RUNTIME_QUERY: &str = "kuzushi/runtime/query";
pub const METHOD_FINDINGS_CREATE: &str = "kuzushi/findings/create";
pub const METHOD_ARTIFACTS_RECORD: &str = "kuzushi/artifacts/record";
pub const METHOD_NET_FETCH: &str = "kuzushi/net/fetch";
pub const METHOD_BUS_PUBLISH: &str = "kuzushi/bus/publish";

const KWP_CANCEL_GRACE: Duration = Duration::from_millis(250);
const KWP_CANCEL_POLL: Duration = Duration::from_millis(50);
const KWP_AUDIT_SETTLEMENT_GRACE: Duration = Duration::from_millis(250);
const KWP_DEFAULT_MCP_TIMEOUT: Duration = Duration::from_secs(30);
const KWP_MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const KWP_MAX_FS_READ_BYTES: u64 = 64 * 1024 * 1024;
const KWP_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const KWP_MAX_NETWORK_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
const KWP_MAX_RUNTIME_OUTPUT_TOKENS: u32 = 65_536;
const KWP_WORKER_EPOCH: u64 = 1;
const KWP_AUDIT_ANCHOR_FILE: &str = "kwp-audit.anchor.json";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModuleId(pub String);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Digest(pub String);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InvocationId(pub String);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RunId(pub String);

#[cfg(test)]
mod tests;
