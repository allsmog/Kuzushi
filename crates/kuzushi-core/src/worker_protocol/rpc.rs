use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum RpcId {
    Number(u64),
    String(String),
}

impl From<u64> for RpcId {
    fn from(value: u64) -> Self {
        Self::Number(value)
    }
}

impl From<String> for RpcId {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for RpcId {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum RpcMessage {
    Request {
        jsonrpc: String,
        id: RpcId,
        method: String,
        #[serde(default)]
        params: Value,
    },
    Response {
        jsonrpc: String,
        id: RpcId,
        result: Value,
    },
    ErrorResponse {
        jsonrpc: String,
        id: RpcId,
        error: RpcError,
    },
    Notification {
        jsonrpc: String,
        method: String,
        #[serde(default)]
        params: Value,
    },
}

impl RpcMessage {
    pub fn request(id: impl Into<RpcId>, method: impl Into<String>, params: Value) -> Self {
        Self::Request {
            jsonrpc: "2.0".to_string(),
            id: id.into(),
            method: method.into(),
            params,
        }
    }

    pub fn response(id: impl Into<RpcId>, result: Value) -> Self {
        Self::Response {
            jsonrpc: "2.0".to_string(),
            id: id.into(),
            result,
        }
    }

    pub fn error_response(id: impl Into<RpcId>, error: RpcError) -> Self {
        Self::ErrorResponse {
            jsonrpc: "2.0".to_string(),
            id: id.into(),
            error,
        }
    }

    pub fn notification(method: impl Into<String>, params: Value) -> Self {
        Self::Notification {
            jsonrpc: "2.0".to_string(),
            method: method.into(),
            params,
        }
    }

    fn jsonrpc_version(&self) -> &str {
        match self {
            Self::Request { jsonrpc, .. }
            | Self::Response { jsonrpc, .. }
            | Self::ErrorResponse { jsonrpc, .. }
            | Self::Notification { jsonrpc, .. } => jsonrpc,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

impl From<KwpError> for RpcError {
    fn from(error: KwpError) -> Self {
        Self {
            code: error.code(),
            message: error.to_string(),
        }
    }
}

pub fn encode_rpc_line(message: &RpcMessage) -> Result<Vec<u8>, KwpError> {
    validate_rpc_version(message)?;
    let mut bytes =
        serde_json::to_vec(message).map_err(|error| KwpError::Internal(error.to_string()))?;
    enforce_message_size(bytes.len().saturating_add(1), "rpc.message_bytes")?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn decode_rpc_line(bytes: &[u8]) -> Result<RpcMessage, KwpError> {
    enforce_message_size(bytes.len(), "rpc.message_bytes")?;
    let message =
        serde_json::from_slice(bytes).map_err(|error| KwpError::BadRequest(error.to_string()))?;
    validate_rpc_version(&message)?;
    Ok(message)
}

pub(super) fn enforce_message_size(bytes: usize, resource: &str) -> Result<(), KwpError> {
    if bytes > KWP_MAX_MESSAGE_BYTES {
        Err(KwpError::quota(resource))
    } else {
        Ok(())
    }
}

fn validate_rpc_version(message: &RpcMessage) -> Result<(), KwpError> {
    if message.jsonrpc_version() == "2.0" {
        Ok(())
    } else {
        Err(KwpError::BadRequest(
            "jsonrpc version must be 2.0".to_string(),
        ))
    }
}
