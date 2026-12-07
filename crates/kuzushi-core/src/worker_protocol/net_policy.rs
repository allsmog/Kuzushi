use super::*;

#[derive(Debug)]
pub(super) struct ValidatedNetFetch {
    pub(super) request: NetFetchRequest,
    pub(super) endpoint: NetEndpoint,
    pub(super) pinned_addr: SocketAddr,
    pub(super) response_byte_limit: Option<u64>,
}

pub(super) struct NetResponseArtifactRequest {
    pub(super) path: String,
    pub(super) media_type: Option<String>,
}

impl NetResponseArtifactRequest {
    pub(super) fn from_request(request: &NetFetchRequest) -> Option<Self> {
        request.response_artifact_path.as_ref().map(|path| Self {
            path: path.clone(),
            media_type: request.response_media_type.clone(),
        })
    }
}

pub(super) fn validate_net_fetch_request(
    grant: &NetGrant,
    request: NetFetchRequest,
) -> Result<ValidatedNetFetch, KwpError> {
    let endpoint = parse_https_endpoint(&request.url)?;
    if is_forbidden_net_host(&endpoint.host) {
        return Err(KwpError::denied("net.ssr.host"));
    }
    if !grant
        .allow
        .iter()
        .any(|pattern| pattern.matches(&endpoint.host, endpoint.port))
    {
        return Err(KwpError::denied("net.host"));
    }
    if let Some(credential_name) = request.credential_name.as_deref() {
        validate_named_credential(grant, credential_name)?;
    }
    validate_net_request_size(grant, &request)?;
    let pinned_addr = resolve_public_endpoint(&endpoint)?;
    Ok(ValidatedNetFetch {
        request: with_host_controlled_headers(strip_untrusted_headers(request))?,
        endpoint,
        pinned_addr,
        response_byte_limit: grant.max_bytes_per_invocation,
    })
}

#[derive(Debug)]
pub(super) struct NetEndpoint {
    pub(super) host: String,
    pub(super) port: u16,
}

fn parse_https_endpoint(raw: &str) -> Result<NetEndpoint, KwpError> {
    let url = Url::parse(raw).map_err(|_| KwpError::denied("net.url"))?;
    if url.scheme() != "https" {
        return Err(KwpError::denied("net.scheme"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(KwpError::denied("net.userinfo"));
    }
    let host = url
        .host_str()
        .map(normalized_net_host)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| KwpError::denied("net.host"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| KwpError::denied("net.port"))?;
    Ok(NetEndpoint { host, port })
}

fn normalized_net_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn validate_named_credential(grant: &NetGrant, credential_name: &str) -> Result<(), KwpError> {
    if grant
        .credentials
        .iter()
        .any(|allowed| allowed == credential_name)
    {
        Ok(())
    } else {
        Err(KwpError::denied("net.credential"))
    }
}

fn validate_net_request_size(grant: &NetGrant, request: &NetFetchRequest) -> Result<(), KwpError> {
    let Some(max) = grant.max_bytes_per_invocation else {
        return Ok(());
    };
    check_u64(Some(net_request_body_len(request)?), Some(max), "net.bytes")
}

pub(super) fn net_request_body_len(request: &NetFetchRequest) -> Result<u64, KwpError> {
    let Some(body) = request.body_base64.as_ref() else {
        return Ok(0);
    };
    Ok(BASE64
        .decode(body.as_bytes())
        .map_err(|_| KwpError::BadRequest("net body_base64 is invalid".to_string()))?
        .len() as u64)
}

pub(super) fn net_result_body_len(result: &NetFetchResult) -> Result<u64, KwpError> {
    let Some(body) = result.body_base64.as_ref() else {
        return Ok(0);
    };
    Ok(BASE64
        .decode(body.as_bytes())
        .map_err(|_| KwpError::Internal("net response body_base64 is invalid".to_string()))?
        .len() as u64)
}

fn resolve_public_endpoint(endpoint: &NetEndpoint) -> Result<SocketAddr, KwpError> {
    if let Ok(ip) = endpoint.host.parse::<IpAddr>() {
        ensure_public_ip(ip)?;
        return Ok(SocketAddr::new(ip, endpoint.port));
    }
    let addrs = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|_| KwpError::denied("net.dns"))?
        .collect::<Vec<_>>();
    validated_public_socket(addrs)
}

pub(super) fn validated_public_socket(addrs: Vec<SocketAddr>) -> Result<SocketAddr, KwpError> {
    let pinned = *addrs.first().ok_or_else(|| KwpError::denied("net.dns"))?;
    for addr in addrs {
        ensure_public_socket(addr)?;
    }
    Ok(pinned)
}

fn ensure_public_socket(addr: SocketAddr) -> Result<(), KwpError> {
    ensure_public_ip(addr.ip())
}

fn ensure_public_ip(ip: IpAddr) -> Result<(), KwpError> {
    if is_forbidden_net_ip(ip) {
        Err(KwpError::denied("net.ssr.ip"))
    } else {
        Ok(())
    }
}

fn is_forbidden_net_host(host: &str) -> bool {
    matches!(
        host,
        "localhost" | "metadata" | "metadata.google.internal" | "169.254.169.254"
    ) || host.ends_with(".localhost")
        || host.ends_with(".local")
}

fn is_forbidden_net_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_forbidden_ipv4(ip),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        }
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || octets[0] == 0
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 198 && matches!(octets[1], 18 | 19))
        || octets[0] >= 240
}

fn strip_untrusted_headers(mut request: NetFetchRequest) -> NetFetchRequest {
    request.headers.retain(|name, _| {
        let lower = name.to_ascii_lowercase();
        lower != "authorization"
            && lower != "cookie"
            && !lower.starts_with("proxy-")
            && !lower.starts_with("x-forwarded-")
    });
    request
}

fn with_host_controlled_headers(mut request: NetFetchRequest) -> Result<NetFetchRequest, KwpError> {
    if let Some(credential_name) = request.credential_name.as_deref() {
        if let Some(token) = named_credential_token(credential_name)? {
            request
                .headers
                .insert("authorization".to_string(), format!("Bearer {token}"));
        }
    }
    Ok(request)
}

pub(super) fn spill_net_response_artifact(
    root: &Path,
    grant: &ArtifactsGrant,
    total_bytes: &mut u64,
    request: NetResponseArtifactRequest,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ArtifactRef, KwpError> {
    validate_relative_path(&request.path).map_err(|_| KwpError::denied("artifact.path"))?;
    ensure_artifact_byte_budget(grant, *total_bytes, body.len() as u64)?;
    let media_type = request
        .media_type
        .filter(|value| !value.trim().is_empty())
        .or_else(|| response_content_type(headers))
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let path = resolve_write_path(root, &request.path)?;
    write_fs_file_no_follow(&path, body, false)?;
    let artifact = ArtifactRef {
        path: request.path,
        media_type,
        sha256: None,
    };
    verify_artifact_ref(root, grant, total_bytes, artifact)
}

fn response_content_type(headers: &BTreeMap<String, String>) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.to_string())
        .filter(|value| !value.trim().is_empty())
}

fn named_credential_token(name: &str) -> Result<Option<String>, KwpError> {
    let env_name = credential_env_name(name)?;
    Ok(std::env::var(env_name)
        .ok()
        .filter(|value| !value.trim().is_empty()))
}

fn credential_env_name(name: &str) -> Result<String, KwpError> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(KwpError::denied("net.credential"));
    }
    Ok(format!("KUZUSHI_CREDENTIAL_{}", name.to_ascii_uppercase()))
}
