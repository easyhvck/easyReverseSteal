use crate::db::HostDb;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

pub const ALLOWED_TRON_HOSTS: [&str; 3] = [
    "api.trongrid.io",
    "api.tronstack.io",
    "tron-rpc.publicnode.com",
];

pub const TRON_NODES: [&str; 3] = [
    "https://api.trongrid.io",
    "https://api.tronstack.io",
    "https://tron-rpc.publicnode.com",
];

#[derive(Deserialize)]
struct EgressReq {
    url: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    body: Option<Value>,
}

#[derive(Serialize)]
struct EgressResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// 校验解析后的 IP：拦截 IPv4/IPv6 私网、回环、链路本地、IPv4 映射私网与保留段；
/// 显式放行 Clash/Mihomo 198.18.0.0/15 fake-ip。
pub fn is_ip_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_v4_allowed(v4),
        IpAddr::V6(v6) => is_v6_allowed(v6),
    }
}

fn is_v4_allowed(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
        return true;
    }
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || oct[0] == 0
        || oct[0] >= 240
        || (oct[0] == 100 && (oct[1] & 0xc0) == 64))
}

fn is_v6_allowed(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_v4_allowed(mapped);
    }
    let seg = v6.segments();
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_ipv4_compat = seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    let is_nat64 = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    !(v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || is_ipv4_compat
        || is_nat64)
}

pub fn validate_whitelisted_url(url: &str) -> Result<(String, u16), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "非法目标 URL".to_string())?;
    if parsed.scheme() != "https" {
        return Err("仅允许 HTTPS 出站请求".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("非法目标主机".to_string());
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| "非法目标主机".to_string())?
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(0);
    if port != 443 {
        return Err("仅允许 443 端口".to_string());
    }
    if host_str.parse::<IpAddr>().is_ok()
        || host_str
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
    {
        return Err("禁止直接访问裸 IP".to_string());
    }
    if !ALLOWED_TRON_HOSTS.iter().any(|allowed| *allowed == host_str) {
        return Err(format!("域名不在白名单内: {host_str}"));
    }
    Ok((host_str, port))
}

async fn resolve_and_pin(host: &str, port: u16) -> Result<SocketAddr, String> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS 解析失败 ({host}): {e}"))?;
    let mut pinned: Option<SocketAddr> = None;
    for addr in addrs {
        if !is_ip_allowed(addr.ip()) {
            return Err(format!("拦截私网或非法解析地址: {}", addr.ip()));
        }
        if pinned.is_none() {
            pinned = Some(addr);
        }
    }
    pinned.ok_or_else(|| format!("DNS 未返回可用地址: {host}"))
}

/// 通过白名单 + DNS Pinning + 禁 3xx 重定向向 TRON 节点发起 JSON 请求。
pub async fn tron_json_request(
    url: &str,
    method: &str,
    body: Option<&Value>,
    db: Option<&HostDb>,
) -> Result<(u16, Value), String> {
    let (host, port) = match validate_whitelisted_url(url) {
        Ok(v) => v,
        Err(e) => {
            if let Some(d) = db {
                d.record_audit("EGRESS_DENY", &format!("url={url} err={e}"))
                    .await;
            }
            return Err(e);
        }
    };

    let pinned = match resolve_and_pin(&host, port).await {
        Ok(addr) => addr,
        Err(e) => {
            if let Some(d) = db {
                d.record_audit("EGRESS_DENY", &format!("url={url} err={e}"))
                    .await;
            }
            return Err(e);
        }
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve(&host, pinned)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| format!("构建出站 HTTP 客户端失败: {e}"))?;

    let req_builder = match method.to_ascii_uppercase().as_str() {
        "GET" => client.get(url),
        "POST" => {
            let b = client.post(url);
            if let Some(payload) = body {
                b.json(payload)
            } else {
                b.header("Content-Type", "application/json").body("{}")
            }
        }
        other => return Err(format!("不支持的 HTTP 方法: {other}")),
    };

    let resp = req_builder
        .send()
        .await
        .map_err(|e| format!("请求 TRON 节点失败 ({host}): {e}"))?;
    let status = resp.status();
    if status.is_redirection() {
        if let Some(d) = db {
            d.record_audit("EGRESS_DENY", &format!("redirect_blocked url={url}"))
                .await;
        }
        return Err("已拦截不受控的 3xx 重定向".to_string());
    }
    let code = status.as_u16();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取 TRON 节点响应失败: {e}"))?;
    let parsed: Value = if text.trim().is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(&text)
            .map_err(|e| format!("解析 TRON 节点 JSON 失败: {e}"))?
    };
    Ok((code, parsed))
}

pub async fn serve_egress_sock(sock_path: PathBuf, db: HostDb) -> std::io::Result<()> {
    match std::fs::remove_file(&sock_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&sock_path)?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

    loop {
        let (stream, _) = listener.accept().await?;
        let db_c = db.clone();
        tokio::spawn(async move {
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half.take(64 * 1024));
            let mut line = String::new();
            match tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line)).await {
                Ok(Ok(0)) => return,
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    eprintln!("✗ egress.sock 读取失败: {e}");
                    return;
                }
                Err(_) => {
                    eprintln!("✗ egress.sock 读取超时");
                    return;
                }
            }
            let resp = match serde_json::from_str::<EgressReq>(&line) {
                Ok(req) => {
                    let method = req.method.as_deref().unwrap_or("POST");
                    match tron_json_request(&req.url, method, req.body.as_ref(), Some(&db_c)).await
                    {
                        Ok((status, body)) => EgressResp {
                            ok: true,
                            status: Some(status),
                            body: Some(body),
                            error: None,
                        },
                        Err(err) => EgressResp {
                            ok: false,
                            status: None,
                            body: None,
                            error: Some(err),
                        },
                    }
                }
                Err(_) => EgressResp {
                    ok: false,
                    status: None,
                    body: None,
                    error: Some("invalid egress request".to_string()),
                },
            };
            match serde_json::to_string(&resp) {
                Ok(mut out) => {
                    out.push('\n');
                    if let Err(e) = write_half.write_all(out.as_bytes()).await {
                        eprintln!("✗ egress.sock 写回响应失败: {e}");
                    }
                }
                Err(e) => eprintln!("✗ egress.sock 序列化响应失败: {e}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_ip_rules_v4_and_v6() {
        assert!(!is_ip_allowed("127.0.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("0.1.2.3".parse().unwrap()));
        assert!(!is_ip_allowed("240.0.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("10.0.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("172.16.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("192.168.1.1".parse().unwrap()));
        assert!(!is_ip_allowed("169.254.169.254".parse().unwrap()));
        assert!(!is_ip_allowed("100.64.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("::127.0.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("::1".parse().unwrap()));
        assert!(!is_ip_allowed("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_ip_allowed("::ffff:10.0.0.5".parse().unwrap()));
        assert!(!is_ip_allowed("fc00::1".parse().unwrap()));
        assert!(!is_ip_allowed("fe80::1".parse().unwrap()));
        assert!(is_ip_allowed("198.18.0.1".parse().unwrap()));
        assert!(is_ip_allowed("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn tron_whitelist_validation() {
        assert!(validate_whitelisted_url("https://api.trongrid.io/wallet/getaccount").is_ok());
        assert!(validate_whitelisted_url("https://api.tronstack.io/wallet/broadcasttransaction").is_ok());
        assert!(validate_whitelisted_url("https://tron-rpc.publicnode.com/wallet/getaccount").is_ok());
        assert!(validate_whitelisted_url("http://api.trongrid.io/wallet/getaccount").is_err());
        assert!(validate_whitelisted_url("https://evil.example.com/wallet/getaccount").is_err());
        assert!(validate_whitelisted_url("https://127.0.0.1/wallet/getaccount").is_err());
        assert!(validate_whitelisted_url("https://api.trongrid.io:8443/wallet/getaccount").is_err());
    }
}
