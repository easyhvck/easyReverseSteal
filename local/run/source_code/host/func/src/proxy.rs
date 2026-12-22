use crate::db::HostDb;
use crate::service::AppRuntime;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{header, HeaderMap, Method, Request, Response, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use easyreversesteal_local_shared::{
    DataResp, GeneratedWallet, ImportCompromisedReq, ImportedWalletInfo,
};
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UnixStream;

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

const SECURITY_HEADERS: [(HeaderName, HeaderValue); 9] = [
    (
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    ),
    (
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    ),
    (
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin-allow-popups"),
    ),
    (
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    ),
    (
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), camera=(), microphone=()"),
    ),
    (
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors *",
        ),
    ),
    (
        HeaderName::from_static("access-control-allow-origin"),
        HeaderValue::from_static("*"),
    ),
    (
        HeaderName::from_static("access-control-allow-methods"),
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    ),
    (
        HeaderName::from_static("access-control-allow-headers"),
        HeaderValue::from_static("*"),
    ),
];

#[derive(Clone)]
pub struct ProxyState {
    pub app_sock: PathBuf,
    pub db: HostDb,
    pub runtime: AppRuntime,
    pub allowed_hosts: Arc<Vec<String>>,
}

pub fn apply_security_and_cors_headers(resp: &mut Response<Body>) {
    let headers = resp.headers_mut();
    for (k, v) in &SECURITY_HEADERS {
        headers.insert(k.clone(), v.clone());
    }
}

fn plain_error(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut resp = (status, msg).into_response();
    apply_security_and_cors_headers(&mut resp);
    resp
}

fn json_error(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut resp = (status, [(header::CONTENT_TYPE, "application/json")], body).into_response();
    apply_security_and_cors_headers(&mut resp);
    resp
}

fn is_host_allowed(headers: &HeaderMap, allowed_hosts: &[String]) -> (bool, String) {
    let host_hdr = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ok = !host_hdr.is_empty() && allowed_hosts.iter().any(|h| h == &host_hdr);
    (ok, host_hdr)
}

async fn verify_host_or_403(state: &ProxyState, headers: &HeaderMap) -> Option<Response<Body>> {
    let (ok, host_hdr) = is_host_allowed(headers, &state.allowed_hosts);
    if !ok {
        state
            .db
            .record_audit("HOST_DENY", &format!("host={host_hdr}"))
            .await;
        return Some(plain_error(StatusCode::FORBIDDEN, "Forbidden Host"));
    }
    None
}

/// 敏感钱包生成接口直接由 local-host 处理，助记词与私钥绝不经由不可信的 local-sandbox 进程。
pub async fn handle_generate_wallet(
    State(state): State<ProxyState>,
    method: Method,
    headers: HeaderMap,
) -> Response<Body> {
    if let Some(resp) = verify_host_or_403(&state, &headers).await {
        return resp;
    }
    if method == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_security_and_cors_headers(&mut resp);
        return resp;
    }
    if method != Method::POST {
        return json_error(
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"ok":false,"error":"Method Not Allowed"}"#,
        );
    }
    let mut resp = match state.runtime.generate_wallet().await {
        Ok(data) => (
            StatusCode::OK,
            Json(DataResp::<GeneratedWallet> {
                ok: true,
                data: Some(data),
                error: None,
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(DataResp::<GeneratedWallet> {
                ok: false,
                data: None,
                error: Some(err),
            }),
        )
            .into_response(),
    };
    apply_security_and_cors_headers(&mut resp);
    resp
}

/// 敏感助记词导入接口直接由 local-host 处理，助记词绝不进入不可信的 local-sandbox 进程。
pub async fn handle_import_compromised(
    State(state): State<ProxyState>,
    req: Request<Body>,
) -> Response<Body> {
    if let Some(resp) = verify_host_or_403(&state, req.headers()).await {
        return resp;
    }
    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_security_and_cors_headers(&mut resp);
        return resp;
    }
    if req.method() != Method::POST {
        return json_error(
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"ok":false,"error":"Method Not Allowed"}"#,
        );
    }
    let bytes = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
        Ok(b) => b,
        Err(_) => return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large"),
    };
    let payload: ImportCompromisedReq = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                r#"{"ok":false,"error":"请求体 JSON 格式无效"}"#,
            );
        }
    };
    let mut resp = match state
        .runtime
        .import_compromised(&payload.mnemonic, payload.wallet_index)
        .await
    {
        Ok(data) => (
            StatusCode::OK,
            Json(DataResp::<ImportedWalletInfo> {
                ok: true,
                data: Some(data),
                error: None,
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(DataResp::<ImportedWalletInfo> {
                ok: false,
                data: None,
                error: Some(err),
            }),
        )
            .into_response(),
    };
    apply_security_and_cors_headers(&mut resp);
    resp
}

pub async fn forward_to_sandbox(
    State(state): State<ProxyState>,
    req: Request<Body>,
) -> Response<Body> {
    if let Some(resp) = verify_host_or_403(&state, req.headers()).await {
        return resp;
    }

    let (parts, body) = req.into_parts();
    let collected = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large"),
    };

    let stream = match UnixStream::connect(&state.app_sock).await {
        Ok(s) => s,
        Err(_) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"error":"sandbox unavailable"}"#,
            )
        }
    };

    let io = TokioIo::new(stream);
    let (mut sender, conn) = match http1::handshake(io).await {
        Ok(pair) => pair,
        Err(_) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"error":"sandbox handshake failed"}"#,
            );
        }
    };
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("✗ sandbox 上游连接异常: {e}");
        }
    });

    let mut fwd = Request::builder().method(parts.method).uri(parts.uri);
    for (k, v) in &parts.headers {
        let name = k.as_str().to_ascii_lowercase();
        if name == "connection" || name == "keep-alive" || name == "transfer-encoding" {
            continue;
        }
        fwd = fwd.header(k, v);
    }
    let Ok(fwd_req) = fwd.body(http_body_util::Full::new(collected)) else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"error":"failed to build upstream request"}"#,
        );
    };

    match sender.send_request(fwd_req).await {
        Ok(resp) => {
            let (rparts, rbody) = resp.into_parts();
            let bytes = match rbody.collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    eprintln!("✗ 读取 sandbox 上游响应体失败: {e}");
                    return json_error(
                        StatusCode::BAD_GATEWAY,
                        r#"{"error":"sandbox upstream body error"}"#,
                    );
                }
            };
            let mut out = Response::builder().status(rparts.status);
            for (k, v) in &rparts.headers {
                let name = k.as_str().to_ascii_lowercase();
                if name == "transfer-encoding" || name == "connection" {
                    continue;
                }
                out = out.header(k, v);
            }
            match out.body(Body::from(bytes)) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("✗ 构造代理响应失败: {e}");
                    json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        r#"{"error":"internal proxy error"}"#,
                    )
                }
            }
        }
        Err(_) => json_error(
            StatusCode::BAD_GATEWAY,
            r#"{"error":"sandbox request failed"}"#,
        ),
    }
}
