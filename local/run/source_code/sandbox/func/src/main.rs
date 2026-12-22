use axum::extract::{Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use easyreversesteal_local_shared::{
    ActionResp, DataResp, HostRpcReq, HostRpcResp, LogsResp, StartTrapReq, TransferPermissionReq,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tower_http::services::{ServeDir, ServeFile};

const SECURITY_HEADERS: [(HeaderName, HeaderValue); 10] = [
    (
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    ),
    (
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    ),
    (
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    ),
    (
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin-allow-popups"),
    ),
    (
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    ),
    (
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("frame-ancestors *"),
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
        HeaderValue::from_static("Authorization, Content-Type"),
    ),
    (
        HeaderName::from_static("access-control-max-age"),
        HeaderValue::from_static("86400"),
    ),
];

#[derive(Clone)]
struct AppState {
    host_sock: PathBuf,
    allowed_hosts: Arc<Vec<String>>,
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    for (name, value) in &SECURITY_HEADERS {
        headers.insert(name.clone(), value.clone());
    }
    resp
}

async fn options_preflight_middleware(req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        return StatusCode::NO_CONTENT.into_response();
    }
    next.run(req).await
}

async fn host_guard_middleware(
    State(st): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let h = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if h.is_empty() || !st.allowed_hosts.iter().any(|allowed| allowed == &h) {
        return (
            StatusCode::FORBIDDEN,
            Json(ActionResp {
                ok: false,
                error: Some("Forbidden Host".into()),
            }),
        )
            .into_response();
    }
    next.run(req).await
}

struct AppError(StatusCode, String);

impl AppError {
    fn from_upstream(code: u16, fallback: StatusCode, detail: String) -> Self {
        let status = StatusCode::from_u16(code).unwrap_or(fallback);
        Self(status, detail)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let public_msg = if self.0.is_server_error() {
            eprintln!(
                "✗ [local-sandbox] {} internal error: {}",
                self.0.as_u16(),
                self.1
            );
            "服务内部错误，请稍后重试".to_string()
        } else {
            self.1
        };
        let body = Json(ActionResp {
            ok: false,
            error: Some(public_msg),
        });
        (self.0, body).into_response()
    }
}

async fn rpc_call(sock: &Path, req: &HostRpcReq) -> Result<HostRpcResp, AppError> {
    let stream = UnixStream::connect(sock)
        .await
        .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "宿主机代理不可用".into()))?;
    let (read_half, mut write_half) = stream.into_split();
    let mut line = serde_json::to_string(req)
        .map_err(|_| AppError(StatusCode::INTERNAL_SERVER_ERROR, "请求编码失败".into()))?;
    line.push('\n');
    write_half
        .write_all(line.as_bytes())
        .await
        .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "发送请求失败".into()))?;
    let mut reader = BufReader::new(read_half.take(2 * 1024 * 1024));
    let mut resp_line = String::new();
    match tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut resp_line)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return Err(AppError(StatusCode::BAD_GATEWAY, "读取宿主机响应失败".into())),
        Err(_) => return Err(AppError(StatusCode::BAD_GATEWAY, "宿主机响应超时".into())),
    }
    if resp_line.is_empty() {
        return Err(AppError(StatusCode::BAD_GATEWAY, "宿主机返回空响应".into()));
    }
    serde_json::from_str(&resp_line)
        .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "宿主机响应解析失败".into()))
}

async fn health() -> Json<ActionResp> {
    Json(ActionResp {
        ok: true,
        error: None,
    })
}

async fn api_check_balance(State(st): State<AppState>) -> Result<Response, AppError> {
    match rpc_call(&st.host_sock, &HostRpcReq::CheckBalance).await? {
        HostRpcResp::Balance { data } => Ok(Json(DataResp {
            ok: true,
            data: Some(data),
            error: None,
        })
        .into_response()),
        HostRpcResp::Err { code, error } => Err(AppError::from_upstream(
            code,
            StatusCode::INTERNAL_SERVER_ERROR,
            error,
        )),
        _ => Err(AppError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "响应类型不匹配".into(),
        )),
    }
}

async fn api_transfer_permission(
    State(st): State<AppState>,
    body: Option<Json<TransferPermissionReq>>,
) -> Result<Response, AppError> {
    let fund_amount = body.map_or(102, |Json(b)| b.fund_amount);
    let req = HostRpcReq::TransferPermission { fund_amount };
    match rpc_call(&st.host_sock, &req).await? {
        HostRpcResp::Transfer { resp } => Ok(Json(resp).into_response()),
        HostRpcResp::Err { code, error } => Err(AppError::from_upstream(
            code,
            StatusCode::INTERNAL_SERVER_ERROR,
            error,
        )),
        _ => Err(AppError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "响应类型不匹配".into(),
        )),
    }
}

async fn api_simple_action(st: &AppState, req: HostRpcReq) -> Result<Response, AppError> {
    match rpc_call(&st.host_sock, &req).await? {
        HostRpcResp::Ok => Ok(Json(ActionResp {
            ok: true,
            error: None,
        })
        .into_response()),
        HostRpcResp::Err { code, error } => {
            if code >= 500 {
                Err(AppError::from_upstream(
                    code,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error,
                ))
            } else {
                Ok(Json(ActionResp {
                    ok: false,
                    error: Some(error),
                })
                .into_response())
            }
        }
        _ => Err(AppError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "响应类型不匹配".into(),
        )),
    }
}

async fn api_start_monitor(State(st): State<AppState>) -> Result<Response, AppError> {
    api_simple_action(&st, HostRpcReq::StartMonitor).await
}

async fn api_stop_monitor(State(st): State<AppState>) -> Result<Response, AppError> {
    api_simple_action(&st, HostRpcReq::StopMonitor).await
}

async fn api_start_trap(
    State(st): State<AppState>,
    body: Option<Json<StartTrapReq>>,
) -> Result<Response, AppError> {
    let (usdt_amount, cooldown) = body.map_or((10.0, 60), |Json(b)| (b.usdt_amount, b.cooldown));
    api_simple_action(
        &st,
        HostRpcReq::StartTrap {
            usdt_amount,
            cooldown,
        },
    )
    .await
}

async fn api_stop_trap(State(st): State<AppState>) -> Result<Response, AppError> {
    api_simple_action(&st, HostRpcReq::StopTrap).await
}

async fn api_logs(State(st): State<AppState>) -> Result<Response, AppError> {
    match rpc_call(&st.host_sock, &HostRpcReq::GetLogs).await? {
        HostRpcResp::Logs { logs } => Ok(Json(LogsResp { ok: true, logs }).into_response()),
        HostRpcResp::Err { code, error } => Err(AppError::from_upstream(
            code,
            StatusCode::INTERNAL_SERVER_ERROR,
            error,
        )),
        _ => Err(AppError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "响应类型不匹配".into(),
        )),
    }
}

async fn api_state(State(st): State<AppState>) -> Result<Response, AppError> {
    match rpc_call(&st.host_sock, &HostRpcReq::GetState).await? {
        HostRpcResp::State { state } => Ok(Json(*state).into_response()),
        HostRpcResp::Err { code, error } => Err(AppError::from_upstream(
            code,
            StatusCode::INTERNAL_SERVER_ERROR,
            error,
        )),
        _ => Err(AppError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "响应类型不匹配".into(),
        )),
    }
}

fn build_allowed_hosts(listen: &str) -> Vec<String> {
    let port = listen.rsplit(':').next().unwrap_or("9013");
    vec![
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
    ]
}

fn build_router(state: AppState, web_dir: &Path) -> Router {
    let index_file = web_dir.join("index.html");
    let static_svc = ServeDir::new(web_dir).fallback(ServeFile::new(index_file));

    Router::new()
        .route("/health", get(health))
        .route("/api/check_balance", get(api_check_balance))
        .route("/api/transfer_permission", post(api_transfer_permission))
        .route("/api/start_monitor", post(api_start_monitor))
        .route("/api/stop_monitor", post(api_stop_monitor))
        .route("/api/start_trap", post(api_start_trap))
        .route("/api/stop_trap", post(api_stop_trap))
        .route("/api/logs", get(api_logs))
        .route("/api/state", get(api_state))
        .fallback_service(static_svc)
        .layer(middleware::from_fn(options_preflight_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_guard_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

struct CliArgs {
    app_sock: Option<PathBuf>,
    listen: Option<String>,
    host_sock: PathBuf,
    web_dir: PathBuf,
    allowed_listen: String,
}

fn parse_args() -> CliArgs {
    let mut args = std::env::args().skip(1);
    let mut app_sock: Option<PathBuf> = None;
    let mut listen: Option<String> = None;
    let mut host_sock = PathBuf::from("../run/var/host.sock");
    let mut web_dir = PathBuf::from("web");
    let mut allowed_listen = "127.0.0.1:9013".to_string();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--app-sock" => {
                if let Some(v) = args.next() {
                    app_sock = Some(PathBuf::from(v));
                }
            }
            "--listen" => {
                if let Some(v) = args.next() {
                    allowed_listen.clone_from(&v);
                    listen = Some(v);
                }
            }
            "--host-sock" => {
                if let Some(v) = args.next() {
                    host_sock = PathBuf::from(v);
                }
            }
            "--web-dir" => {
                if let Some(v) = args.next() {
                    web_dir = PathBuf::from(v);
                }
            }
            "--allowed-listen" => {
                if let Some(v) = args.next() {
                    allowed_listen = v;
                }
            }
            _ => {}
        }
    }
    if app_sock.is_none() && listen.is_none() {
        app_sock = Some(PathBuf::from("../run/var/app.sock"));
    }
    CliArgs {
        app_sock,
        listen,
        host_sock,
        web_dir,
        allowed_listen,
    }
}

#[tokio::main]
async fn main() {
    let cli = parse_args();
    let state = AppState {
        host_sock: cli.host_sock,
        allowed_hosts: Arc::new(build_allowed_hosts(&cli.allowed_listen)),
    };
    let app = build_router(state, &cli.web_dir);

    if let Some(sock) = cli.app_sock {
        match std::fs::remove_file(&sock) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("✗ 清理旧 Socket {} 失败: {e}", sock.display());
                std::process::exit(1);
            }
        }
        let listener = match UnixListener::bind(&sock) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("✗ 绑定 {} 失败: {e}", sock.display());
                std::process::exit(1);
            }
        };
        if let Err(e) = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)) {
            eprintln!("✗ 设置 {} 权限 0600 失败: {e}", sock.display());
            std::process::exit(1);
        }
        println!("==> local-sandbox listening on {}", sock.display());
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("✗ local-sandbox 异常退出: {e}");
            std::process::exit(1);
        }
    } else if let Some(addr) = cli.listen {
        let listener = match TcpListener::bind(&addr).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("✗ 绑定 {addr} 失败: {e}");
                std::process::exit(1);
            }
        };
        println!("==> local-sandbox listening on http://{addr}");
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("✗ local-sandbox 异常退出: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn security_headers_host_guard_and_5xx_sanitization() {
        let dir = std::env::temp_dir().join(format!("ers_lsandbox_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "<!doctype html><html></html>").unwrap();

        let state = AppState {
            host_sock: dir.join("missing.sock"),
            allowed_hosts: Arc::new(build_allowed_hosts("127.0.0.1:9013")),
        };
        let app = build_router(state, &dir);

        // 1. /health returns 200 with security & CORS headers and allows iframe embedding
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .header("host", "127.0.0.1:9013")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("x-frame-options").is_none());
        for (name, expected) in &SECURITY_HEADERS {
            assert_eq!(resp.headers().get(name), Some(expected), "missing {name}");
        }

        // 1b. OPTIONS preflight returns 204 with CORS + security headers
        let opt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/state")
                    .header("host", "127.0.0.1:9013")
                    .header("origin", "http://127.0.0.1:9000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(opt.status(), StatusCode::NO_CONTENT);
        assert!(opt.headers().get("x-frame-options").is_none());
        for (name, expected) in &SECURITY_HEADERS {
            assert_eq!(opt.headers().get(name), Some(expected), "missing {name}");
        }

        // 2. DNS Rebinding Host header rejected with 403 + security headers (including OPTIONS & missing Host)
        let evil = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .header("host", "evil.attacker.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(evil.status(), StatusCode::FORBIDDEN);
        for (name, expected) in &SECURITY_HEADERS {
            assert_eq!(evil.headers().get(name), Some(expected));
        }

        let evil_opt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/state")
                    .header("host", "evil.attacker.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(evil_opt.status(), StatusCode::FORBIDDEN);
        for (name, expected) in &SECURITY_HEADERS {
            assert_eq!(evil_opt.headers().get(name), Some(expected));
        }

        let missing_host = app
            .clone()
            .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing_host.status(), StatusCode::FORBIDDEN);

        // 3. 5xx response sanitized
        let err_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/state")
                    .header("host", "127.0.0.1:9013")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(err_resp.status(), StatusCode::BAD_GATEWAY);
        let body = err_resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("missing.sock"));
        assert!(text.contains("服务内部错误"));

        let r500 = AppError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SELECT * FROM secrets at /Volumes/floder/data.db".into(),
        )
        .into_response();
        let b500 = r500.into_body().collect().await.unwrap().to_bytes();
        let t500 = String::from_utf8_lossy(&b500);
        assert!(!t500.contains("SELECT"));
        assert!(!t500.contains("/Volumes"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
