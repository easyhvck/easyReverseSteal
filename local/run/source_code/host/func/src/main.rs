mod db;
mod egress;
mod proxy;
mod service;
mod tron;

use axum::routing::any;
use axum::Router;
use db::HostDb;
use easyreversesteal_local_shared::{HostRpcReq, HostRpcResp};
use proxy::{
    forward_to_sandbox, handle_generate_wallet, handle_import_compromised, ProxyState,
};
use serde::Deserialize;
use service::AppRuntime;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};

const EXTERNAL_VOLUME_PREFIXES: [&str; 3] = ["/Volumes/", "/mnt/", "/media/"];

#[derive(Deserialize)]
struct ProjectConfig {
    #[serde(default)]
    local: LocalProjectConfig,
}

#[derive(Default, Deserialize)]
struct LocalProjectConfig {
    #[serde(default)]
    secrets_path: Option<String>,
    #[serde(default)]
    secrets_path_project: Option<String>,
}

fn parse_args() -> (String, PathBuf) {
    let mut args = std::env::args().skip(1);
    let mut listen = "127.0.0.1:9013".to_string();
    let mut var_dir = PathBuf::from("../run/var");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                if let Some(v) = args.next() {
                    listen = v;
                }
            }
            "--var-dir" => {
                if let Some(v) = args.next() {
                    var_dir = PathBuf::from(v);
                }
            }
            _ => {}
        }
    }
    (listen, var_dir)
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

fn validate_secrets_path_exists(resolved: &Path, cfg_hint: &str) -> Result<PathBuf, String> {
    let resolved_str = resolved.to_string_lossy();
    for prefix in EXTERNAL_VOLUME_PREFIXES {
        if resolved_str.starts_with(prefix) {
            let comps: Vec<Component<'_>> = resolved.components().collect();
            if comps.len() >= 3 {
                let mut mount_point = PathBuf::new();
                for c in comps.iter().take(3) {
                    mount_point.push(c.as_os_str());
                }
                if !mount_point.exists() {
                    return Err(format!(
                        "[P0-1] 外置卷未挂载: {}（目标敏感目录: {}，配置项: {}）",
                        mount_point.display(),
                        resolved.display(),
                        cfg_hint
                    ));
                }
            }
        }
    }
    if !resolved.is_dir() {
        return Err(format!(
            "[P0-1] 外置敏感目录不存在（禁止自动建空库）: {}（配置项: {}）",
            resolved.display(),
            cfg_hint
        ));
    }
    Ok(resolved.to_path_buf())
}

fn resolve_secrets_from_project_json(project_root: &Path, raw_json: &str) -> Result<PathBuf, String> {
    let cfg: ProjectConfig =
        serde_json::from_str(raw_json).map_err(|e| format!("解析 project.json 失败: {e}"))?;
    let sp = cfg.local.secrets_path.unwrap_or_default().trim().to_string();
    let spp = cfg
        .local
        .secrets_path_project
        .unwrap_or_default()
        .trim()
        .to_string();

    if !sp.is_empty() && !spp.is_empty() {
        return Err(
            "[P0-1] project.json 中 local.secrets_path 与 local.secrets_path_project 严格互斥"
                .to_string(),
        );
    }
    if sp == "here" {
        return Err(
            r#"[P0-1] project.json 中 local.secrets_path 禁止设为 "here""#.to_string(),
        );
    }

    let (resolved, hint) = if !spp.is_empty() {
        let base = expand_tilde(&spp);
        let marker = base.file_name().map(std::ffi::OsStr::to_os_string);
        let comps: Vec<std::ffi::OsString> = project_root
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_os_string()),
                _ => None,
            })
            .collect();
        let rel = if let Some(ref m) = marker {
            if let Some(pos) = comps.iter().rposition(|c| c == m) {
                let mut r = PathBuf::new();
                for part in comps.iter().skip(pos + 1) {
                    r.push(part);
                }
                if r.as_os_str().is_empty() {
                    PathBuf::from(project_root.file_name().unwrap_or_default())
                } else {
                    r
                }
            } else {
                PathBuf::from(project_root.file_name().unwrap_or_default())
            }
        } else {
            PathBuf::from(project_root.file_name().unwrap_or_default())
        };
        (
            base.join(rel).join("local").join("secrets"),
            "project.json -> local.secrets_path_project",
        )
    } else if !sp.is_empty() {
        let p = expand_tilde(&sp);
        let full = if p.is_absolute() {
            p
        } else {
            project_root.join(p)
        };
        (full, "project.json -> local.secrets_path")
    } else {
        return Err(
            "[P0-1] project.json 缺少 local.secrets_path_project 或 local.secrets_path 配置"
                .to_string(),
        );
    };

    validate_secrets_path_exists(&resolved, hint)
}

fn find_project_root_with_config() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    for candidate in cwd.ancestors() {
        if candidate.join("project.json").is_file() {
            return Some(candidate.to_path_buf());
        }
    }
    None
}

fn resolve_secrets_dir_strict() -> Result<PathBuf, String> {
    if let Ok(raw) = std::env::var("EASYREVERSESTEAL_SECRETS_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return validate_secrets_path_exists(
                Path::new(trimmed),
                "env:EASYREVERSESTEAL_SECRETS_DIR",
            );
        }
    }
    let root = find_project_root_with_config().ok_or_else(|| {
        "[P0-1] 缺少环境变量 EASYREVERSESTEAL_SECRETS_DIR 且未找到 project.json".to_string()
    })?;
    let cfg_path = root.join("project.json");
    let raw_json = std::fs::read_to_string(&cfg_path)
        .map_err(|e| format!("读取 {} 失败: {e}", cfg_path.display()))?;
    resolve_secrets_from_project_json(&root, &raw_json)
}

async fn serve_host_sock(sock_path: PathBuf, rt: AppRuntime) -> std::io::Result<()> {
    match std::fs::remove_file(&sock_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&sock_path)?;
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;

    loop {
        let (stream, _) = listener.accept().await?;
        let rt_c = rt.clone();
        tokio::spawn(async move {
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half.take(64 * 1024));
            let mut line = String::new();
            match tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line)).await {
                Ok(Ok(0)) => return,
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    eprintln!("✗ host.sock 读取失败: {e}");
                    return;
                }
                Err(_) => {
                    eprintln!("✗ host.sock 读取超时");
                    return;
                }
            }
            let resp = handle_rpc(&rt_c, &line).await;
            match serde_json::to_string(&resp) {
                Ok(mut out) => {
                    out.push('\n');
                    if let Err(e) = write_half.write_all(out.as_bytes()).await {
                        eprintln!("✗ host.sock 写回响应失败: {e}");
                    }
                }
                Err(e) => eprintln!("✗ host.sock 序列化响应失败: {e}"),
            }
        });
    }
}

async fn handle_rpc(rt: &AppRuntime, raw: &str) -> HostRpcResp {
    let req: HostRpcReq = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(_) => {
            return HostRpcResp::Err {
                code: 400,
                error: "无效的 RPC 请求".into(),
            }
        }
    };
    match req {
        HostRpcReq::CheckBalance => HostRpcResp::Balance {
            data: rt.check_balance().await,
        },
        HostRpcReq::TransferPermission { fund_amount } => HostRpcResp::Transfer {
            resp: rt.transfer_permission(fund_amount).await,
        },
        HostRpcReq::StartMonitor => match rt.start_monitor().await {
            Ok(()) => HostRpcResp::Ok,
            Err(error) => HostRpcResp::Err { code: 400, error },
        },
        HostRpcReq::StopMonitor => {
            rt.stop_monitor().await;
            HostRpcResp::Ok
        }
        HostRpcReq::StartTrap {
            usdt_amount,
            cooldown,
        } => match rt.start_trap(usdt_amount, cooldown).await {
            Ok(()) => HostRpcResp::Ok,
            Err(error) => HostRpcResp::Err { code: 400, error },
        },
        HostRpcReq::StopTrap => {
            rt.stop_trap().await;
            HostRpcResp::Ok
        }
        HostRpcReq::GetLogs => HostRpcResp::Logs {
            logs: rt.get_logs(),
        },
        HostRpcReq::GetState => HostRpcResp::State {
            state: Box::new(rt.get_state()),
        },
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            eprintln!("✗ 注册 Ctrl-C 信号处理失败: {e}");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                eprintln!("✗ 注册 SIGTERM 信号处理失败: {e}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    let (listen, var_dir) = parse_args();
    let secrets_dir = match resolve_secrets_dir_strict() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("✗ {e}");
            std::process::exit(1);
        }
    };

    let db_path = secrets_dir.join("data.db");
    let db = match HostDb::open(&db_path).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("✗ {e}");
            std::process::exit(1);
        }
    };
    let schema_ver = db.schema_version().await;
    println!("==> Turso DB ready (schema_version={schema_ver})");
    let rt = AppRuntime::new(db.clone()).await;

    let host_sock = var_dir.join("host.sock");
    let egress_sock = var_dir.join("egress.sock");
    let app_sock = var_dir.join("app.sock");

    let rt_rpc = rt.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_host_sock(host_sock, rt_rpc).await {
            eprintln!("✗ host.sock 异常: {e}");
        }
    });

    let db_egress = db.clone();
    tokio::spawn(async move {
        if let Err(e) = egress::serve_egress_sock(egress_sock, db_egress).await {
            eprintln!("✗ egress.sock 异常: {e}");
        }
    });

    let port = listen.rsplit(':').next().unwrap_or("9013");
    let proxy_state = ProxyState {
        app_sock,
        db: db.clone(),
        runtime: rt.clone(),
        allowed_hosts: Arc::new(vec![
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ]),
    };

    let app = Router::new()
        .route("/api/generate_wallet", any(handle_generate_wallet))
        .route("/api/import_compromised", any(handle_import_compromised))
        .fallback(forward_to_sandbox)
        .with_state(proxy_state);

    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("✗ 绑定 {listen} 失败: {e}");
            std::process::exit(1);
        }
    };
    println!("==> local-host listening on http://{listen}");
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("✗ local-host 异常退出: {e}");
        std::process::exit(1);
    }

    rt.stop_background_loops();
    db.checkpoint_passive().await;
    println!("==> local-host 已执行 WAL PASSIVE checkpoint 并优雅退出");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_json_fallback_rejects_conflict_and_here() {
        let root = PathBuf::from("/tmp/Projects/对外介绍/easyReverseSteal");
        let both = r#"{"local":{"secrets_path":"/tmp/a","secrets_path_project":"/tmp/b"}}"#;
        assert!(resolve_secrets_from_project_json(&root, both).is_err());

        let here = r#"{"local":{"secrets_path":"here"}}"#;
        assert!(resolve_secrets_from_project_json(&root, here).is_err());

        let missing_dir = r#"{"local":{"secrets_path":"/tmp/nonexistent_ers_dir_xyz"}}"#;
        assert!(resolve_secrets_from_project_json(&root, missing_dir).is_err());
    }

    #[test]
    fn project_json_fallback_resolves_project_relative_secrets() {
        let base = std::env::temp_dir().join(format!("ers_proj_test_{}", std::process::id()));
        let marker_base = base.join("Projects");
        let target_secrets = marker_base
            .join("对外介绍")
            .join("easyReverseSteal")
            .join("local")
            .join("secrets");
        std::fs::create_dir_all(&target_secrets).unwrap();

        let fake_root = PathBuf::from("/Users/test/Projects/对外介绍/easyReverseSteal");
        let cfg = format!(
            r#"{{"local":{{"secrets_path_project":"{}"}}}}"#,
            marker_base.display()
        );
        let resolved = resolve_secrets_from_project_json(&fake_root, &cfg).unwrap();
        assert_eq!(resolved, target_secrets);
        let _ = std::fs::remove_dir_all(&base);
    }
}
