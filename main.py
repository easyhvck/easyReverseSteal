#!/usr/bin/env python3
"""
main.py — easyReverseSteal 唯一启动入口（仅使用 Python 3 标准库）
仅支持：
  python3 main.py         # 校验外置敏感目录 -> 同步外置构建 -> 编译 -> 停旧 -> 备份 -> 强沙箱启动 -> 健康检查
  python3 main.py --stop  # 停止本地服务并清理 Socket
"""

import json
import os
import platform
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
PROJECT_JSON = PROJECT_ROOT / "project.json"
LOCAL_DIR = PROJECT_ROOT / "local"
REMOTE_DIR = PROJECT_ROOT / "remote"
RUN_DIR = LOCAL_DIR / "run"
SRC_DIR = RUN_DIR / "source_code"
STATE_DIR = RUN_DIR / "state"
VAR_DIR = RUN_DIR / "var"
HOST_DIR = LOCAL_DIR / "host"
HOST_BIN = HOST_DIR / "bin" / "local-host"
SANDBOX_DIR = LOCAL_DIR / "sandbox"
SANDBOX_BIN = SANDBOX_DIR / "bin" / "local-sandbox"
SANDBOX_WEB = SANDBOX_DIR / "web"
SANDBOX_PROFILE = SANDBOX_DIR / "profile.sb"

HOST_PID_FILE = STATE_DIR / "host.pid"
SANDBOX_PID_FILE = STATE_DIR / "sandbox.pid"
MAX_BACKUPS = 5
EXTERNAL_VOLUME_PREFIXES = ("/Volumes/", "/mnt/", "/media/")


def load_project_config() -> dict:
    if not PROJECT_JSON.is_file():
        sys.exit(f"✗ 缺少配置文件: {PROJECT_JSON}")
    try:
        return json.loads(PROJECT_JSON.read_text(encoding="utf-8"))
    except Exception as e:
        sys.exit(f"✗ 解析 {PROJECT_JSON} 失败: {e}")


def resolve_secrets_dir(local_cfg: dict) -> Path:
    sp = (local_cfg.get("secrets_path") or "").strip()
    spp = (local_cfg.get("secrets_path_project") or "").strip()
    if sp and spp:
        sys.exit(
            "✗ [P0-1] project.json 中 local.secrets_path 与 local.secrets_path_project 严格互斥，请仅保留其一"
        )
    if sp == "here":
        sys.exit('✗ [P0-1] project.json 中 local.secrets_path 禁止设为 "here"，请配置外置卷路径')
    if spp:
        base = Path(spp).expanduser()
        marker = base.name
        parts = PROJECT_ROOT.parts
        if marker in parts:
            idx = len(parts) - 1 - parts[::-1].index(marker)
            rel = Path(*parts[idx + 1 :]) if idx + 1 < len(parts) else Path(PROJECT_ROOT.name)
            resolved = base / rel / "local" / "secrets"
        else:
            resolved = base / PROJECT_ROOT.name / "local" / "secrets"
    elif sp:
        p = Path(sp).expanduser()
        resolved = p if p.is_absolute() else (PROJECT_ROOT / p).resolve()
    else:
        sys.exit("✗ [P0-1] project.json 缺少 local.secrets_path_project 或 local.secrets_path 配置")

    resolved_str = str(resolved)
    for prefix in EXTERNAL_VOLUME_PREFIXES:
        if resolved_str.startswith(prefix):
            vol_parts = Path(resolved_str).parts
            if len(vol_parts) >= 3:
                mount_point = Path(vol_parts[0]) / vol_parts[1] / vol_parts[2]
                if not mount_point.exists() or not os.path.ismount(str(mount_point)):
                    sys.exit(
                        f"✗ [P0-1] 外置卷未挂载: {mount_point}\n"
                        f"  目标敏感目录: {resolved}\n"
                        f"  配置项: project.json -> local.secrets_path_project"
                    )
    if not resolved.is_dir():
        sys.exit(
            f"✗ [P0-1] 敏感目录不存在（禁止自动建空库）: {resolved}\n"
            f"  请检查 project.json -> local.secrets_path_project 配置"
        )
    return resolved


def resolve_target_dir(local_cfg: dict) -> Path | None:
    build_at = (local_cfg.get("build_at") or "here").strip()
    if not build_at or build_at == "here":
        return None
    base = Path(build_at).expanduser()
    return base / PROJECT_ROOT.name


def sync_cargo_config(target_dir: Path | None) -> None:
    if not SRC_DIR.is_dir():
        return
    cfg_dir = SRC_DIR / ".cargo"
    cfg_file = cfg_dir / "config.toml"
    if target_dir is None:
        if cfg_file.exists():
            cfg_file.unlink()
        return
    cfg_dir.mkdir(parents=True, exist_ok=True)
    escaped = str(target_dir).replace("\\", "\\\\").replace('"', '\\"')
    content = f'[build]\ntarget-dir = "{escaped}"\n'
    if not cfg_file.exists() or cfg_file.read_text(encoding="utf-8") != content:
        cfg_file.write_text(content, encoding="utf-8")


def clean_stray_build_dirs(target_dir: Path | None) -> None:
    if target_dir is None:
        return
    for stray in (
        PROJECT_ROOT / "target",
        PROJECT_ROOT / "dist",
        SRC_DIR / "target",
        SRC_DIR / "sandbox" / "font" / "target",
        SRC_DIR / "sandbox" / "font" / "dist",
        LOCAL_DIR / "sandbox" / "dist",
    ):
        if stray.exists():
            shutil.rmtree(str(stray), ignore_errors=True)


def _read_pid(pid_file: Path) -> int | None:
    if not pid_file.exists():
        return None
    try:
        return int(pid_file.read_text(encoding="utf-8").strip())
    except Exception:
        return None


def _cmdline_matches(pid: int, keyword: str) -> bool:
    try:
        if platform.system() == "Linux":
            raw = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace")
        else:
            raw = subprocess.check_output(["ps", "-p", str(pid), "-o", "command="], text=True)
        return keyword in raw
    except Exception:
        return False


def _stop_process(pid_file: Path, keyword: str) -> None:
    pid = _read_pid(pid_file)
    if pid is not None:
        if _cmdline_matches(pid, keyword):
            pgid: int | None = None
            try:
                pgid = os.getpgid(pid)
            except ProcessLookupError:
                pgid = None
            except OSError:
                pgid = None
            try:
                if pgid is not None and pgid == pid:
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    os.kill(pid, signal.SIGTERM)
                for _ in range(30):
                    try:
                        os.kill(pid, 0)
                        time.sleep(0.1)
                    except ProcessLookupError:
                        break
                else:
                    if pgid is not None and pgid == pid:
                        os.killpg(pgid, signal.SIGKILL)
                    else:
                        os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            print(f"  ✓ 已停止 {keyword} (PID={pid})")
        pid_file.unlink(missing_ok=True)


def stop_all() -> None:
    print("==> [stop] 停止本地服务...")
    _stop_process(SANDBOX_PID_FILE, "local-sandbox")
    _stop_process(HOST_PID_FILE, "local-host")
    for sock in ("app.sock", "host.sock", "egress.sock", "priv.sock"):
        (VAR_DIR / sock).unlink(missing_ok=True)
    print("  ✓ 清理完成")


def check_sandbox_runtime() -> str:
    sys_name = platform.system()
    if sys_name == "Darwin":
        if not shutil.which("sandbox-exec"):
            sys.exit("✗ macOS 缺少 /usr/bin/sandbox-exec")
        if not SANDBOX_PROFILE.is_file():
            sys.exit(f"✗ 缺少沙箱策略文件: {SANDBOX_PROFILE}")
        return "Darwin"
    if sys_name == "Linux":
        if not shutil.which("bwrap"):
            sys.exit("✗ Linux 缺少 bubblewrap (bwrap)")
        test = subprocess.run(["bwrap", "--ro-bind", "/", "/", "--unshare-all", "/bin/true"], capture_output=True)
        if test.returncode != 0:
            sys.exit("✗ bwrap --unshare-all 不可用，拒绝降级为无沙箱运行")
        return "Linux"
    sys.exit(f"✗ 暂不支持的操作系统: {sys_name}（拒绝无沙箱降级）")


def _verify_db_integrity(db_file: Path) -> None:
    uri = f"file:{urllib.parse.quote(str(db_file))}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        try:
            row = conn.execute("PRAGMA integrity_check;").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        sys.exit(
            f"✗ [P0-1] 无法读取外置数据库进行完整性校验（拒绝静默重建）: {db_file}\n"
            f"  错误: {e}"
        )
    if not row or row[0] != "ok":
        sys.exit(
            f"✗ [P0-1] 数据库完整性校验失败（拒绝覆盖或静默重建）: {db_file}\n"
            f"  PRAGMA integrity_check = {row}"
        )


def backup_secrets(secrets_dir: Path) -> None:
    db_file = secrets_dir / "data.db"
    if not db_file.is_file():
        return
    _verify_db_integrity(db_file)
    backup_dir = secrets_dir / "backup"
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    final_dir = backup_dir / f"db_{stamp}"
    if final_dir.exists():
        stamp = f"{stamp}_{os.getpid()}"
        final_dir = backup_dir / f"db_{stamp}"
    tmp_dir = backup_dir / f".tmp_db_{stamp}_{os.getpid()}"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir, ignore_errors=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    try:
        for name in ("data.db", "data.db-wal", "data.db-shm"):
            src = secrets_dir / name
            if src.is_file():
                shutil.copy2(src, tmp_dir / name)
        os.rename(tmp_dir, final_dir)
    except Exception as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        sys.exit(f"✗ 原子备份外置数据库失败: {e}")
    snaps = sorted([d for d in backup_dir.iterdir() if d.is_dir() and d.name.startswith("db_")])
    for old in snaps[:-MAX_BACKUPS]:
        shutil.rmtree(old, ignore_errors=True)
    print(f"  ✓ 已校验并原子备份外置数据库 -> {final_dir.name}")


def _build_sanitized_host_env(secrets_dir: Path) -> dict[str, str]:
    blocked_exact = {"NODE_OPTIONS", "BUN_OPTIONS", "LD_PRELOAD"}
    blocked_suffixes = ("_API_KEY", "_TOKEN", "_SECRET")
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if ku in blocked_exact or ku.startswith("DYLD_") or ku.endswith(blocked_suffixes):
            continue
        env[k] = v
    env["EASYREVERSESTEAL_SECRETS_DIR"] = str(secrets_dir)
    return env


def build_local(target_dir: Path | None, ui_mode: str) -> None:
    env = os.environ.copy()
    if target_dir is not None:
        target_dir.mkdir(parents=True, exist_ok=True)
        env["CARGO_TARGET_DIR"] = str(target_dir)
    release_dir = (target_dir / "release") if target_dir else (SRC_DIR / "target" / "release")

    print("==> [build] 编译 local-host 与 local-sandbox (release)")
    cmd = [
        "cargo",
        "build",
        "--release",
        "-p",
        "easyreversesteal-local-host",
        "-p",
        "easyreversesteal-local-sandbox",
    ]
    res = subprocess.run(cmd, cwd=str(SRC_DIR), env=env)
    if res.returncode != 0:
        sys.exit("✗ Rust 后端编译失败")

    HOST_BIN.parent.mkdir(parents=True, exist_ok=True)
    SANDBOX_BIN.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(release_dir / "local-host", HOST_BIN)
    shutil.copy2(release_dir / "local-sandbox", SANDBOX_BIN)

    font_dir = SRC_DIR / "sandbox" / "font"
    if ui_mode == "web" and (font_dir / "Cargo.toml").is_file():
        dx_bin = shutil.which("dx", path=f"{Path.home() / '.cargo' / 'bin'}:{os.environ.get('PATH', '')}")
        if not dx_bin:
            sys.exit("✗ 缺少 Dioxus CLI (dx)，请安装 dioxus-cli")
        print("==> [build] 编译 Dioxus Web 前端")
        dx_env = env.copy()
        if platform.system() == "Darwin":
            try:
                sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
                rust_lib = str(Path(sysroot) / "lib")
                prev = dx_env.get("DYLD_FALLBACK_LIBRARY_PATH", "")
                dx_env["DYLD_FALLBACK_LIBRARY_PATH"] = f"{rust_lib}:{prev}" if prev else rust_lib
            except Exception:
                pass
        dx_out = (
            (target_dir / "dx" / "easyreversesteal-local-web" / "release" / "web" / "public")
            if target_dir
            else (font_dir / "target" / "dx" / "easyreversesteal-local-web" / "release" / "web" / "public")
        )
        if dx_out.exists():
            shutil.rmtree(dx_out)
        res = subprocess.run([dx_bin, "build", "--release", "--platform", "web"], cwd=str(font_dir), env=dx_env)
        if res.returncode != 0:
            sys.exit("✗ Dioxus Web 前端编译失败")
        if not dx_out.is_dir():
            sys.exit(f"✗ 未找到 Dioxus 编译产物目录: {dx_out}")
        if SANDBOX_WEB.exists():
            shutil.rmtree(SANDBOX_WEB)
        shutil.copytree(dx_out, SANDBOX_WEB)


def _build_sandbox_cmd(os_name: str, secrets_dir: Path, listen: str) -> list[str]:
    if os_name == "Darwin":
        return [
            "sandbox-exec",
            "-f", str(SANDBOX_PROFILE),
            "-D", f"SANDBOX_BIN={SANDBOX_BIN}",
            "-D", f"SANDBOX_DIR={SANDBOX_DIR}",
            "-D", f"RUN_VAR_DIR={VAR_DIR}",
            "-D", f"RUN_STATE_DIR={STATE_DIR}",
            "-D", f"SECRETS_DIR={secrets_dir}",
            "-D", f"HOST_DIR={HOST_DIR}",
            "-D", f"REMOTE_DIR={REMOTE_DIR}",
            str(SANDBOX_BIN),
            "--app-sock", "../run/var/app.sock",
            "--host-sock", "../run/var/host.sock",
            "--web-dir", str(SANDBOX_WEB),
            "--allowed-listen", listen,
        ]
    return [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind", str(SANDBOX_DIR), str(SANDBOX_DIR),
        "--bind", str(VAR_DIR), str(VAR_DIR),
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--chdir", str(SANDBOX_DIR),
        str(SANDBOX_BIN),
        "--app-sock", "../run/var/app.sock",
        "--host-sock", "../run/var/host.sock",
        "--web-dir", str(SANDBOX_WEB),
        "--allowed-listen", listen,
    ]


def start_all() -> None:
    os_name = check_sandbox_runtime()
    cfg = load_project_config()
    local_cfg = cfg.get("local") or {}
    secrets_dir = resolve_secrets_dir(local_cfg)
    target_dir = resolve_target_dir(local_cfg)
    listen = local_cfg.get("listen") or "127.0.0.1:9013"
    ui_mode = local_cfg.get("ui") or "web"

    sync_cargo_config(target_dir)
    clean_stray_build_dirs(target_dir)
    build_local(target_dir, ui_mode)
    clean_stray_build_dirs(target_dir)

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    VAR_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    os.chmod(VAR_DIR, 0o700)
    stop_all()
    backup_secrets(secrets_dir)

    print("==> [start] 启动 local-host 与强沙箱 local-sandbox")
    env = _build_sanitized_host_env(secrets_dir)

    with open(STATE_DIR / "host.log", "a", encoding="utf-8") as host_log:
        host_proc = subprocess.Popen(
            [str(HOST_BIN), "--listen", listen, "--var-dir", "../run/var"],
            cwd=str(HOST_DIR),
            env=env,
            stdout=host_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    HOST_PID_FILE.write_text(str(host_proc.pid), encoding="utf-8")

    host_sock = VAR_DIR / "host.sock"
    for _ in range(50):
        if host_sock.exists():
            break
        if host_proc.poll() is not None:
            sys.exit("✗ local-host 启动失败，请检查 local/run/state/host.log")
        time.sleep(0.1)
    if not host_sock.exists():
        stop_all()
        sys.exit("✗ 等待 host.sock 超时")

    sb_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    with open(STATE_DIR / "sandbox.log", "a", encoding="utf-8") as sb_log:
        sb_proc = subprocess.Popen(
            _build_sandbox_cmd(os_name, secrets_dir, listen),
            cwd=str(SANDBOX_DIR),
            env=sb_env,
            stdout=sb_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    SANDBOX_PID_FILE.write_text(str(sb_proc.pid), encoding="utf-8")

    health_url = f"http://{listen}/health"
    for _ in range(50):
        if host_proc.poll() is not None:
            stop_all()
            sys.exit("✗ local-host 意外退出，请检查 local/run/state/host.log")
        if sb_proc.poll() is not None:
            stop_all()
            sys.exit("✗ local-sandbox 启动失败，请检查 local/run/state/sandbox.log")
        try:
            with urllib.request.urlopen(health_url, timeout=1) as resp:
                if resp.status == 200:
                    print(f"  ✓ easyReverseSteal 本地控制台已就绪: http://{listen}")
                    print("  停止服务请运行: python3 main.py --stop")
                    return
        except Exception:
            time.sleep(0.15)

    stop_all()
    sys.exit("✗ 健康检查超时")


def main() -> None:
    args = sys.argv[1:]
    if not args:
        start_all()
    elif args == ["--stop"]:
        stop_all()
    else:
        sys.exit(f"✗ 不支持的参数: {' '.join(args)}（仅支持无参启动或 --stop）")


if __name__ == "__main__":
    main()
