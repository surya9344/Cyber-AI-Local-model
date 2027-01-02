#!/usr/bin/env python3
"""Standalone desktop launcher for CyberGuard (PyInstaller / CyberGuard.exe).

Supports both the local Web UI server (default) and headless CLI passthrough
via ``--cli ...``. When running as a frozen executable, runtime data is stored
under ``%LOCALAPPDATA%\\CyberGuard\\data`` on Windows (or
``~/.local/share/cyberguard/data`` elsewhere) so the application never attempts
to write inside ``Program Files``.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
MAX_PORT_ATTEMPTS = 50
HEALTH_POLL_TIMEOUT_SEC = 15.0
HEALTH_POLL_INTERVAL_SEC = 0.25


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller frozen bundle."""
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def get_bundle_dir() -> Path:
    """Return the root directory containing bundled assets."""
    if is_frozen():
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent.parent.parent


def get_default_data_dir() -> Path:
    """Return a writable per-user data directory for frozen builds."""
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            return Path(local_app_data) / "CyberGuard" / "data"
        return Path.home() / "AppData" / "Local" / "CyberGuard" / "data"
    xdg_data_home = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data_home:
        return Path(xdg_data_home) / "cyberguard" / "data"
    return Path.home() / ".local" / "share" / "cyberguard" / "data"


def configure_runtime_env() -> None:
    """Ensure repo/bundle paths and writable data directories are configured."""
    bundle_dir = get_bundle_dir()
    if not is_frozen():
        repo_root = str(bundle_dir)
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        return

    os.environ.setdefault("CYBERGUARD_DATA_DIR", str(get_default_data_dir()))
    bundled_prompts = bundle_dir / "prompts"
    if bundled_prompts.is_dir():
        os.environ.setdefault("CYBERGUARD_PROMPTS_DIR", str(bundled_prompts))


def _can_bind(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
        except OSError:
            return False
    return True


def _find_available_port(host: str, preferred_port: int) -> int:
    """Return ``preferred_port`` if free, else the next free loopback port."""
    for candidate in range(preferred_port, min(preferred_port + MAX_PORT_ATTEMPTS, 65536)):
        if _can_bind(host, candidate):
            return candidate
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _browser_host_for(bind_host: str) -> str:
    if bind_host in {"0.0.0.0", "::", ""}:
        return "127.0.0.1"
    if ":" in bind_host and not bind_host.startswith("["):
        return f"[{bind_host}]"
    return bind_host


def _wait_and_open_browser(url: str, health_url: str) -> None:
    """Poll the local health endpoint briefly and open the user's browser."""
    deadline = time.monotonic() + HEALTH_POLL_TIMEOUT_SEC
    ready = False
    while time.monotonic() < deadline:
        try:
            req = urllib.request.Request(health_url, method="GET")
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                if 200 <= resp.status < 500:
                    ready = True
                    break
        except (urllib.error.URLError, OSError, TimeoutError):
            time.sleep(HEALTH_POLL_INTERVAL_SEC)

    if ready:
        try:
            webbrowser.open(url, new=2)
        except Exception as exc:  # pragma: no cover - platform browser fallback
            print(f"[CyberGuard] Could not open browser automatically: {exc}", flush=True)
    else:
        print(
            f"[CyberGuard] Server did not respond within {int(HEALTH_POLL_TIMEOUT_SEC)}s; "
            f"open {url} manually once startup completes.",
            flush=True,
        )


def _parse_server_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="CyberGuard",
        description="CyberGuard Multi-Agent AI local desktop launcher.",
        epilog="Pass --cli <args...> to invoke the headless CyberGuard CLI directly.",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("CYBERGUARD_HOST", DEFAULT_HOST),
        help=f"Bind host (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("CYBERGUARD_PORT", str(DEFAULT_PORT))),
        help=f"Preferred port; auto-selects next free port if busy (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the default web browser on startup.",
    )
    return parser.parse_args(argv)


def _run_server(argv: list[str]) -> int:
    args = _parse_server_args(argv)
    host = str(args.host).strip() or DEFAULT_HOST
    requested_port = int(args.port)
    if requested_port < 1 or requested_port > 65535:
        print(f"[CyberGuard] Invalid port {requested_port}; expected 1-65535.", file=sys.stderr)
        return 2

    port = _find_available_port(host, requested_port)
    if port != requested_port:
        print(
            f"[CyberGuard] Port {requested_port} is busy; using free port {port}.",
            flush=True,
        )

    os.environ["CYBERGUARD_HOST"] = host
    os.environ["CYBERGUARD_PORT"] = str(port)

    import uvicorn

    from app.config import get_settings
    from app.main import create_app

    settings = get_settings()
    settings.ensure_data_dirs()

    display_host = _browser_host_for(host)
    base_url = f"http://{display_host}:{port}"
    health_url = f"{base_url}/api/health"

    banner = (
        "\n"
        "==========================================================\n"
        f"  {settings.APP_NAME} v{settings.VERSION}\n"
        "  Mode:     Strictly Defensive | Local-First (TIER_0_OFFLINE)\n"
        f"  Provider: {settings.LLM_PROVIDER}\n"
        f"  Web UI:   {base_url}\n"
        f"  API Docs: {base_url}/docs\n"
        f"  Data Dir: {settings.DATA_DIR}\n"
        "  Stop:     Press Ctrl+C in this window\n"
        "==========================================================\n"
    )
    print(banner, flush=True)

    if not args.no_browser:
        opener = threading.Thread(
            target=_wait_and_open_browser,
            args=(base_url, health_url),
            name="cyberguard-browser-opener",
            daemon=True,
        )
        opener.start()

    fastapi_app = create_app(settings)
    uvicorn.run(
        fastapi_app,
        host=host,
        port=port,
        log_level="info",
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entrypoint supporting ``--cli ...`` passthrough and Web UI server launch."""
    configure_runtime_env()
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    if "--cli" in raw_argv:
        cli_index = raw_argv.index("--cli")
        cli_args = raw_argv[cli_index + 1 :]
        from app.cli import main as cli_main

        return int(cli_main(cli_args))

    return _run_server(raw_argv)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
