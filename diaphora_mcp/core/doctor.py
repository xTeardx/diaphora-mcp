"""
Diaphora MCP — environment diagnostics and MCP client configuration helpers.

Provides ``inspect_environment()``, ``check_environment()`` (MCP tool), and
``generate_mcp_config()`` to eliminate setup friction on Windows, Linux, and macOS.
"""

import os
import sys
import tempfile
import xmlrpc.client
from pathlib import Path
from typing import Any

import requests

from .. import config as _config
from ..utils.format import dumps
from .export import _any_ida_running


def _resolve_paths() -> dict[str, str]:
    """Resolve active configuration paths, honoring live environment overrides."""
    idat_path = os.environ.get("IDAT_PATH") or _config.IDAT_PATH
    diaphora_dir = os.environ.get("DIAPHORA_DIR") or _config.DIAPHORA_DIR
    diaphora_script = (
        os.path.join(diaphora_dir, "diaphora.py")
        if diaphora_dir
        else _config.DIAPHORA_SCRIPT
    )
    headless_wrapper = _config.HEADLESS_WRAPPER
    python_path = os.environ.get("DIAPHORA_PYTHON") or _config.PYTHON or sys.executable
    output_root = os.environ.get("DIAPHORA_OUTPUT_ROOT", "").strip()
    return {
        "idat_path": idat_path,
        "diaphora_dir": diaphora_dir,
        "diaphora_script": diaphora_script,
        "headless_wrapper": headless_wrapper,
        "python_path": python_path,
        "output_root": output_root,
    }


def _is_writable_dir(path: str) -> tuple[bool, str]:
    """Return (True, '') if *path* is an existing writable directory."""
    if not os.path.isdir(path):
        return False, f"Directory does not exist: {path}"
    try:
        fd, probe = tempfile.mkstemp(prefix=".diaphora_probe_", dir=path)
        os.close(fd)
        os.remove(probe)
        return True, ""
    except OSError as exc:
        return False, f"Directory is not writable ({exc})"


def _probe_gui_bridges() -> dict[str, Any]:
    """Fast non-blocking probe for optional live IDA GUI bridges."""
    if not _any_ida_running():
        return {
            "ida_running": False,
            "ida_mcp_http": "skipped (no IDA process running)",
            "gui_listener_rpc": "skipped (no IDA process running)",
        }

    http_status = "unreachable"
    try:
        resp = requests.get("http://127.0.0.1:13337/diaphora/health", timeout=0.3)
        if resp.status_code == 200:
            data = resp.json()
            http_status = f"active (idb={data.get('idb_path') or 'none'})"
        else:
            http_status = f"http {resp.status_code}"
    except Exception:
        http_status = "unreachable"

    rpc_status = "unreachable"
    try:
        proxy = xmlrpc.client.ServerProxy(
            "http://127.0.0.1:28652",
            allow_none=True,
            use_builtin_types=True,
        )
        if proxy.ping():
            rpc_status = "active"
    except Exception:
        rpc_status = "unreachable"

    return {
        "ida_running": True,
        "ida_mcp_http": http_status,
        "gui_listener_rpc": rpc_status,
    }


def inspect_environment(*, probe_gui: bool = True) -> dict[str, Any]:
    """Inspect IDA Pro, Diaphora, Python, and output root readiness."""
    paths = _resolve_paths()
    checks: dict[str, dict[str, Any]] = {}
    fixes: list[str] = []

    # 1. idat executable
    idat_ok = bool(paths["idat_path"] and os.path.isfile(paths["idat_path"]))
    checks["idat"] = {
        "status": "ok" if idat_ok else "fail",
        "path": paths["idat_path"] or "",
        "detail": "Found IDA headless executable" if idat_ok else "idat.exe / idat64 not found",
    }
    if not idat_ok:
        fixes.append(
            "Set IDAT_PATH to your IDA headless executable (e.g. C:\\Program Files\\IDA Pro 9.3\\idat.exe)."
        )

    # 2. Diaphora plugin directory + diaphora.py
    diaphora_ok = bool(
        paths["diaphora_dir"]
        and os.path.isdir(paths["diaphora_dir"])
        and paths["diaphora_script"]
        and os.path.isfile(paths["diaphora_script"])
    )
    checks["diaphora_dir"] = {
        "status": "ok" if diaphora_ok else "fail",
        "path": paths["diaphora_dir"] or "",
        "script": paths["diaphora_script"] or "",
        "detail": "Found diaphora.py" if diaphora_ok else "diaphora.py not found in DIAPHORA_DIR",
    }
    if not diaphora_ok:
        fixes.append(
            "Set DIAPHORA_DIR to the folder containing diaphora.py (e.g. <IDA>\\plugins\\diaphora)."
        )

    # 3. Headless wrapper
    wrapper_ok = bool(
        paths["headless_wrapper"] and os.path.isfile(paths["headless_wrapper"])
    )
    checks["headless_wrapper"] = {
        "status": "ok" if wrapper_ok else "fail",
        "path": paths["headless_wrapper"],
        "detail": "Headless wrapper present" if wrapper_ok else "_diaphora_headless.py missing",
    }
    if not wrapper_ok:
        fixes.append("Restore _diaphora_headless.py in the diaphora-mcp repository root.")

    # 4. Python interpreter
    py_ok = bool(paths["python_path"] and os.path.isfile(paths["python_path"]))
    checks["python"] = {
        "status": "ok" if py_ok else "fail",
        "path": paths["python_path"],
        "version": sys.version.split()[0],
        "detail": f"Python {sys.version.split()[0]}" if py_ok else "Configured DIAPHORA_PYTHON not found",
    }
    if not py_ok:
        fixes.append("Set DIAPHORA_PYTHON to a valid Python 3.10+ interpreter (or unset it).")

    # 5. DIAPHORA_OUTPUT_ROOT
    out_root = paths["output_root"]
    if not out_root:
        checks["output_root"] = {
            "status": "warning",
            "path": "",
            "detail": "DIAPHORA_OUTPUT_ROOT is not set; outputs default to the input IDB directory",
        }
        fixes.append(
            "Recommended: set DIAPHORA_OUTPUT_ROOT to a dedicated writable directory for exports and diffs."
        )
    else:
        writable, err_msg = _is_writable_dir(out_root)
        checks["output_root"] = {
            "status": "ok" if writable else "fail",
            "path": out_root,
            "detail": "Output root exists and is writable" if writable else err_msg,
        }
        if not writable:
            fixes.append(
                f"Create a writable directory at DIAPHORA_OUTPUT_ROOT ({out_root}) or update the env var."
            )

    # 6. Optional GUI bridges
    gui = _probe_gui_bridges() if probe_gui else {"skipped": True}

    required_ok = all(
        checks[key]["status"] == "ok"
        for key in ("idat", "diaphora_dir", "headless_wrapper", "python")
    )
    output_ok = checks["output_root"]["status"] != "fail"
    ready = required_ok and output_ok

    return {
        "status": "ready" if ready else "not_ready",
        "ready_for_headless": ready,
        "legacy_tools_enabled": os.environ.get("DIAPHORA_ENABLE_LEGACY_TOOLS") == "1",
        "checks": checks,
        "gui_bridges": gui,
        "fixes": fixes,
    }


def check_environment(probe_gui: bool = True) -> str:
    """Check whether IDA Pro, Diaphora, Python, and output paths are ready."""
    return dumps(inspect_environment(probe_gui=probe_gui))


def generate_mcp_config(
    *,
    client: str = "generic",
    output_root: str = "",
) -> dict[str, Any]:
    """Build a ready-to-paste MCP server configuration snippet."""
    paths = _resolve_paths()
    project_root = Path(__file__).resolve().parents[2]
    server_script = str(project_root / "diaphora_mcp_server.py")

    env: dict[str, str] = {}
    if paths["idat_path"]:
        env["IDAT_PATH"] = paths["idat_path"]
    else:
        env["IDAT_PATH"] = (
            "C:/Program Files/IDA Professional 9.3/idat.exe"
            if os.name == "nt"
            else "/opt/idapro-9.3/idat64"
        )

    if paths["diaphora_dir"]:
        env["DIAPHORA_DIR"] = paths["diaphora_dir"]
    else:
        env["DIAPHORA_DIR"] = (
            "C:/Program Files/IDA Professional 9.3/plugins/diaphora"
            if os.name == "nt"
            else "/opt/idapro-9.3/plugins/diaphora"
        )

    resolved_root = (output_root or paths["output_root"]).strip()
    if not resolved_root:
        resolved_root = "C:/diaphora-outputs" if os.name == "nt" else str(Path.home() / "diaphora-outputs")
    env["DIAPHORA_OUTPUT_ROOT"] = resolved_root

    entry = {
        "command": sys.executable,
        "args": [server_script],
        "env": env,
    }

    if client.strip().lower() == "codex":
        return {"mcp_servers": {"diaphora": entry}}
    return {"mcpServers": {"diaphora": entry}}
