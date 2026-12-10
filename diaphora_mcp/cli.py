"""
Diaphora MCP — command-line interface.

Provides:
  diaphora-mcp                 Start the stdio MCP server (default)
  diaphora-mcp serve           Start the stdio MCP server
  diaphora-mcp doctor          Diagnose IDA Pro, Diaphora, and environment readiness
  diaphora-mcp config          Print a ready-to-paste MCP client configuration JSON
"""

import argparse
import importlib.metadata
import json
import sys
from typing import Sequence

from .core.doctor import generate_mcp_config, inspect_environment


def _get_version() -> str:
    try:
        return importlib.metadata.version("diaphora-mcp")
    except importlib.metadata.PackageNotFoundError:
        return "1.2.0"


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = inspect_environment(probe_gui=not args.no_gui_probe)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status_label = "READY" if report["status"] == "ready" else "NOT READY"
        print(f"Diaphora MCP Environment Check: {status_label}")
        for name, item in report["checks"].items():
            tag = {"ok": "[OK]", "warning": "[WARN]", "fail": "[FAIL]"}.get(
                item["status"], "[?]"
            )
            path = f" ({item['path']})" if item.get("path") else ""
            print(f"  {tag:6} {name}: {item['detail']}{path}")

        gui = report.get("gui_bridges") or {}
        if not gui.get("skipped"):
            print(
                f"  [INFO] gui_bridges: ida_running={gui.get('ida_running')}, "
                f"ida_mcp={gui.get('ida_mcp_http')}, rpc={gui.get('gui_listener_rpc')}"
            )

        if report["fixes"]:
            print("\nSuggested fixes:")
            for fix in report["fixes"]:
                print(f"  - {fix}")

    return 0 if report["status"] == "ready" else 1


def _cmd_config(args: argparse.Namespace) -> int:
    cfg = generate_mcp_config(client=args.client, output_root=args.output_root)
    print(json.dumps(cfg, indent=2))
    return 0


def _cmd_serve(_args: argparse.Namespace) -> int:
    from .diaphora_mcp_server import mcp

    mcp.run()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="diaphora-mcp",
        description="Diaphora MCP server and diagnostics CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"diaphora-mcp {_get_version()}",
    )

    subparsers = parser.add_subparsers(dest="command")

    serve_p = subparsers.add_parser("serve", help="Run the stdio MCP server (default)")
    serve_p.set_defaults(func=_cmd_serve)

    doc_p = subparsers.add_parser("doctor", help="Check IDA, Diaphora, and environment paths")
    doc_p.add_argument("--json", action="store_true", help="Output diagnostics as JSON")
    doc_p.add_argument(
        "--no-gui-probe",
        action="store_true",
        help="Skip probing local IDA GUI ports",
    )
    doc_p.set_defaults(func=_cmd_doctor)

    cfg_p = subparsers.add_parser("config", help="Print a ready-to-paste MCP config JSON")
    cfg_p.add_argument(
        "--client",
        choices=("generic", "claude", "cursor", "codex"),
        default="generic",
        help="Target MCP client format",
    )
    cfg_p.add_argument(
        "--output-root",
        default="",
        help="Override DIAPHORA_OUTPUT_ROOT in the generated config",
    )
    cfg_p.set_defaults(func=_cmd_config)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not hasattr(args, "func"):
        return _cmd_serve(args)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
