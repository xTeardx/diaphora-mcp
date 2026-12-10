[Русская версия](README.ru.md) · [Agent Install Guide (`llms.txt`)](llms.txt)

# Diaphora MCP

[![CI](https://github.com/xTeardx/diaphora-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/xTeardx/diaphora-mcp/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**LLM-first MCP server for automated binary diffing via IDA Pro + [Diaphora](https://github.com/joxeankoret/diaphora).**
All 14 tools return compact single-line JSON with token-budget guards, real Diaphora matching provenance, unified diffs, and rebased address mapping.

```text
old.i64 + new.i64 ─▶ headless export ─▶ SQLite exports + .diaphora results
                                                │
           triage_patch / inspect_changed_function / compare_functions_batch
```

## Install with your AI Agent

Give your AI assistant (Claude Code, Cursor, Codex, Antigravity) this prompt:

```text
Follow https://raw.githubusercontent.com/xTeardx/diaphora-mcp/master/llms.txt to install diaphora-mcp, verify IDA/Diaphora with `diaphora-mcp doctor --json`, and configure the MCP server.
```

## Manual Quick Start

Requirements: Python 3.10+, IDA Pro (`idat.exe` / `idat64`), and the [Diaphora](https://github.com/joxeankoret/diaphora) plugin.

```powershell
git clone https://github.com/xTeardx/diaphora-mcp.git
cd diaphora-mcp
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\diaphora-mcp.exe doctor
.\.venv\Scripts\diaphora-mcp.exe config --client generic --output-root C:\diaphora-outputs
```

Paste the generated JSON into your MCP client config and restart the client.

## LLM Diffing Workflow

1. **`check_environment`** — confirm `idat`, `DIAPHORA_DIR`, Python, and `DIAPHORA_OUTPUT_ROOT` are ready.
2. **`batch_export_and_diff`** — headless export `old.i64` + `new.i64` and run Diaphora diff (`cleanup=False`).
3. **`triage_patch`** — paginated, multi-sort (`ratio`, `delta_instructions`, `delta_complexity`), token-budgeted overview of changed functions with Diaphora `description` provenance and unified diffs.
4. **`inspect_changed_function`** / **`compare_functions_batch`** — 1-call deep dive (deltas, `constants_delta`, unified diff, mapped `callgraph` deltas) or batch-compare up to 25 functions at once.

## Tools (14)

| Category | Tools |
| --- | --- |
| Diagnostics | `check_environment` |
| Export & Diff | `export_idb_to_diaphora`, `batch_export_and_diff`, `diff_diaphora_dbs` |
| Triage & Deep Inspect | `triage_patch`, `inspect_changed_function`, `compare_functions_batch` |
| Results & DB Query | `get_diff_summary`, `get_diff_results`, `get_export_info`, `search_export_db`, `get_function_pseudocode` |
| Pairwise & Callgraph | `compare_functions`, `get_changed_callgraph` |

## Documentation

- [Agent install & protocol (`llms.txt`)](llms.txt)
- [Tool reference](docs/TOOLS.md) · [Configuration](docs/CONFIGURATION.md) · [Workflows](docs/WORKFLOWS.md) · [Limitations](docs/LIMITATIONS.md)
- [GUI setup](GUI_INSTRUCTIONS.md) · [Agent rules](AGENTS.md) · [Security](SECURITY.md)

## Development

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q .
git diff --check
```
