# Changelog

## v3.0.1 — 2026-12-10

- Added built-in MCP server `instructions` to `FastMCP("Diaphora", instructions=...)` so connected AI agents receive the optimal diffing workflow and data rules at handshake.
- Added `llms.txt` at repository root for autonomous AI-agent installation, `diaphora-mcp doctor`/`config` setup, and tool usage.
- Streamlined `README.md` and `README.ru.md` with a one-line AI-agent install prompt and concise reference layout.

## v3.0.0 — 2026-12-10

- **Breaking (LLM-First Optimization):**
  - Switched all MCP JSON responses to compact single-line JSON (`separators=(",", ":")`) by default (~35% token reduction).
  - Removed human-only `export_markdown_report` tool.
  - Lowered `batch_export_and_diff` defaults (`limit=50`, `unmatched_limit=25`) to prevent context flooding after export.
- Added **`inspect_changed_function`** core tool: one-call deep inspection using only `results_path` + `address`/`name` (returns Diaphora match provenance, deltas, constant deltas, unified diff, and mapped caller/callee deltas).
- Added **`compare_functions_batch`** core tool: compare up to 25 functions in a single batched call with one `FunctionMapping` load and `max_chars` token budget protection.
- Upgraded **`triage_patch`** with SQL/delta pagination (`offset`, `next_offset`), `match_type` filtering, `sort_by` (`ratio`, `delta_instructions`, `delta_complexity`), and `max_chars=24000` token-budget guard.

## v2.0.0 — 2026-12-10

- **Breaking:** Removed all 11 fabricated/unverified legacy heuristic tools (`find_function_match`, `explain_similarity`, `detect_behavior_change`, `compare_call_path`, `find_patch_root`, `rank_changes`, `summarize_patch`, `analyze_diff_results`, `detect_security_patches`, `transfer_metadata`, `performance_report`) and the `DIAPHORA_ENABLE_LEGACY_TOOLS` toggle. The server now exposes only the 13 factual, Diaphora-backed core tools.
- Surfaced Diaphora's own matching heuristic provenance (`description` column) in `mapping.py` (`resolve_pair`), `triage_patch`, and `export_markdown_report`.

## v1.2.0 — 2026-12-10

- Added `check_environment` core MCP tool and `diaphora-mcp` CLI (`serve`, `doctor`, `config`, `--version`) to verify IDA/Diaphora/Python readiness and generate ready-to-paste MCP client configs.
- Added `triage_patch` core MCP tool for single-call patch triage over `.diaphora` results with batched SQL loading, objective instruction/complexity/CFG deltas, and bounded unified pseudocode/assembly diffs.
- Added `export_markdown_report` core MCP tool to generate shareable Markdown patch-diff reports (inline or safely written inside `DIAPHORA_OUTPUT_ROOT` without overwriting).
- Enhanced `compare_functions` with built-in bounded unified `pseudocode` / `assembly` diffs and `include_full_code=False` compact mode.
- Expanded the default focused MCP surface from 10 to 13 core tools (24 total with `DIAPHORA_ENABLE_LEGACY_TOOLS=1`).
- Updated `README.md`, `README.ru.md`, `docs/TOOLS.md`, and added `tests/test_v1_2_features.py`.

## v1.1.1 — 2026-12-10

- Fixed `DatabaseCacheManager` LRU eviction and explicit `evict()` crash when `CallGraphEngine` uses `LazyAdjacencyDict` / `LazyCallersDict`, added `RLock` thread safety, and normalized cache keys with `os.path.abspath(os.path.normpath(...))`.
- Fixed `check_results_db` prematurely closing valid cached SQLite connections on every call.
- Batched `resolve_func_names` into 500-key SQL chunks and optimized `get_funcs_batch` alias mapping from O(N^2) to O(1) dict lookup without mutating connection-wide `row_factory`.
- Deduplicated bidirectional callgraph edges in `CallGraphEngine._load_graph()`, switched `bfs_traverse()` to `collections.deque.popleft()`, and fixed lazy callgraph lookups on decimal-address databases.
- Guarded `canonical_address()` and `lookup_function()` against malformed or negative hex addresses.
- Moved diagnostic prints in `export.py` and `graph.py` from `stdout` to `stderr` to keep stdio MCP transport clean.
- Fixed `get_diff_summary` unmatched column resolution (including `result_type`) and quoted dynamic SQL identifiers.
- Completed `SECURITY_KEYWORD_CATEGORIES` coverage and precompiled regex/lookup tables in `security.py`.
- Fixed empty `DIAPHORA_PYTHON` env fallback in `config.py`, `performance_report` `max_entries` reporting, and root `sys.path` check in `diaphora_mcp_server.py`.

## v1.1.0 — 2026-10-12

- Bounded the MCP Python SDK dependency to 1.x, preserving the FastMCP API on clean installs.
- Reduced the default MCP surface to 10 comparison tools; the previous 21 tools remain opt-in through `DIAPHORA_ENABLE_LEGACY_TOOLS=1`.
- Protected batch/diff outputs with preflight validation, staging, exclusive publication and ownership-based cleanup; preserved cancellation and rejected failed subprocess results.
- Removed address-only identity guesses and made cross-version function/graph resolution use authoritative mappings, with explicit ambiguity handling.
- Added bounded SQL result pagination and change-oriented deterministic sorting.
- Strengthened official diff-schema validation and corrected unsafe-call removal signals.
- Removed unused placeholder/instrumentation/repository wrappers and clarified legacy heuristic limitations.

## v1.0.6 — 2026-07-15

- Added authoritative Diaphora old-to-new function mapping for rebased
  cross-version analysis.
- Fixed decimal-address metadata transfer and complete diff statistics.
- Marked security outputs as heuristic triage signals.
- Added reproducible unit fixtures and GitHub CI/community files.
