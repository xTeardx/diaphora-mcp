"""
Diaphora MCP server — LLM-first binary diffing interface.

Thin registration layer — imports tool implementations from core modules
and registers them with FastMCP.  No business logic lives here.
"""

from mcp.server.fastmcp import FastMCP

from .core.export import export_idb_to_diaphora as _export_idb_to_diaphora
from .core.export import batch_export_and_diff as _batch_export_and_diff
from .core.diff import diff_diaphora_dbs as _diff_diaphora_dbs
from .core.diff import get_diff_results as _get_diff_results
from .core.diff import get_diff_summary as _get_diff_summary
from .core.analysis import search_export_db as _search_export_db
from .core.analysis import get_function_pseudocode as _get_function_pseudocode
from .core.analysis import get_export_info as _get_export_info
from .core.analysis import compare_functions as _compare_functions
from .core.graph import get_changed_callgraph as _get_changed_callgraph
from .core.doctor import check_environment as _check_environment
from .core.triage import triage_patch as _triage_patch
from .core.triage import inspect_changed_function as _inspect_changed_function
from .core.triage import compare_functions_batch as _compare_functions_batch

# ---------------------------------------------------------------------------
# MCP server
# ---------------------------------------------------------------------------
mcp = FastMCP("Diaphora")

CORE_TOOLS = frozenset({
    "check_environment",
    "export_idb_to_diaphora", "batch_export_and_diff", "diff_diaphora_dbs",
    "get_diff_results", "get_diff_summary", "triage_patch",
    "inspect_changed_function", "compare_functions_batch", "search_export_db",
    "get_function_pseudocode", "get_export_info", "compare_functions",
    "get_changed_callgraph",
})

# ---------------------------------------------------------------------------
# Tools — Diagnostics
# ---------------------------------------------------------------------------
mcp.tool(
    description="Preflight check: verify IDA Pro (idat), Diaphora, Python, and DIAPHORA_OUTPUT_ROOT readiness before running exports."
)(_check_environment)

# ---------------------------------------------------------------------------
# Tools — Export & Diff
# ---------------------------------------------------------------------------
mcp.tool(
    description="Export one IDB/i64 to Diaphora SQLite. export_mode='headless' (recommended) uses idat and validates official diff schema; 'auto' tries GUI bridges then headless; 'gui' requires GUI. use_decompiler=False is fast; summaries_only=True skips code bodies."
)(_export_idb_to_diaphora)

mcp.tool(
    description="Full pipeline: headless export old IDB + new IDB, run Diaphora diff, return bounded summary (default limit=50, unmatched_limit=25). Keep cleanup=False for downstream triage_patch / inspect_changed_function."
)(_batch_export_and_diff)

mcp.tool(
    description="Diff two existing official Diaphora SQLite exports and return bounded match results."
)(_diff_diaphora_dbs)

mcp.tool(
    description="Paginated SQL reader over a .diaphora results file (lowest ratios first by default; follow next_offset and next_unmatched_offset)."
)(_get_diff_results)

mcp.tool(
    description="High-level match/unmatched statistics and top examples from a .diaphora results file."
)(_get_diff_summary)

# ---------------------------------------------------------------------------
# Tools — LLM-First Triage & Batch Inspection
# ---------------------------------------------------------------------------
mcp.tool(
    description="Primary triage tool after diff: paginated (offset/next_offset), multi-sort (ratio, delta_instructions, delta_complexity), token-budgeted (max_chars) view of changed functions with Diaphora heuristic provenance and unified code diffs."
)(_triage_patch)

mcp.tool(
    description="One-call deep inspection using only results_path + address/name: returns Diaphora match provenance, measured deltas, constant deltas, unified code diff, and mapped caller/callee deltas. Set include_full_code=False (default) to save tokens."
)(_inspect_changed_function)

mcp.tool(
    description="Batch-compare up to 25 functions in one call with a single FunctionMapping load and batched SQL queries. Respects max_chars token budget; set include_full_code=False (default) for compact diffs."
)(_compare_functions_batch)

# ---------------------------------------------------------------------------
# Tools — Database Query & Pairwise Comparison
# ---------------------------------------------------------------------------
mcp.tool(
    description="Search functions in an exported Diaphora SQLite DB by name LIKE pattern, instruction count, or cyclomatic complexity."
)(_search_export_db)

mcp.tool(
    description="Retrieve pseudocode, assembly, and metadata for one function or comma-separated addresses in an exported DB."
)(_get_function_pseudocode)

mcp.tool(
    description="Get function count, instruction count, processor, and MD5 from an exported Diaphora DB."
)(_get_export_info)

mcp.tool(
    description="Compare one resolved old/new function pair with bounded unified diffs. Pass match_results_path for rebased binaries and include_full_code=False to save tokens."
)(_compare_functions)

mcp.tool(
    description="Compare mapped callers and callees for a function across two exported DBs (pass match_results_path when rebased)."
)(_get_changed_callgraph)

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    mcp.run()
