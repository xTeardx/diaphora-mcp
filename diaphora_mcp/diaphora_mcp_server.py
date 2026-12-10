"""
Diaphora MCP server for local AI-assisted comparison.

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
from .core.triage import export_markdown_report as _export_markdown_report

# ---------------------------------------------------------------------------
# MCP server
# ---------------------------------------------------------------------------
mcp = FastMCP("Diaphora")

CORE_TOOLS = frozenset({
    "check_environment",
    "export_idb_to_diaphora", "batch_export_and_diff", "diff_diaphora_dbs",
    "get_diff_results", "get_diff_summary", "triage_patch",
    "export_markdown_report", "search_export_db",
    "get_function_pseudocode", "get_export_info", "compare_functions",
    "get_changed_callgraph",
})

# ---------------------------------------------------------------------------
# Tools — Diagnostics
# ---------------------------------------------------------------------------
mcp.tool(
    description="Check whether IDA Pro (idat), Diaphora, Python, and DIAPHORA_OUTPUT_ROOT are configured and ready for headless diffing."
)(_check_environment)

# ---------------------------------------------------------------------------
# Tools — Export
# ---------------------------------------------------------------------------
mcp.tool(
    description="Export an IDB/i64 database to Diaphora SQLite. "
    "export_mode='auto' tries the active GUI bridges then headless; 'gui' requires GUI and never falls back; "
    "'headless' always uses idat.exe and validates the official matching schema. "
    "use_decompiler=True adds pseudocode and can substantially increase export time. "
    "Default is False for a quick first pass. "
    "summaries_only=True skips detailed assembly/pseudocode for much faster export on large binaries. "
    "When summaries_only=None (default), auto-detects based on file size (>100 MB enables summaries)."
)(_export_idb_to_diaphora)

mcp.tool(
    description="Complete pipeline: export two IDB databases, diff them, and return a summary. "
    "The pipeline requires export_mode='headless' so both databases use the official matching schema. "
    "use_decompiler=True adds pseudocode but makes export significantly slower. "
    "summaries_only=True/False/auto — see export_idb_to_diaphora for details."
)(_batch_export_and_diff)

# ---------------------------------------------------------------------------
# Tools — Diff, Triage & Reporting
# ---------------------------------------------------------------------------
mcp.tool(
    description="Diff two Diaphora-exported SQLite databases. Returns structured match results (best/partial/unreliable)."
)(_diff_diaphora_dbs)

mcp.tool(
    description="Read and filter a saved .diaphora file with bounded SQL pagination. Follow next_offset and next_unmatched_offset; lowest ratios first by default."
)(_get_diff_results)

mcp.tool(
    description="Get a high-level summary of a .diaphora diff results file."
)(_get_diff_summary)

mcp.tool(
    description="One-call patch triage over a .diaphora results file: returns changed functions sorted by lowest ratio with Diaphora heuristic provenance, measured instruction/complexity deltas, and bounded unified code diffs."
)(_triage_patch)

mcp.tool(
    description="Generate a shareable Markdown patch-diff report from a .diaphora results file (returned inline or written safely inside DIAPHORA_OUTPUT_ROOT)."
)(_export_markdown_report)

# ---------------------------------------------------------------------------
# Tools — Database query & Comparison
# ---------------------------------------------------------------------------
mcp.tool(
    description="Search for functions in an exported Diaphora database by name, size, or complexity."
)(_search_export_db)

mcp.tool(
    description="Get pseudocode or assembly of a specific function in an exported database."
)(_get_function_pseudocode)

mcp.tool(
    description="Get basic info about an exported Diaphora database — function count, processor, MD5."
)(_get_export_info)

mcp.tool(
    description="Compare the same function side-by-side across two exported databases. Returns pseudocode 'was' / 'became', bounded unified diffs, and addresses for IDA Pro MCP drill-down."
)(_compare_functions)

mcp.tool(
    description="Show changes in incoming/outgoing calls and execution paths for a function between two binary versions."
)(_get_changed_callgraph)

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    mcp.run()
