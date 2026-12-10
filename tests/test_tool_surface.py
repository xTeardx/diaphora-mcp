"""The MCP surface exposes only the 14 LLM-first Diaphora comparison tools."""

import json
import os
import subprocess
import sys


CORE_TOOLS = {
    "check_environment",
    "export_idb_to_diaphora", "batch_export_and_diff", "diff_diaphora_dbs",
    "get_diff_results", "get_diff_summary", "triage_patch",
    "inspect_changed_function", "compare_functions_batch", "get_export_info",
    "search_export_db", "get_function_pseudocode", "compare_functions",
    "get_changed_callgraph",
}


def registered_tools(legacy):
    env = os.environ.copy()
    env["DIAPHORA_ENABLE_LEGACY_TOOLS"] = legacy
    result = subprocess.run(
        [sys.executable, "-c", "import json, diaphora_mcp; print(json.dumps(sorted(diaphora_mcp.mcp._tool_manager._tools)))"],
        env=env, capture_output=True, text=True, check=True,
    )
    return set(json.loads(result.stdout))


def test_default_tools_are_focused_on_comparison():
    assert registered_tools("0") == CORE_TOOLS


def test_legacy_toggle_no_longer_registers_removed_heuristic_tools():
    assert registered_tools("1") == CORE_TOOLS


def test_mcp_server_exposes_agent_instructions():
    from pathlib import Path
    import diaphora_mcp

    instructions = diaphora_mcp.mcp.instructions or ""
    assert "triage_patch" in instructions
    assert "inspect_changed_function" in instructions
    assert "match_results_path" in instructions
    assert (Path(__file__).resolve().parents[1] / "llms.txt").is_file()
