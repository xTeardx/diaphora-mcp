"""Tests for Diaphora MCP v3.0.0 LLM-first features."""

import json
import sqlite3
from pathlib import Path

import pytest

from diaphora_mcp.core.triage import (
    compare_functions_batch,
    inspect_changed_function,
    triage_patch,
)
from diaphora_mcp.utils.connection import close_all
from diaphora_mcp.utils.format import dumps


@pytest.fixture(autouse=True)
def _cleanup():
    close_all()
    yield
    close_all()


def _make_llm_fixture(tmp_path: Path):
    old_db = tmp_path / "old.sqlite"
    new_db = tmp_path / "new.sqlite"
    results = tmp_path / "diff.diaphora"

    def _init_db(path: Path, funcs, edges):
        conn = sqlite3.connect(path)
        conn.executescript(
            """
            CREATE TABLE version (value TEXT);
            CREATE TABLE program (
                id INTEGER, callgraph_primes TEXT, callgraph_all_primes TEXT,
                processor TEXT, md5sum TEXT
            );
            CREATE TABLE functions (
                id INTEGER PRIMARY KEY, address TEXT, name TEXT, nodes INTEGER,
                edges INTEGER, instructions INTEGER, cyclomatic_complexity INTEGER,
                prototype TEXT, bytes_hash TEXT, pseudocode TEXT, assembly TEXT,
                constants TEXT, mnemonics TEXT, loops INTEGER,
                strongly_connected INTEGER, names TEXT,
                pseudocode_hash1 TEXT, pseudocode_hash2 TEXT
            );
            CREATE TABLE callgraph (func_id INTEGER, address TEXT, type TEXT);
            INSERT INTO version VALUES ('3.4.1');
            INSERT INTO program VALUES (1, '2', '2', 'metapc', 'deadbeef');
            """
        )
        conn.executemany(
            "INSERT INTO functions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, 0, '', '', '')",
            funcs,
        )
        conn.executemany("INSERT INTO callgraph VALUES (?, ?, ?)", edges)
        conn.commit()
        conn.close()

    _init_db(
        old_db,
        [
            (1, str(0x401000), "fn_a", 2, 1, 10, 2, "int fn_a()", "ha", "return 1;", "mov eax, 1", "0x10,0x20", 0),
            (2, str(0x402000), "fn_b", 4, 3, 25, 3, "int fn_b()", "hb", "int x = 0;\nreturn x;", "xor eax, eax", "0x30", 1),
            (3, str(0x403000), "fn_callee", 1, 0, 5, 1, "void fn_callee()", "hc", "return;", "ret", "", 0),
            (4, str(0x404000), "fn_unmatched", 1, 0, 4, 1, "void fn_unmatched()", "hu", "return;", "ret", "", 0),
        ],
        [(1, str(0x403000), "callee")],
    )
    _init_db(
        new_db,
        [
            (1, str(0x501000), "fn_a", 5, 4, 35, 6, "int fn_a(int n)", "ha2", "if (n <= 0) return -1;\nreturn 1;", "cmp ecx, 0\njle err", "0x10,0x40", 1),
            (2, str(0x502000), "fn_b", 5, 4, 30, 4, "int fn_b()", "hb2", "int x = 1;\nreturn x;", "mov eax, 1", "0x30", 1),
            (3, str(0x503000), "fn_callee", 1, 0, 5, 1, "void fn_callee()", "hc", "return;", "ret", "", 0),
            (4, str(0x505000), "fn_new_callee", 1, 0, 6, 1, "void fn_new_callee()", "hnc", "return;", "ret", "", 0),
        ],
        [(1, str(0x503000), "callee"), (1, str(0x505000), "callee")],
    )

    conn = sqlite3.connect(results)
    conn.executescript(
        """
        CREATE TABLE config (main_db TEXT, diff_db TEXT);
        CREATE TABLE results (
            address TEXT, name TEXT, address2 TEXT, name2 TEXT,
            ratio REAL, type TEXT, description TEXT
        );
        CREATE TABLE unmatched (address TEXT, name TEXT, type TEXT);
        """
    )
    conn.execute("INSERT INTO config VALUES (?, ?)", (str(old_db), str(new_db)))
    conn.executemany(
        "INSERT INTO results VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("401000", "fn_a", "501000", "fn_a", 0.55, "partial", "Partial pseudo-code"),
            ("402000", "fn_b", "502000", "fn_b", 0.85, "partial", "Same rare MD-index"),
            ("403000", "fn_callee", "503000", "fn_callee", 1.00, "best", "Equal pseudo-code"),
            ("405000", "fn_new_callee", "505000", "fn_new_callee", 0.90, "unreliable", "Weak match"),
        ],
    )
    conn.execute("INSERT INTO unmatched VALUES ('404000', 'fn_unmatched', 'primary')")
    conn.commit()
    conn.close()
    return old_db, new_db, results


def test_dumps_emits_compact_json_by_default():
    assert dumps({"a": 1, "b": [2, 3]}) == '{"a":1,"b":[2,3]}'


def test_triage_patch_pagination_sorting_and_budget_guard(tmp_path):
    _, _, results = _make_llm_fixture(tmp_path)

    # Page 1 with limit=1
    p1 = json.loads(triage_patch(str(results), limit=1, offset=0))
    assert p1["changed_total"] == 3
    assert p1["returned"] == 1
    assert p1["next_offset"] == 1
    assert p1["items"][0]["name_old"] == "fn_a"  # lowest ratio 0.55

    # Page 2
    p2 = json.loads(triage_patch(str(results), limit=1, offset=p1["next_offset"]))
    assert p2["returned"] == 1
    assert p2["next_offset"] == 2
    assert p2["items"][0]["name_old"] == "fn_b"

    # Sort by delta_instructions descending
    by_ins = json.loads(triage_patch(str(results), sort_by="delta_instructions", limit=5))
    assert by_ins["items"][0]["name_old"] == "fn_a"
    assert by_ins["items"][0]["instructions_delta"] == 25

    # Filter by match_type
    unrel = json.loads(triage_patch(str(results), match_type="unreliable"))
    assert unrel["changed_total"] == 1
    assert unrel["items"][0]["type"] == "unreliable"

    # Enforce tight max_chars budget
    tight = json.loads(triage_patch(str(results), max_chars=1000))
    assert any(item.get("diff_omitted_budget") for item in tight["items"])


def test_inspect_changed_function_one_call_deep_dive(tmp_path):
    _, _, results = _make_llm_fixture(tmp_path)

    report = json.loads(inspect_changed_function(str(results), address="0x401000"))
    assert report["status"] == "matched"
    assert report["identity"]["description"] == "Partial pseudo-code"
    assert report["old"]["code_omitted"] is True
    assert report["deltas"]["instructions_delta"] == 25
    assert report["deltas"]["complexity_delta"] == 4
    assert report["constants_delta"]["added"] == ["0x40"]
    assert report["constants_delta"]["removed"] == ["0x20"]
    assert report["diff"]["primary_kind"] == "pseudocode"
    assert any("n <= 0" in line for line in report["diff"]["pseudocode"]["lines"])
    assert report["callgraph"]["callees"]["unchanged"] == 1
    assert report["callgraph"]["callees"]["added"][0]["address"] == "505000"

    # Lookup by name works too
    by_name = json.loads(inspect_changed_function(str(results), name="fn_b", include_callgraph=False))
    assert by_name["status"] == "matched"
    assert "callgraph" not in by_name

    # Unmatched function returns unresolved cleanly
    unres = json.loads(inspect_changed_function(str(results), address="0x404000"))
    assert unres["status"] == "unresolved"


def test_compare_functions_batch_handles_matched_unresolved_missing_and_budget(tmp_path):
    old_db, new_db, results = _make_llm_fixture(tmp_path)

    batch = json.loads(
        compare_functions_batch(
            str(old_db),
            str(new_db),
            ["0x401000", "0x402000", "0x404000", "0x999999"],
            match_results_path=str(results),
            include_callgraph=True,
        )
    )
    assert batch["requested"] == 4
    assert batch["matched"] == 2
    assert batch["unresolved"] == 1
    assert batch["missing_primary"] == 1
    assert batch["items"][0]["identity"]["description"] == "Partial pseudo-code"
    assert batch["items"][0]["deltas"]["instructions_delta"] == 25
    assert batch["items"][0]["callgraph"]["callees"]["unchanged"] == 1
    assert batch["items"][2]["status"] == "unresolved"
    assert batch["items"][3]["status"] == "missing_primary"

    # Budget guard omits diffs cleanly when max_chars is tight
    tight = json.loads(
        compare_functions_batch(
            str(old_db),
            str(new_db),
            ["0x401000", "0x402000"],
            match_results_path=str(results),
            max_chars=1000,
        )
    )
    assert any(item.get("diff_omitted_budget") for item in tight["items"] if item["status"] == "matched")

    # Reject >25 addresses
    too_many = json.loads(
        compare_functions_batch(str(old_db), str(new_db), [f"0x{401000 + i:x}" for i in range(26)])
    )
    assert "error" in too_many

    # Reject invalid match_results_path
    bad_map = json.loads(
        compare_functions_batch(
            str(old_db), str(new_db), ["0x401000"], match_results_path=str(tmp_path / "missing.diaphora")
        )
    )
    assert "error" in bad_map
