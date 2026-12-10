"""Regression tests for logic, stdout-safety, and performance fixes in v1.1.1."""

import json
import os
import sqlite3
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from diaphora_mcp import config as config_module
from diaphora_mcp.core import export as export_module
from diaphora_mcp.core.diff import get_diff_summary
from diaphora_mcp.core.graph import find_patch_root
from diaphora_mcp.core.mapping import canonical_address, lookup_function
from diaphora_mcp.core.repository import (
    CallGraphEngine,
    LazyAdjacencyDict,
    LazyCallersDict,
)
from diaphora_mcp.core.security import match_security_keywords
from diaphora_mcp.utils.connection import DatabaseCacheManager, close_all, get_connection
from diaphora_mcp.utils.sqlite import (
    check_results_db,
    get_funcs_batch,
    resolve_func_names,
)


@pytest.fixture(autouse=True)
def _cleanup_connections():
    close_all()
    yield
    close_all()


def _create_export_db(
    path: Path,
    functions: list[tuple[int, str, str]],
    edges: list[tuple[int, str, str]] | None = None,
    *,
    decimal: bool = True,
) -> None:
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
        INSERT INTO program VALUES (1, '2', '2', 'metapc', 'deadbeef');
        """
    )
    if decimal:
        conn.execute("INSERT INTO version VALUES ('3.4.1')")
    conn.executemany(
        "INSERT INTO functions VALUES (?, ?, ?, 2, 1, 10, 2, 'int f()', 'bh', 'return 0;', '', '', '', 0, 0, '', '', '')",
        functions,
    )
    if edges:
        conn.executemany("INSERT INTO callgraph VALUES (?, ?, ?)", edges)
    conn.commit()
    conn.close()


def _create_results_db(
    path: Path,
    old_db: Path,
    new_db: Path,
    rows: list[tuple[str, str, str, str, float, str]],
    unmatched_rows: list[tuple[str, str, str]] | None = None,
    unmatched_col: str = "type",
) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        f"""
        CREATE TABLE config (main_db TEXT, diff_db TEXT);
        CREATE TABLE results (
            address TEXT, name TEXT, address2 TEXT, name2 TEXT,
            ratio REAL, type TEXT
        );
        CREATE TABLE unmatched (address TEXT, name TEXT, {unmatched_col} TEXT);
        """
    )
    conn.execute("INSERT INTO config VALUES (?, ?)", (str(old_db), str(new_db)))
    conn.executemany("INSERT INTO results VALUES (?, ?, ?, ?, ?, ?)", rows)
    if unmatched_rows:
        conn.executemany("INSERT INTO unmatched VALUES (?, ?, ?)", unmatched_rows)
    conn.commit()
    conn.close()


def test_lazy_callgraph_eviction_does_not_crash(tmp_path):
    db1 = tmp_path / "db1.sqlite"
    db2 = tmp_path / "db2.sqlite"
    _create_export_db(db1, [(1, "401000", "f1")])
    _create_export_db(db2, [(1, "501000", "f2")])

    mgr = DatabaseCacheManager(max_databases=1)
    assert mgr.max_entries == 1

    cg1 = mgr.get_callgraph(str(db1))
    adj = LazyAdjacencyDict(str(db1), False)
    callers = LazyCallersDict(str(db1), False)
    adj._cache["401000"] = ["401010"]
    callers._cache["401010"] = ["401000"]
    cg1.adjacency = adj
    cg1.callers = callers
    cg1._loaded = True
    cg1._use_lazy = True

    # Accessing db2 triggers LRU eviction of db1 (must not crash on Lazy*Dict.clear())
    mgr.get_callgraph(str(db2))
    assert adj._cache == {}
    assert callers._cache == {}

    # Explicit evict() should also clear lazy caches cleanly
    cg2 = mgr.get_callgraph(str(db2))
    adj2 = LazyAdjacencyDict(str(db2), False)
    adj2._cache["501000"] = ["501010"]
    cg2.adjacency = adj2
    cg2._loaded = True
    mgr.evict(str(db2))
    assert adj2._cache == {}
    assert mgr.size == 0


def test_cache_manager_normalizes_paths(tmp_path, monkeypatch):
    db = tmp_path / "sample.sqlite"
    _create_export_db(db, [(1, "401000", "f1")])

    monkeypatch.chdir(tmp_path)
    mgr = DatabaseCacheManager(max_databases=2)
    rel_path = os.path.join(".", "sample.sqlite")
    abs_path = os.path.abspath(str(db))

    idx1 = mgr.get_indexed(rel_path)
    idx2 = mgr.get_indexed(abs_path)
    assert idx1 is idx2
    assert mgr.size == 1

    mgr.evict(rel_path)
    assert mgr.size == 0


def test_resolve_func_names_chunks_large_address_lists(tmp_path):
    db = tmp_path / "large.sqlite"
    funcs = [(i + 1, str(0x401000 + i * 16), f"fn_{i}") for i in range(650)]
    _create_export_db(db, funcs)

    query_addrs = [hex(0x401000 + i * 16) for i in range(650)]
    resolved = resolve_func_names(str(db), query_addrs)

    assert len(resolved) == 650
    assert resolved[query_addrs[0]] == "fn_0"
    assert resolved[query_addrs[-1]] == "fn_649"


def test_check_results_db_preserves_cached_connection_on_valid_db(tmp_path):
    old_db = tmp_path / "old.sqlite"
    new_db = tmp_path / "new.sqlite"
    results = tmp_path / "diff.diaphora"
    _create_export_db(old_db, [(1, "401000", "f1")])
    _create_export_db(new_db, [(1, "501000", "f1")])
    _create_results_db(
        results, old_db, new_db, [("401000", "f1", "501000", "f1", 1.0, "best")]
    )

    conn_before = get_connection(str(results))
    assert check_results_db(str(results)) is None
    conn_after = get_connection(str(results))
    assert conn_after is conn_before
    # Verify connection is still usable
    assert conn_after.execute("SELECT count(*) FROM results").fetchone()[0] == 1

    bad = tmp_path / "bad.diaphora"
    bad.write_bytes(b"not sqlite")
    assert check_results_db(str(bad)) is not None


def test_get_funcs_batch_preserves_multiple_aliases(tmp_path):
    db = tmp_path / "funcs.sqlite"
    _create_export_db(db, [(1, str(0x401000), "target_fn")])

    batch = get_funcs_batch(str(db), ["401000", "0x401000"])
    assert "401000" in batch
    assert "0x401000" in batch
    assert batch["401000"]["name"] == "target_fn"
    assert batch["0x401000"]["name"] == "target_fn"


def test_canonical_address_handles_invalid_and_negative_inputs(tmp_path):
    assert canonical_address("not_hex") == ""
    assert canonical_address("-1") == ""
    assert canonical_address("0x-1") == ""
    assert canonical_address("-1", decimal_database=True) == ""

    db = tmp_path / "funcs.sqlite"
    _create_export_db(db, [(1, "401000", "f1")])
    assert lookup_function(str(db), address="0xZZZ") is None


def test_callgraph_engine_deduplicates_bidirectional_edges(tmp_path):
    db = tmp_path / "cg.sqlite"
    _create_export_db(
        db,
        [(1, "401000", "caller_fn"), (2, "402000", "callee_fn")],
        edges=[
            (1, "402000", "callee"),
            (2, "401000", "caller"),
        ],
        decimal=False,
    )

    cg = CallGraphEngine(str(db))
    cg._ensure_loaded()
    assert cg.adjacency["401000"] == ["402000"]
    assert cg.callers["402000"] == ["401000"]


def test_find_patch_root_includes_decimal_and_hex_candidates(tmp_path):
    old_db = tmp_path / "old.sqlite"
    new_db = tmp_path / "new.sqlite"
    results = tmp_path / "diff.diaphora"
    _create_export_db(old_db, [(1, str(0x401000), "same_fn"), (2, str(0x402000), "changed_fn")])
    _create_export_db(new_db, [(1, str(0x501000), "same_fn"), (2, str(0x502000), "changed_fn")])
    _create_results_db(
        results,
        old_db,
        new_db,
        [
            ("401000", "same_fn", "501000", "same_fn", 1.0, "best"),
            ("402000", "changed_fn", "502000", "changed_fn", 0.7, "partial"),
        ],
    )

    report = json.loads(find_patch_root(str(results)))
    assert report["total_changed_functions"] == 2
    assert len(report["all_candidates_ranked"]) == 2


def test_no_stdout_pollution_in_plugin_export_and_find_patch_root(tmp_path, monkeypatch, capsys):
    idb = tmp_path / "sample.i64"
    idb.write_bytes(b"idb")
    out = tmp_path / "out.sqlite"

    monkeypatch.setattr(export_module, "_any_ida_running", lambda: True)
    monkeypatch.setattr(export_module, "_ida_plugin_responding", lambda _p: True)

    post_resp = MagicMock()
    post_resp.json.return_value = {"ok": True, "task_id": "t1"}
    poll_running = MagicMock()
    poll_running.json.return_value = {"done": False, "percentage": 50, "progress": 1, "total": 2}
    poll_done = MagicMock()
    poll_done.json.return_value = {"done": True, "ok": True, "path": str(out)}

    monkeypatch.setattr(export_module.requests, "post", lambda *a, **k: post_resp)
    monkeypatch.setattr(export_module.requests, "get", MagicMock(side_effect=[poll_running, poll_done]))
    monkeypatch.setattr(export_module, "check_db", lambda _p: None)
    monkeypatch.setattr(export_module.time, "sleep", lambda _s: None)

    assert export_module._try_via_plugin(str(idb), str(out), False, False) is None
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Export progress" in captured.err

    # Also check find_patch_root error path writes to stderr, not stdout
    old_db = tmp_path / "old.sqlite"
    new_db = tmp_path / "new.sqlite"
    results = tmp_path / "diff.diaphora"
    _create_export_db(old_db, [(1, "401000", "f1")])
    _create_export_db(new_db, [(1, "501000", "f1")])
    _create_results_db(
        results, old_db, new_db, [("401000", "f1", "501000", "f1", 0.7, "partial")]
    )

    class BrokenMgr:
        def get_indexed(self, _p):
            raise RuntimeError("boom")

    monkeypatch.setattr("diaphora_mcp.core.graph.get_cache_manager", lambda: BrokenMgr())
    find_patch_root(str(results))
    captured2 = capsys.readouterr()
    assert captured2.out == ""
    assert "boom" in captured2.err


def test_get_diff_summary_supports_result_type_unmatched_column(tmp_path):
    old_db = tmp_path / "old.sqlite"
    new_db = tmp_path / "new.sqlite"
    results = tmp_path / "diff.diaphora"
    _create_export_db(old_db, [(1, "401000", "f1")])
    _create_export_db(new_db, [(1, "501000", "f1")])
    _create_results_db(
        results,
        old_db,
        new_db,
        [("401000", "f1", "501000", "f1", 0.8, "partial")],
        unmatched_rows=[("402000", "removed_fn", "primary"), ("502000", "added_fn", "secondary")],
        unmatched_col="result_type",
    )

    summary = json.loads(get_diff_summary(str(results)))
    counts = {item["type"]: item["count"] for item in summary["unmatched"]}
    assert counts == {"primary": 1, "secondary": 1}


def test_security_keyword_matching_categories_and_semantics():
    assert not match_security_keywords("author", "", "")["matched"]
    auth_hit = match_security_keywords("authenticate_user", "", "")
    assert auth_hit["matched"]
    assert "auth" in auth_hit["categories"]

    tls_hit = match_security_keywords("tls_handshake", "", "")
    assert "crypto" in tls_hit["categories"]
    assert "other" not in tls_hit["categories"]

    path_hit = match_security_keywords("path_traversal_check", "", "")
    assert "file_io" in path_hit["categories"]
    assert "other" not in path_hit["categories"]

    ws_hit = match_security_keywords("websocket_recv", "", "")
    assert "network" in ws_hit["categories"]
    assert "other" not in ws_hit["categories"]


def test_config_python_empty_env_falls_back_to_sys_executable(monkeypatch):
    import importlib

    monkeypatch.setenv("DIAPHORA_PYTHON", "")
    reloaded = importlib.reload(config_module)
    try:
        assert reloaded.PYTHON == sys.executable
    finally:
        monkeypatch.delenv("DIAPHORA_PYTHON", raising=False)
        importlib.reload(config_module)
