"""Tests for Diaphora MCP v1.2.0 features: doctor, CLI, triage_patch, Markdown reports, and unified diffs."""

import json
import sqlite3
from pathlib import Path

import pytest

from diaphora_mcp import cli
from diaphora_mcp.core import doctor
from diaphora_mcp.core.analysis import compare_functions
from diaphora_mcp.core.triage import export_markdown_report, triage_patch
from diaphora_mcp.utils.connection import close_all


@pytest.fixture(autouse=True)
def _cleanup():
    close_all()
    yield
    close_all()


def _make_pair(tmp_path: Path):
    old_db = tmp_path / "old.sqlite"
    new_db = tmp_path / "new.sqlite"
    results = tmp_path / "diff.diaphora"

    def _init_db(path: Path, rows):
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
            INSERT INTO version VALUES ('3.4.1');
            INSERT INTO program VALUES (1, '2', '2', 'metapc', 'abc123');
            """
        )
        conn.executemany(
            "INSERT INTO functions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', 0, 0, '', '', '')",
            rows,
        )
        conn.commit()
        conn.close()

    _init_db(
        old_db,
        [
            (1, str(0x401000), "parse_packet", 3, 2, 20, 2, "int parse_packet(char *buf)", "h1", "int parse_packet(char *buf) {\n  return buf[0];\n}", "mov eax, [rcx]\nret"),
            (2, str(0x402000), "helper_asm", 2, 1, 10, 1, "void helper_asm()", "h2", "", "xor eax, eax\nret"),
            (3, str(0x403000), "unchanged_fn", 1, 0, 5, 1, "void unchanged_fn()", "h3", "return;", "ret"),
        ],
    )
    _init_db(
        new_db,
        [
            (1, str(0x501000), "parse_packet", 5, 5, 32, 4, "int parse_packet(char *buf, size_t len)", "h1_new", "int parse_packet(char *buf, size_t len) {\n  if (!buf || len == 0) return -1;\n  return buf[0];\n}", "test rcx, rcx\njz err\nmov eax, [rcx]\nret"),
            (2, str(0x502000), "helper_asm", 3, 2, 14, 2, "void helper_asm()", "h2_new", "", "mov eax, 1\nret"),
            (3, str(0x503000), "unchanged_fn", 1, 0, 5, 1, "void unchanged_fn()", "h3", "return;", "ret"),
        ],
    )

    conn = sqlite3.connect(results)
    conn.executescript(
        """
        CREATE TABLE config (main_db TEXT, diff_db TEXT);
        CREATE TABLE results (address TEXT, name TEXT, address2 TEXT, name2 TEXT, ratio REAL, type TEXT, description TEXT);
        CREATE TABLE unmatched (address TEXT, name TEXT, type TEXT);
        """
    )
    conn.execute("INSERT INTO config VALUES (?, ?)", (str(old_db), str(new_db)))
    conn.executemany(
        "INSERT INTO results VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            ("401000", "parse_packet", "501000", "parse_packet", 0.65, "partial", "Partial pseudo-code"),
            ("402000", "helper_asm", "502000", "helper_asm", 0.80, "partial", "Same rare MD-index"),
            ("403000", "unchanged_fn", "503000", "unchanged_fn", 1.00, "best", "Equal pseudo-code"),
        ],
    )
    conn.execute("INSERT INTO unmatched VALUES ('404000', 'legacy_drop', 'primary')")
    conn.execute("INSERT INTO unmatched VALUES ('504000', 'new_guard', 'secondary')")
    conn.commit()
    conn.close()
    return old_db, new_db, results


def test_check_environment_ready_and_not_ready(tmp_path, monkeypatch):
    idat = tmp_path / "idat.exe"
    idat.write_bytes(b"idat")
    diaphora_dir = tmp_path / "diaphora"
    diaphora_dir.mkdir()
    (diaphora_dir / "diaphora.py").write_text("# stub", encoding="utf-8")
    out_root = tmp_path / "out"
    out_root.mkdir()

    monkeypatch.setenv("IDAT_PATH", str(idat))
    monkeypatch.setenv("DIAPHORA_DIR", str(diaphora_dir))
    monkeypatch.setenv("DIAPHORA_OUTPUT_ROOT", str(out_root))
    monkeypatch.setattr(doctor, "_any_ida_running", lambda: False)

    ready = json.loads(doctor.check_environment(probe_gui=True))
    assert ready["status"] == "ready"
    assert ready["ready_for_headless"] is True
    assert ready["checks"]["idat"]["status"] == "ok"
    assert ready["checks"]["diaphora_dir"]["status"] == "ok"
    assert ready["checks"]["output_root"]["status"] == "ok"

    # Missing idat -> not_ready with actionable fix
    monkeypatch.setenv("IDAT_PATH", str(tmp_path / "missing_idat.exe"))
    monkeypatch.setattr(doctor._config, "IDAT_PATH", str(tmp_path / "missing_idat.exe"))
    not_ready = json.loads(doctor.check_environment(probe_gui=False))
    assert not_ready["status"] == "not_ready"
    assert not_ready["checks"]["idat"]["status"] == "fail"
    assert any("IDAT_PATH" in fix for fix in not_ready["fixes"])


def test_cli_doctor_config_and_version(tmp_path, monkeypatch, capsys):
    idat = tmp_path / "idat.exe"
    idat.write_bytes(b"idat")
    diaphora_dir = tmp_path / "diaphora"
    diaphora_dir.mkdir()
    (diaphora_dir / "diaphora.py").write_text("# stub", encoding="utf-8")
    out_root = tmp_path / "out"
    out_root.mkdir()

    monkeypatch.setenv("IDAT_PATH", str(idat))
    monkeypatch.setenv("DIAPHORA_DIR", str(diaphora_dir))
    monkeypatch.setenv("DIAPHORA_OUTPUT_ROOT", str(out_root))

    rc = cli.main(["doctor", "--json", "--no-gui-probe"])
    assert rc == 0
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["status"] == "ready"

    rc_cfg = cli.main(["config", "--client", "codex", "--output-root", str(out_root)])
    assert rc_cfg == 0
    cfg = json.loads(capsys.readouterr().out)
    assert "mcp_servers" in cfg
    assert cfg["mcp_servers"]["diaphora"]["env"]["DIAPHORA_OUTPUT_ROOT"] == str(out_root)

    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "diaphora-mcp" in capsys.readouterr().out


def test_triage_patch_returns_changed_functions_with_deltas_and_diffs(tmp_path):
    _, _, results = _make_pair(tmp_path)

    report = json.loads(triage_patch(str(results), limit=10))
    assert report["changed_total"] == 2
    assert report["returned"] == 2

    first = report["items"][0]
    assert first["name_old"] == "parse_packet"
    assert first["description"] == "Partial pseudo-code"
    assert first["instructions_delta"] == 12
    assert first["complexity_delta"] == 2
    assert first["prototype_changed"] is True
    assert first["code_diff_kind"] == "pseudocode"
    assert any("len == 0" in line for line in first["code_diff"]["lines"])

    second = report["items"][1]
    assert second["name_old"] == "helper_asm"
    assert second["code_diff_kind"] == "assembly"
    assert second["code_diff"]["removed_lines"] >= 1

    # Filter by name and min_delta_instructions
    filtered = json.loads(
        triage_patch(str(results), min_delta_instructions=10, name_filter="parse")
    )
    assert filtered["returned"] == 1
    assert filtered["items"][0]["name_old"] == "parse_packet"

    # Reject non-sqlite input cleanly
    bad = tmp_path / "bad.i64"
    bad.write_bytes(b"IDA")
    err = json.loads(triage_patch(str(bad)))
    assert "error" in err


def test_export_markdown_report_inline_and_safe_file_write(tmp_path, monkeypatch):
    _, _, results = _make_pair(tmp_path)
    monkeypatch.setenv("DIAPHORA_OUTPUT_ROOT", str(tmp_path))

    inline = json.loads(export_markdown_report(str(results), top_n=10))
    assert inline["ok"] is True
    assert "# Diaphora Patch Diff Report" in inline["markdown"]
    assert "parse_packet" in inline["markdown"]
    assert "Partial pseudo-code" in inline["markdown"]
    assert "```diff" in inline["markdown"]

    out_md = tmp_path / "patch_report.md"
    written = json.loads(export_markdown_report(str(results), output_path=str(out_md)))
    assert written["ok"] is True
    assert out_md.is_file()
    assert "parse_packet" in out_md.read_text(encoding="utf-8")

    # Refuse overwrite
    overwrite_err = json.loads(export_markdown_report(str(results), output_path=str(out_md)))
    assert "error" in overwrite_err
    assert "overwrite" in overwrite_err["error"].lower()

    # Refuse path outside DIAPHORA_OUTPUT_ROOT
    outside = tmp_path.parent / "escaped_report.md"
    outside_err = json.loads(export_markdown_report(str(results), output_path=str(outside)))
    assert "error" in outside_err
    assert "output root" in outside_err["error"].lower()


def test_compare_functions_includes_unified_diff_and_compact_mode(tmp_path):
    old_db, new_db, results = _make_pair(tmp_path)

    full = json.loads(
        compare_functions(
            str(old_db),
            str(new_db),
            address="0x401000",
            match_results_path=str(results),
        )
    )
    assert full["identity"]["description"] == "Partial pseudo-code"
    assert full["function_old"]["code_omitted"] is False
    assert "buf[0]" in full["function_old"]["pseudocode"]
    assert full["diff"]["pseudocode"]["added_lines"] >= 1
    assert full["diff"]["assembly"]["added_lines"] >= 1

    compact = json.loads(
        compare_functions(
            str(old_db),
            str(new_db),
            address="0x401000",
            match_results_path=str(results),
            include_full_code=False,
            max_diff_lines=2,
        )
    )
    assert compact["function_old"]["code_omitted"] is True
    assert compact["function_old"]["pseudocode"] == ""
    assert len(compact["diff"]["pseudocode"]["lines"]) <= 2
    assert compact["diff"]["pseudocode"]["truncated"] is True
