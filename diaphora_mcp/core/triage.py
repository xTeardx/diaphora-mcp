"""
Diaphora MCP — one-call patch triage and Markdown report generation.

Provides ``triage_patch()`` for fast, batched triage of changed functions with
bounded unified code diffs, and ``export_markdown_report()`` for generating
shareable patch-diff reports.
"""

import difflib
import os
import sqlite3
from pathlib import Path
from typing import Any

from ..models import MATCH_TYPES
from ..utils.connection import get_connection
from ..utils.format import dumps, err_json
from ..utils.sqlite import (
    _RESULTS_COLUMN_MAP,
    _UNMATCHED_COLUMN_MAP,
    check_results_db,
    get_funcs_batch,
    get_table_columns,
    get_underlying_db_paths,
    read_adaptive_table,
    resolve_columns,
)
from .export import _validate_export_output_path


def build_code_diff(old_code: str, new_code: str, max_lines: int = 40) -> dict[str, Any]:
    """Return a bounded unified diff summary between *old_code* and *new_code*."""
    lines1 = (old_code or "").splitlines()
    lines2 = (new_code or "").splitlines()
    if not lines1 and not lines2:
        return {
            "lines": [],
            "added_lines": 0,
            "removed_lines": 0,
            "total_diff_lines": 0,
            "truncated": False,
        }

    all_lines: list[str] = []
    added = 0
    removed = 0
    for line in difflib.unified_diff(
        lines1, lines2, fromfile="old", tofile="new", n=2, lineterm=""
    ):
        if line.startswith("---") or line.startswith("+++"):
            continue
        all_lines.append(line)
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1

    limit = max(0, max_lines)
    kept = all_lines[:limit] if limit > 0 else []
    return {
        "lines": kept,
        "added_lines": added,
        "removed_lines": removed,
        "total_diff_lines": len(all_lines),
        "truncated": len(all_lines) > len(kept),
    }


def _read_program_summary(db_path: str) -> dict[str, str]:
    """Read processor and md5sum from an underlying export database if present."""
    if not db_path or not os.path.isfile(db_path):
        return {}
    try:
        conn = get_connection(db_path)
        cur = conn.cursor()
        cur.row_factory = sqlite3.Row
        row = cur.execute("SELECT processor, md5sum FROM program LIMIT 1").fetchone()
        return dict(row) if row else {}
    except Exception:
        return {}


def _collect_triage_data(
    results_path: str,
    *,
    limit: int = 25,
    min_delta_instructions: int = 0,
    include_diff: bool = True,
    max_diff_lines: int = 40,
    include_unmatched: bool = True,
    name_filter: str = "",
) -> dict[str, Any]:
    """Core implementation shared by ``triage_patch`` and ``export_markdown_report``."""
    conn = get_connection(results_path)
    cur = conn.cursor()
    cur.row_factory = sqlite3.Row
    config_info = dict(cur.execute("SELECT * FROM config LIMIT 1").fetchone() or {})

    db1_path, db2_path = get_underlying_db_paths(results_path)
    columns = dict(
        resolve_columns(get_table_columns(results_path, "results"), _RESULTS_COLUMN_MAP)
    )
    type_col = columns.get("type")
    ratio_col = columns.get("ratio")
    if not type_col or not ratio_col:
        raise ValueError("Results schema missing type or ratio column")

    counts = dict.fromkeys(MATCH_TYPES["all"], 0)
    for kind, count in conn.execute(
        f'SELECT "{type_col}", count(*) FROM results GROUP BY "{type_col}"'
    ):
        if kind in counts:
            counts[kind] = count

    where_clauses = [f'CAST("{ratio_col}" AS REAL) < 1.0']
    params: list[Any] = []
    if name_filter:
        name_clauses = []
        if columns.get("name"):
            name_clauses.append(f'"{columns["name"]}" LIKE ?')
            params.append(f"%{name_filter}%")
        if columns.get("name2"):
            name_clauses.append(f'"{columns["name2"]}" LIKE ?')
            params.append(f"%{name_filter}%")
        if name_clauses:
            where_clauses.append("(" + " OR ".join(name_clauses) + ")")

    where_sql = " AND ".join(where_clauses)
    changed_total = conn.execute(
        f"SELECT count(*) FROM results WHERE {where_sql}", tuple(params)
    ).fetchone()[0]

    fetch_limit = max(limit * 4, 200) if min_delta_instructions > 0 else limit
    rows = read_adaptive_table(
        results_path,
        _RESULTS_COLUMN_MAP,
        "results",
        extra_where=where_sql,
        params=tuple(params),
        limit=fetch_limit,
        offset=0,
        order_by=f'CAST("{ratio_col}" AS REAL) ASC, rowid ASC',
    )

    addrs1 = [r.get("address", "") for r in rows if r.get("address")]
    addrs2 = [r.get("address2", "") for r in rows if r.get("address2")]
    funcs1 = get_funcs_batch(db1_path, addrs1, addresses_are_hex=True) if db1_path else {}
    funcs2 = get_funcs_batch(db2_path, addrs2, addresses_are_hex=True) if db2_path else {}

    items: list[dict[str, Any]] = []
    for row in rows:
        addr1 = row.get("address", "") or ""
        addr2 = row.get("address2", "") or ""
        f1 = funcs1.get(addr1) if addr1 else None
        f2 = funcs2.get(addr2) if addr2 else None

        ins1 = (f1.get("instructions") or 0) if f1 else 0
        ins2 = (f2.get("instructions") or 0) if f2 else 0
        ins_delta = ins2 - ins1
        if min_delta_instructions > 0 and abs(ins_delta) < min_delta_instructions:
            continue

        cc1 = (f1.get("cyclomatic_complexity") or 0) if f1 else 0
        cc2 = (f2.get("cyclomatic_complexity") or 0) if f2 else 0
        nodes1 = (f1.get("nodes") or 0) if f1 else (row.get("nodes1") or 0)
        nodes2 = (f2.get("nodes") or 0) if f2 else (row.get("nodes2") or 0)
        edges1 = (f1.get("edges") or 0) if f1 else 0
        edges2 = (f2.get("edges") or 0) if f2 else 0

        name1 = (f1.get("name") if f1 else None) or row.get("name") or ""
        name2 = (f2.get("name") if f2 else None) or row.get("name2") or ""
        proto1 = (f1.get("prototype") or "") if f1 else ""
        proto2 = (f2.get("prototype") or "") if f2 else ""
        bh1 = (f1.get("bytes_hash") or "") if f1 else ""
        bh2 = (f2.get("bytes_hash") or "") if f2 else ""

        entry: dict[str, Any] = {
            "type": row.get("type") or "",
            "ratio": row.get("ratio"),
            "description": row.get("description") or "",
            "address_old": addr1,
            "address_new": addr2,
            "name_old": name1,
            "name_new": name2,
            "name_changed": bool(name1 and name2 and name1 != name2),
            "prototype_changed": bool((proto1 or proto2) and proto1 != proto2),
            "hash_changed": bool((bh1 or bh2) and bh1 != bh2),
            "instructions_old": ins1,
            "instructions_new": ins2,
            "instructions_delta": ins_delta,
            "complexity_old": cc1,
            "complexity_new": cc2,
            "complexity_delta": cc2 - cc1,
            "nodes_delta": nodes2 - nodes1,
            "edges_delta": edges2 - edges1,
        }

        if include_diff and max_diff_lines > 0 and (f1 or f2):
            p1 = (f1.get("pseudocode") or "") if f1 else ""
            p2 = (f2.get("pseudocode") or "") if f2 else ""
            a1 = (f1.get("assembly") or "") if f1 else ""
            a2 = (f2.get("assembly") or "") if f2 else ""
            if p1 or p2:
                entry["code_diff_kind"] = "pseudocode"
                entry["code_diff"] = build_code_diff(p1, p2, max_diff_lines)
            elif a1 or a2:
                entry["code_diff_kind"] = "assembly"
                entry["code_diff"] = build_code_diff(a1, a2, max_diff_lines)
            else:
                entry["code_diff_kind"] = "none"
                entry["code_diff"] = build_code_diff("", "", 0)

        items.append(entry)
        if len(items) >= limit:
            break

    unmatched_summary: dict[str, Any] | None = None
    if include_unmatched:
        unmatched_cols = get_table_columns(results_path, "unmatched")
        utype_col = (
            dict(resolve_columns(unmatched_cols, _UNMATCHED_COLUMN_MAP)).get("type")
            if unmatched_cols
            else None
        )
        u_counts = {"primary": 0, "secondary": 0}
        if utype_col:
            for kind, cnt in conn.execute(
                f'SELECT "{utype_col}", count(*) FROM unmatched GROUP BY "{utype_col}"'
            ):
                if kind in u_counts:
                    u_counts[kind] = cnt
        unmatched_rows = (
            read_adaptive_table(
                results_path,
                _UNMATCHED_COLUMN_MAP,
                "unmatched",
                limit=40,
                offset=0,
                order_by="rowid ASC",
            )
            if unmatched_cols
            else []
        )
        unmatched_summary = {
            "primary_count": u_counts["primary"],
            "secondary_count": u_counts["secondary"],
            "primary_examples": [
                {"address": r.get("address", ""), "name": r.get("name", "")}
                for r in unmatched_rows
                if r.get("type") == "primary"
            ][:20],
            "secondary_examples": [
                {"address": r.get("address", ""), "name": r.get("name", "")}
                for r in unmatched_rows
                if r.get("type") == "secondary"
            ][:20],
            "note": "Unmatched functions are not proven additions or deletions without manual verification.",
        }

    return {
        "config": config_info,
        "binaries": {
            "primary": {"path": db1_path, **_read_program_summary(db1_path)},
            "secondary": {"path": db2_path, **_read_program_summary(db2_path)},
        },
        "counts": counts,
        "changed_total": changed_total,
        "returned": len(items),
        "items": items,
        "unmatched": unmatched_summary,
        "note": (
            "Sorted by lowest Diaphora ratio first. Deltas reflect observed function "
            "measurements from exported SQLite databases."
        ),
    }


def triage_patch(
    results_path: str,
    limit: int = 25,
    min_delta_instructions: int = 0,
    include_diff: bool = True,
    max_diff_lines: int = 40,
    include_unmatched: bool = True,
    name_filter: str = "",
) -> str:
    """Return a single-call triage view of changed functions with deltas and diffs."""
    if not os.path.isfile(results_path):
        return err_json(f"Results file not found: {results_path}")
    if (err := check_results_db(results_path)):
        return err_json(err)

    for label, val, lo, hi in (
        ("limit", limit, 1, 500),
        ("max_diff_lines", max_diff_lines, 0, 500),
        ("min_delta_instructions", min_delta_instructions, 0, 1_000_000),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
            return err_json(f"{label} must be an integer between {lo} and {hi}")

    try:
        data = _collect_triage_data(
            results_path,
            limit=limit,
            min_delta_instructions=min_delta_instructions,
            include_diff=include_diff,
            max_diff_lines=max_diff_lines,
            include_unmatched=include_unmatched,
            name_filter=name_filter,
        )
        return dumps(data)
    except Exception as exc:
        return err_json(f"Failed to triage patch: {exc}")


def export_markdown_report(
    results_path: str,
    output_path: str = "",
    top_n: int = 25,
    include_diffs: bool = True,
    max_diff_lines: int = 30,
) -> str:
    """Generate a Markdown patch-diff report (inline or written safely to *output_path*)."""
    if not os.path.isfile(results_path):
        return err_json(f"Results file not found: {results_path}")
    if (err := check_results_db(results_path)):
        return err_json(err)

    for label, val, lo, hi in (
        ("top_n", top_n, 1, 200),
        ("max_diff_lines", max_diff_lines, 0, 500),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
            return err_json(f"{label} must be an integer between {lo} and {hi}")

    if output_path:
        path_err = _validate_export_output_path(results_path, output_path)
        if path_err:
            return err_json(path_err)

    try:
        data = _collect_triage_data(
            results_path,
            limit=top_n,
            include_diff=include_diffs,
            max_diff_lines=max_diff_lines,
            include_unmatched=True,
        )
    except Exception as exc:
        return err_json(f"Failed to build report: {exc}")

    primary = data["binaries"]["primary"]
    secondary = data["binaries"]["secondary"]
    counts = data["counts"]
    unmatched = data["unmatched"] or {"primary_count": 0, "secondary_count": 0}
    items = data["items"]

    lines: list[str] = [
        "# Diaphora Patch Diff Report",
        "",
        f"- **Results file:** `{os.path.basename(results_path)}`",
        f"- **Primary (old):** `{primary.get('path') or 'unknown'}`"
        + (f" (MD5: `{primary['md5sum']}`)" if primary.get("md5sum") else ""),
        f"- **Secondary (new):** `{secondary.get('path') or 'unknown'}`"
        + (f" (MD5: `{secondary['md5sum']}`)" if secondary.get("md5sum") else ""),
        "",
        "## Match Summary",
        "",
        "| Category | Count |",
        "| --- | ---: |",
        f"| Best | {counts.get('best', 0)} |",
        f"| Partial | {counts.get('partial', 0)} |",
        f"| Unreliable | {counts.get('unreliable', 0)} |",
        f"| Multimatch | {counts.get('multimatch', 0)} |",
        f"| Changed (`ratio < 1.0`) | {data['changed_total']} |",
        f"| Unmatched (primary) | {unmatched.get('primary_count', 0)} |",
        f"| Unmatched (secondary) | {unmatched.get('secondary_count', 0)} |",
        "",
        f"## Top Changed Functions (showing {len(items)})",
        "",
    ]

    if not items:
        lines.append("_No changed matches (`ratio < 1.0`) found._")
    else:
        lines.extend([
            "| # | Ratio | Type | Diaphora Heuristic | Old Function | New Function | Insns Δ | CC Δ |",
            "| ---: | ---: | --- | --- | --- | --- | ---: | ---: |",
        ])
        for idx, item in enumerate(items, 1):
            ratio_str = f"{float(item['ratio']):.3f}" if item["ratio"] is not None else "n/a"
            heuristic = item.get("description") or "—"
            old_label = f"`{item['name_old']}` (`0x{item['address_old']}`)"
            new_label = f"`{item['name_new']}` (`0x{item['address_new']}`)"
            lines.append(
                f"| {idx} | {ratio_str} | {item['type']} | {heuristic} | {old_label} | {new_label} "
                f"| {item['instructions_delta']:+d} | {item['complexity_delta']:+d} |"
            )

        if include_diffs:
            diff_sections: list[str] = []
            for item in items:
                cd = item.get("code_diff") or {}
                diff_lines = cd.get("lines") or []
                if not diff_lines:
                    continue
                kind = item.get("code_diff_kind", "code")
                diff_sections.append(
                    f"### `{item['name_old']}` (`0x{item['address_old']}` → `0x{item['address_new']}`, {kind})"
                )
                diff_sections.append("")
                diff_sections.append("```diff")
                diff_sections.extend(diff_lines)
                if cd.get("truncated"):
                    diff_sections.append("... (truncated)")
                diff_sections.append("```")
                diff_sections.append("")
            if diff_sections:
                lines.extend(["", "## Function Diffs", ""] + diff_sections)

    markdown = "\n".join(lines).rstrip() + "\n"

    if output_path:
        target = Path(output_path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "x", encoding="utf-8") as f:
                f.write(markdown)
        except FileExistsError:
            return err_json(f"Refusing to overwrite existing output path: {output_path}")
        except OSError as exc:
            return err_json(f"Failed to write Markdown report: {exc}")
        return dumps({
            "ok": True,
            "output_path": os.path.abspath(str(target)),
            "bytes_written": len(markdown.encode("utf-8")),
            "functions_included": len(items),
        })

    return dumps({
        "ok": True,
        "functions_included": len(items),
        "markdown": markdown,
    })
