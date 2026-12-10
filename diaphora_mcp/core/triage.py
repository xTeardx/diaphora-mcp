"""
Diaphora MCP — LLM-first patch triage, single-call deep inspection, and batch comparison.

Designed to minimize agent round-trips and context-window token usage:
- ``triage_patch``: paginated, multi-sort, token-budgeted overview of changed functions
- ``inspect_changed_function``: one-call deep dive from ``results_path`` alone
- ``compare_functions_batch``: batched comparison of up to 25 functions in one call
"""

import difflib
import json
import os
import sqlite3
from typing import Any

from ..models import MATCH_TYPES
from ..utils.connection import get_connection
from ..utils.format import dumps, err_json
from ..utils.sqlite import (
    _RESULTS_COLUMN_MAP,
    _UNMATCHED_COLUMN_MAP,
    _detect_decimal,
    check_db,
    check_results_db,
    get_callgraph,
    get_funcs_batch,
    get_table_columns,
    get_underlying_db_paths,
    read_adaptive_table,
    resolve_columns,
    resolve_func_names,
)
from .mapping import FunctionMapping, canonical_address, compare_neighbors, resolve_pair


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


def _compact_func(row: dict[str, Any], include_full_code: bool) -> dict[str, Any]:
    return {
        "name": row.get("name", ""),
        "address": row.get("address", ""),
        "prototype": row.get("prototype", ""),
        "instructions": row.get("instructions") or 0,
        "cyclomatic_complexity": row.get("cyclomatic_complexity") or 0,
        "nodes": row.get("nodes") or 0,
        "edges": row.get("edges") or 0,
        "bytes_hash": row.get("bytes_hash") or "",
        "pseudocode": (row.get("pseudocode") or "") if include_full_code else "",
        "assembly": (row.get("assembly") or "") if include_full_code else "",
        "code_omitted": not include_full_code,
    }


def _compute_deltas(f1: dict[str, Any] | None, f2: dict[str, Any] | None, row: dict[str, Any] | None = None) -> dict[str, Any]:
    ins1 = (f1.get("instructions") or 0) if f1 else 0
    ins2 = (f2.get("instructions") or 0) if f2 else 0
    cc1 = (f1.get("cyclomatic_complexity") or 0) if f1 else 0
    cc2 = (f2.get("cyclomatic_complexity") or 0) if f2 else 0
    nodes1 = (f1.get("nodes") or 0) if f1 else ((row.get("nodes1") or 0) if row else 0)
    nodes2 = (f2.get("nodes") or 0) if f2 else ((row.get("nodes2") or 0) if row else 0)
    edges1 = (f1.get("edges") or 0) if f1 else 0
    edges2 = (f2.get("edges") or 0) if f2 else 0
    loops1 = (f1.get("loops") or 0) if f1 else 0
    loops2 = (f2.get("loops") or 0) if f2 else 0

    name1 = (f1.get("name") if f1 else None) or (row.get("name") if row else "") or ""
    name2 = (f2.get("name") if f2 else None) or (row.get("name2") if row else "") or ""
    proto1 = (f1.get("prototype") or "") if f1 else ""
    proto2 = (f2.get("prototype") or "") if f2 else ""
    bh1 = (f1.get("bytes_hash") or "") if f1 else ""
    bh2 = (f2.get("bytes_hash") or "") if f2 else ""

    return {
        "instructions_old": ins1,
        "instructions_new": ins2,
        "instructions_delta": ins2 - ins1,
        "complexity_old": cc1,
        "complexity_new": cc2,
        "complexity_delta": cc2 - cc1,
        "nodes_delta": nodes2 - nodes1,
        "edges_delta": edges2 - edges1,
        "loops_delta": loops2 - loops1,
        "name_changed": bool(name1 and name2 and name1 != name2),
        "prototype_changed": bool((proto1 or proto2) and proto1 != proto2),
        "hash_changed": bool((bh1 or bh2) and bh1 != bh2),
    }


def _select_code_diff(
    f1: dict[str, Any] | None,
    f2: dict[str, Any] | None,
    max_diff_lines: int,
) -> tuple[str, dict[str, Any]]:
    p1 = (f1.get("pseudocode") or "") if f1 else ""
    p2 = (f2.get("pseudocode") or "") if f2 else ""
    a1 = (f1.get("assembly") or "") if f1 else ""
    a2 = (f2.get("assembly") or "") if f2 else ""
    if p1 or p2:
        return "pseudocode", build_code_diff(p1, p2, max_diff_lines)
    if a1 or a2:
        return "assembly", build_code_diff(a1, a2, max_diff_lines)
    return "none", build_code_diff("", "", 0)


def _format_callgraph_delta(
    db1_path: str,
    db2_path: str,
    addr1: str,
    addr2: str,
    mapping: FunctionMapping | None,
) -> dict[str, Any]:
    cg1 = get_callgraph(db1_path, addr1)
    cg2 = get_callgraph(db2_path, addr2)
    callers = compare_neighbors(db1_path, db2_path, cg1["callers"], cg2["callers"], mapping)
    callees = compare_neighbors(db1_path, db2_path, cg1["callees"], cg2["callees"], mapping)

    def _named(addrs: list[str], db_path: str) -> list[dict[str, str]]:
        if not addrs:
            return []
        names = resolve_func_names(db_path, ["0x" + a for a in addrs])
        return [{"address": a, "name": names.get(a, names.get("0x" + a, "?"))} for a in addrs]

    def _section(delta: dict[str, Any], kind: str) -> dict[str, Any]:
        return {
            "total_old": len(cg1[kind]),
            "total_new": len(cg2[kind]),
            "added": _named(delta["added"], db2_path),
            "removed": _named(delta["removed"], db1_path),
            "unchanged": delta["unchanged"],
            "unknown_old": _named(delta["unknown_old"], db1_path),
            "unknown_new": _named(delta["unknown_new"], db2_path),
        }

    return {
        "callers": _section(callers, "callers"),
        "callees": _section(callees, "callees"),
    }


def _collect_triage_data(
    results_path: str,
    *,
    limit: int = 25,
    offset: int = 0,
    match_type: str = "all",
    sort_by: str = "ratio",
    min_delta_instructions: int = 0,
    include_diff: bool = True,
    max_diff_lines: int = 40,
    max_chars: int = 24000,
    include_unmatched: bool = True,
    name_filter: str = "",
) -> dict[str, Any]:
    """Core implementation for token-budgeted, paginated ``triage_patch``."""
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
    if match_type != "all":
        mtypes = MATCH_TYPES[match_type]
        where_clauses.append(f'"{type_col}" IN ({",".join("?" for _ in mtypes)})')
        params.extend(mtypes)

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

    sql_paginated = sort_by == "ratio" and min_delta_instructions == 0
    if sql_paginated:
        rows = read_adaptive_table(
            results_path,
            _RESULTS_COLUMN_MAP,
            "results",
            extra_where=where_sql,
            params=tuple(params),
            limit=limit,
            offset=offset,
            order_by=f'CAST("{ratio_col}" AS REAL) ASC, rowid ASC',
        )
    else:
        candidate_cap = min(max((offset + limit) * 4, 400), 2000)
        rows = read_adaptive_table(
            results_path,
            _RESULTS_COLUMN_MAP,
            "results",
            extra_where=where_sql,
            params=tuple(params),
            limit=candidate_cap,
            offset=0,
            order_by=f'CAST("{ratio_col}" AS REAL) ASC, rowid ASC',
        )

    addrs1 = [r.get("address", "") for r in rows if r.get("address")]
    addrs2 = [r.get("address2", "") for r in rows if r.get("address2")]
    funcs1 = get_funcs_batch(db1_path, addrs1, addresses_are_hex=True) if db1_path else {}
    funcs2 = get_funcs_batch(db2_path, addrs2, addresses_are_hex=True) if db2_path else {}

    candidates: list[tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]] = []
    for row in rows:
        addr1 = row.get("address", "") or ""
        addr2 = row.get("address2", "") or ""
        f1 = funcs1.get(addr1) if addr1 else None
        f2 = funcs2.get(addr2) if addr2 else None
        deltas = _compute_deltas(f1, f2, row)
        if min_delta_instructions > 0 and abs(deltas["instructions_delta"]) < min_delta_instructions:
            continue

        name1 = (f1.get("name") if f1 else None) or row.get("name") or ""
        name2 = (f2.get("name") if f2 else None) or row.get("name2") or ""
        entry: dict[str, Any] = {
            "type": row.get("type") or "",
            "ratio": row.get("ratio"),
            "description": row.get("description") or "",
            "address_old": addr1,
            "address_new": addr2,
            "name_old": name1,
            "name_new": name2,
            **deltas,
        }
        candidates.append((entry, f1, f2))

    if not sql_paginated:
        if sort_by == "delta_instructions":
            candidates.sort(
                key=lambda item: (-abs(item[0]["instructions_delta"]), float(item[0]["ratio"] or 0.0))
            )
        elif sort_by == "delta_complexity":
            candidates.sort(
                key=lambda item: (-abs(item[0]["complexity_delta"]), float(item[0]["ratio"] or 0.0))
            )
        effective_total = len(candidates)
        page = candidates[offset : offset + limit]
        next_offset = offset + len(page) if offset + len(page) < effective_total else None
    else:
        effective_total = changed_total
        page = candidates
        next_offset = offset + len(page) if offset + len(page) < changed_total else None

    items: list[dict[str, Any]] = []
    used_chars = 1200  # reserve header/unmatched overhead
    for entry, f1, f2 in page:
        if include_diff and max_diff_lines > 0 and (f1 or f2):
            kind, diff_obj = _select_code_diff(f1, f2, max_diff_lines)
            diff_chars = len(json.dumps(diff_obj, separators=(",", ":")))
            if used_chars + diff_chars <= max_chars:
                entry["code_diff_kind"] = kind
                entry["code_diff"] = diff_obj
                used_chars += diff_chars
            else:
                entry["diff_omitted_budget"] = True
        used_chars += len(json.dumps(entry, separators=(",", ":"), default=str))
        items.append(entry)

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
        }

    return {
        "config": config_info,
        "binaries": {
            "primary": {"path": db1_path, **_read_program_summary(db1_path)},
            "secondary": {"path": db2_path, **_read_program_summary(db2_path)},
        },
        "counts": counts,
        "changed_total": effective_total,
        "offset": offset,
        "next_offset": next_offset,
        "sort_by": sort_by,
        "returned": len(items),
        "items": items,
        "unmatched": unmatched_summary,
    }


def triage_patch(
    results_path: str,
    limit: int = 25,
    offset: int = 0,
    match_type: str = "all",
    sort_by: str = "ratio",
    min_delta_instructions: int = 0,
    include_diff: bool = True,
    max_diff_lines: int = 40,
    max_chars: int = 24000,
    include_unmatched: bool = True,
    name_filter: str = "",
) -> str:
    """Return a paginated, token-budgeted triage view of changed functions."""
    if not os.path.isfile(results_path):
        return err_json(f"Results file not found: {results_path}")
    if (err := check_results_db(results_path)):
        return err_json(err)

    for label, val, lo, hi in (
        ("limit", limit, 1, 500),
        ("offset", offset, 0, 1_000_000),
        ("max_diff_lines", max_diff_lines, 0, 500),
        ("min_delta_instructions", min_delta_instructions, 0, 1_000_000),
        ("max_chars", max_chars, 1000, 200_000),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
            return err_json(f"{label} must be an integer between {lo} and {hi}")

    if match_type not in MATCH_TYPES:
        return err_json(f"Unsupported match_type {match_type!r}; use one of: {', '.join(MATCH_TYPES)}")
    if sort_by not in ("ratio", "delta_instructions", "delta_complexity"):
        return err_json("Unsupported sort_by; use 'ratio', 'delta_instructions', or 'delta_complexity'")

    try:
        data = _collect_triage_data(
            results_path,
            limit=limit,
            offset=offset,
            match_type=match_type,
            sort_by=sort_by,
            min_delta_instructions=min_delta_instructions,
            include_diff=include_diff,
            max_diff_lines=max_diff_lines,
            max_chars=max_chars,
            include_unmatched=include_unmatched,
            name_filter=name_filter,
        )
        return dumps(data)
    except Exception as exc:
        return err_json(f"Failed to triage patch: {exc}")


def inspect_changed_function(
    results_path: str,
    address: str = "",
    name: str = "",
    max_diff_lines: int = 80,
    include_full_code: bool = False,
    include_callgraph: bool = True,
) -> str:
    """One-call deep inspection of a function using only *results_path* + *address*/*name*."""
    if not os.path.isfile(results_path):
        return err_json(f"Results file not found: {results_path}")
    if (err := check_results_db(results_path)):
        return err_json(err)
    if not address and not name:
        return err_json("Provide either address or name")
    if isinstance(max_diff_lines, bool) or not isinstance(max_diff_lines, int) or not (0 <= max_diff_lines <= 1000):
        return err_json("max_diff_lines must be an integer between 0 and 1000")

    db1_path, db2_path = get_underlying_db_paths(results_path)
    if not db1_path or not db2_path:
        return err_json("Results config does not specify underlying primary/secondary export databases")
    for label, path in (("db1", db1_path), ("db2", db2_path)):
        if (err := check_db(path)):
            return err_json(f"{label}: {err}")

    try:
        f1, f2, identity, mapping = resolve_pair(
            db1_path, db2_path, address=address, name=name, match_results_path=results_path
        )
    except ValueError as exc:
        return err_json(str(exc))

    if not f1:
        return err_json("Primary function selector is missing or ambiguous")
    if not f2:
        return dumps({
            "status": "unresolved",
            "identity": identity,
            "old": _compact_func(f1, include_full_code),
            "new": None,
        })

    c1 = {c.strip() for c in (f1.get("constants") or "").split(",") if c.strip()}
    c2 = {c.strip() for c in (f2.get("constants") or "").split(",") if c.strip()}

    p1, p2 = f1.get("pseudocode") or "", f2.get("pseudocode") or ""
    a1, a2 = f1.get("assembly") or "", f2.get("assembly") or ""
    primary_kind = "pseudocode" if (p1 or p2) else ("assembly" if (a1 or a2) else "none")

    payload: dict[str, Any] = {
        "status": "matched",
        "identity": identity,
        "old": _compact_func(f1, include_full_code),
        "new": _compact_func(f2, include_full_code),
        "deltas": _compute_deltas(f1, f2),
        "constants_delta": {
            "added": sorted(c2 - c1)[:20],
            "removed": sorted(c1 - c2)[:20],
        },
        "diff": {
            "primary_kind": primary_kind,
            "pseudocode": build_code_diff(p1, p2, max_diff_lines) if (p1 or p2) else None,
            "assembly": build_code_diff(a1, a2, max_diff_lines) if (a1 or a2) else None,
        },
        "db1": db1_path,
        "db2": db2_path,
    }
    if include_callgraph:
        payload["callgraph"] = _format_callgraph_delta(
            db1_path, db2_path, f1["address"], f2["address"], mapping
        )
    return dumps(payload)


def compare_functions_batch(
    db1_path: str,
    db2_path: str,
    addresses: list[str],
    match_results_path: str = "",
    max_diff_lines: int = 50,
    max_chars: int = 32000,
    include_full_code: bool = False,
    include_callgraph: bool = False,
) -> str:
    """Compare up to 25 functions in a single batched call."""
    for label, path in (("db1", db1_path), ("db2", db2_path)):
        if (err := check_db(path)):
            return err_json(f"{label}: {err}")

    if not isinstance(addresses, list) or not addresses or len(addresses) > 25:
        return err_json("addresses must be a non-empty list of at most 25 address strings")
    if any(not isinstance(a, str) or not a.strip() for a in addresses):
        return err_json("Each address in addresses must be a non-empty string")
    for label, val, lo, hi in (
        ("max_diff_lines", max_diff_lines, 0, 500),
        ("max_chars", max_chars, 1000, 200_000),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
            return err_json(f"{label} must be an integer between {lo} and {hi}")

    mapping: FunctionMapping | None = None
    if match_results_path:
        try:
            mapping = FunctionMapping.from_results(match_results_path)
        except (OSError, ValueError, sqlite3.Error):
            return err_json("Cannot load a valid Diaphora identity mapping")

    old_dec = _detect_decimal(get_connection(db1_path))
    old_batch = get_funcs_batch(db1_path, addresses)

    resolved_targets: dict[str, tuple[str | None, dict[str, Any]]] = {}
    new_addrs_to_load: list[str] = []
    for query in addresses:
        f1 = old_batch.get(query)
        if not f1:
            continue
        if mapping is not None:
            match = mapping.by_old(f1["address"], decimal_database=old_dec)
            if match:
                resolved_targets[query] = (
                    match.new_address,
                    {
                        "method": "diaphora_mapping",
                        "match_type": match.match_type,
                        "ratio": match.ratio,
                        "description": match.description,
                    },
                )
                new_addrs_to_load.append(match.new_address)
            else:
                resolved_targets[query] = (None, {"method": "unmatched_or_ambiguous_results"})
        else:
            _, f2_resolved, ident, _ = resolve_pair(db1_path, db2_path, address=query)
            if f2_resolved:
                new_hex = canonical_address(f2_resolved["address"], decimal_database=_detect_decimal(get_connection(db2_path)))
                resolved_targets[query] = (new_hex, ident)
                new_addrs_to_load.append(new_hex)
            else:
                resolved_targets[query] = (None, ident)

    new_batch = (
        get_funcs_batch(db2_path, new_addrs_to_load, addresses_are_hex=True)
        if new_addrs_to_load
        else {}
    )

    items: list[dict[str, Any]] = []
    matched_count = 0
    unresolved_count = 0
    missing_count = 0
    used_chars = 500

    for query in addresses:
        f1 = old_batch.get(query)
        if not f1:
            missing_count += 1
            items.append({"query": query, "status": "missing_primary"})
            continue

        new_hex, ident = resolved_targets[query]
        f2 = new_batch.get(new_hex) if new_hex else None
        if not f2:
            unresolved_count += 1
            items.append({
                "query": query,
                "status": "unresolved",
                "identity": ident,
                "old": _compact_func(f1, include_full_code),
            })
            continue

        matched_count += 1
        item: dict[str, Any] = {
            "query": query,
            "status": "matched",
            "identity": ident,
            "old": _compact_func(f1, include_full_code),
            "new": _compact_func(f2, include_full_code),
            "deltas": _compute_deltas(f1, f2),
        }
        if max_diff_lines > 0:
            kind, diff_obj = _select_code_diff(f1, f2, max_diff_lines)
            diff_chars = len(json.dumps(diff_obj, separators=(",", ":")))
            if used_chars + diff_chars <= max_chars:
                item["code_diff_kind"] = kind
                item["diff"] = diff_obj
                used_chars += diff_chars
            else:
                item["diff_omitted_budget"] = True
        if include_callgraph:
            item["callgraph"] = _format_callgraph_delta(
                db1_path, db2_path, f1["address"], f2["address"], mapping
            )
        used_chars += len(json.dumps(item, separators=(",", ":"), default=str))
        items.append(item)

    return dumps({
        "requested": len(addresses),
        "matched": matched_count,
        "unresolved": unresolved_count,
        "missing_primary": missing_count,
        "items": items,
    })
