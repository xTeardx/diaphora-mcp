"""
Diaphora MCP — function-level analysis.

Search, compare, and explain individual functions across databases.
"""

import os
import sqlite3

from ..utils.sqlite import check_db, get_funcs_batch, get_query_addresses
from ..utils.connection import get_connection
from ..utils.format import dumps, err_json
from .mapping import resolve_pair
from .triage import build_code_diff


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
def search_export_db(
    db_path: str,
    name_pattern: str = "",
    min_instructions: int = 0,
    max_instructions: int = 0,
    min_complexity: int = 0,
    max_complexity: int = 0,
    limit: int = 100,
) -> str:
    """Query functions in an exported Diaphora .sqlite database."""
    err = check_db(db_path)
    if err:
        return err_json(err)

    conn = get_connection(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    conditions = []
    params = []

    if name_pattern:
        conditions.append("name LIKE ?")
        params.append(name_pattern)
    if min_instructions > 0:
        conditions.append("instructions >= ?")
        params.append(min_instructions)
    if max_instructions > 0:
        conditions.append("instructions <= ?")
        params.append(max_instructions)
    if min_complexity > 0:
        conditions.append("cyclomatic_complexity >= ?")
        params.append(min_complexity)
    if max_complexity > 0:
        conditions.append("cyclomatic_complexity <= ?")
        params.append(max_complexity)

    where = " AND ".join(conditions) if conditions else "1=1"

    cur.execute(f"SELECT count(*) FROM functions WHERE {where}", params)
    total = cur.fetchone()[0]

    cur.execute(
        f"""SELECT name, address, nodes, edges, instructions,
                   cyclomatic_complexity, prototype, bytes_hash
            FROM functions
            WHERE {where}
            ORDER BY instructions DESC
            LIMIT ?""",
        params + [limit],
    )
    functions = [dict(r) for r in cur.fetchall()]

    cur.execute("SELECT count(*) FROM functions")
    total_funcs = cur.fetchone()[0]

    cur.execute(
        "SELECT id, callgraph_primes, callgraph_all_primes, "
        "processor, md5sum "
        "FROM program"
    )
    program = [dict(r) for r in cur.fetchall()]

    return dumps(
        {
            "program": program,
            "total_functions_in_db": total_funcs,
            "matching_functions": total,
            "truncated": total > limit,
            "functions": functions,
        }
    )


def get_function_pseudocode(
    db_path: str,
    address: str = "",
    name: str = "",
) -> str:
    """Retrieve pseudocode + metadata for a function.

    When *address* contains commas it is treated as a comma-separated list
    of addresses and handled as a bulk query via get_funcs_batch.
    """
    err = check_db(db_path)
    if err:
        return err_json(err)

    # Bulk mode: comma-separated addresses
    if address and "," in address:
        addrs = [a.strip() for a in address.split(",") if a.strip()]
        batch = get_funcs_batch(db_path, addrs)
        if not batch:
            return err_json(f"No functions found for addresses: {address}")
        return dumps({"functions": batch, "count": len(batch)})

    conn = get_connection(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    if address:
        addrs = get_query_addresses(conn, address)
        placeholders = ",".join("?" for _ in addrs)
        cur.execute(
            f"""SELECT name, address, pseudocode, assembly, prototype,
                       instructions, cyclomatic_complexity
                FROM functions WHERE address IN ({placeholders})""",
            addrs,
        )
    elif name:
        cur.execute(
            """SELECT name, address, pseudocode, assembly, prototype,
                      instructions, cyclomatic_complexity
               FROM functions WHERE name = ?""",
            (name,),
        )
    else:
        return err_json("Provide either address or name")

    row = cur.fetchone()

    if not row:
        return err_json(f"Function not found (address={address}, name={name})")

    return dumps(dict(row))


def get_export_info(db_path: str) -> str:
    """Show metadata from a Diaphora export database."""
    err = check_db(db_path)
    if err:
        return err_json(err)

    conn = get_connection(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("SELECT count(*) FROM functions")
    func_count = cur.fetchone()[0]

    cur.execute(
        "SELECT id, callgraph_primes, callgraph_all_primes, "
        "processor, md5sum "
        "FROM program"
    )
    program = [dict(r) for r in cur.fetchall()]

    # SUM(instructions) is much faster than SELECT count(*) FROM instructions
    # on large databases (instructions can have 10M+ rows)
    cur.execute("SELECT COALESCE(SUM(instructions), 0) FROM functions")
    insn_count = cur.fetchone()[0]

    return dumps(
        {
            "database": os.path.basename(db_path),
            "size_bytes": os.path.getsize(db_path),
            "program": program,
            "function_count": func_count,
            "instruction_count": insn_count,
        }
    )


def compare_functions(
    db1_path: str,
    db2_path: str,
    address: str = "",
    name: str = "",
    address2: str = "",
    name2: str = "",
    match_results_path: str = "",
    include_diff: bool = True,
    max_diff_lines: int = 120,
    include_full_code: bool = True,
) -> str:
    """Retrieve a function's data from both databases for side-by-side comparison."""
    err1 = check_db(db1_path)
    if err1:
        return err_json(err1)
    err2 = check_db(db2_path)
    if err2:
        return err_json(err2)

    if not address and not name:
        return err_json("Provide either address or name")

    try:
        func1, func2, identity, _ = resolve_pair(db1_path, db2_path, address, name, address2, name2, match_results_path)
    except ValueError as exc:
        return err_json(str(exc))
    if not func1:
        return err_json("Primary function selector is missing or ambiguous")
    if not func2:
        return dumps({"warning": "Secondary identity is unresolved; no deletion is inferred", "identity": identity, "primary": func1, "secondary": None})

    def _short(row):
        return {
            "name": row.get("name", ""),
            "address": row.get("address", ""),
            "prototype": row.get("prototype", ""),
            "instructions": row.get("instructions", 0),
            "cyclomatic_complexity": row.get("cyclomatic_complexity", 0),
            "nodes": row.get("nodes", 0),
            "edges": row.get("edges", 0),
            "pseudocode": row.get("pseudocode", "") if include_full_code else "",
            "assembly": row.get("assembly", "") if include_full_code else "",
            "code_omitted": not include_full_code,
            "bytes_hash": row.get("bytes_hash", ""),
        }

    payload = {
        "identity": identity,
        "function_old": _short(func1),
        "function_new": _short(func2),
        "comparison": {
            "name_changed": func1.get("name") != func2.get("name"),
            "instructions_added": (func2.get("instructions") or 0)
            - (func1.get("instructions") or 0),
            "complexity_change": (func2.get("cyclomatic_complexity") or 0)
            - (func1.get("cyclomatic_complexity") or 0),
            "hash_changed": func1.get("bytes_hash") != func2.get("bytes_hash"),
        },
        "ida_pro_mcp": {
            "db1": db1_path,
            "db2": db2_path,
            "address_old": func1.get("address", ""),
            "address_new": func2.get("address", ""),
        },
    }

    if include_diff:
        p1 = func1.get("pseudocode", "") or ""
        p2 = func2.get("pseudocode", "") or ""
        a1 = func1.get("assembly", "") or ""
        a2 = func2.get("assembly", "") or ""
        limit = max(0, min(int(max_diff_lines), 1000))
        payload["diff"] = {
            "pseudocode": build_code_diff(p1, p2, limit) if (p1 or p2) else None,
            "assembly": build_code_diff(a1, a2, limit) if (a1 or a2) else None,
        }

    return dumps(payload)
