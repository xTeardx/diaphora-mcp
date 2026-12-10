"""
Diaphora MCP — SQLite database helpers.

Shared low-level functions for reading Diaphora-exported databases and
.diaphora diff results files.
"""

import os
import sqlite3
import subprocess
import time

from .connection import close_connection, get_connection


# ---------------------------------------------------------------------------
# Schema-adaptive column resolution for .diaphora diff results
# ---------------------------------------------------------------------------

# Official Diaphora 3.4.1 db_support/schema.py; strict diff readiness.
# Export-only program_data, userdata and export_time are intentionally optional.
DIFF_REQUIRED_COLUMNS = {
    "functions": tuple((
        "id name address nodes edges indegree outdegree size instructions mnemonics "
        "names prototype cyclomatic_complexity primes_value comment mangled_function "
        "bytes_hash pseudocode pseudocode_lines pseudocode_hash1 pseudocode_primes "
        "function_flags assembly prototype2 pseudocode_hash2 pseudocode_hash3 "
        "strongly_connected loops rva tarjan_topological_sort strongly_connected_spp "
        "clean_assembly clean_pseudo mnemonics_spp switches function_hash bytes_sum "
        "md_index constants constants_count segment_rva assembly_addrs kgh_hash "
        "source_file microcode clean_microcode microcode_spp"
    ).split()),
    "program": tuple((
        "id callgraph_primes callgraph_all_primes processor md5sum"
    ).split()),
    "version": tuple((
        "value"
    ).split()),
    "instructions": tuple((
        "id func_id address disasm mnemonic comment1 comment2 operand_names name type "
        "pseudocomment pseudoitp asm_type"
    ).split()),
    "basic_blocks": tuple((
        "id num address asm_type"
    ).split()),
    "bb_relations": tuple((
        "id parent_id child_id"
    ).split()),
    "bb_instructions": tuple((
        "id basic_block_id instruction_id"
    ).split()),
    "function_bblocks": tuple((
        "id function_id basic_block_id asm_type"
    ).split()),
    "callgraph": tuple((
        "id func_id address type"
    ).split()),
    "constants": tuple((
        "id func_id constant"
    ).split()),
    "compilation_units": tuple((
        "id name functions primes_value pseudocode_primes start_ea end_ea"
    ).split()),
    "compilation_unit_functions": tuple((
        "id cu_id func_id"
    ).split()),
}

# Known column name variants across Diaphora versions
_RESULTS_COLUMN_MAP = {
    # (standard_name, [variants...])
    "address": ["address", "addr1", "address1"],
    "name": ["name", "name1", "func_name"],
    "address2": ["address2", "addr2", "target_address", "address_2"],
    "name2": ["name2", "target_name", "name_2", "func_name_2"],
    "ratio": ["ratio", "similarity", "match_ratio", "confidence"],
    "type": ["type", "match_type", "result_type"],
    "nodes1": ["nodes1", "nodes_old", "nodes_primary"],
    "nodes2": ["nodes2", "nodes_new", "nodes_secondary"],
    "description": ["description", "desc", "notes"],
}

_UNMATCHED_COLUMN_MAP = {
    "address": ["address", "addr"],
    "name": ["name"],
    "address2": ["address2", "addr2", "target_address"],
    "name2": ["name2", "target_name"],
    "type": ["type", "match_type", "result_type"],
    "address_new": ["address_new", "addr_new"],
}


def get_table_columns(db_path: str, table: str) -> set:
    """Return the set of column names for *table* in the given database."""
    try:
        conn = get_connection(db_path)
        cur = conn.execute(f"PRAGMA table_info({table})")
        return {row[1].lower() for row in cur.fetchall()}
    except Exception:
        return set()


def resolve_columns(available: set, column_map: dict) -> list:
    """Return the best column names available, in standard order.

    *available* is a set of lowercase actual column names from the DB.
    *column_map* maps standard names to their known variant lists.
    Returns a list of (standard_name, actual_column_name) tuples.
    """
    resolved = []
    for standard, variants in column_map.items():
        for variant in variants:
            if variant.lower() in available:
                resolved.append((standard, variant))
                break
        else:
            resolved.append((standard, None))
    return resolved


def safe_results_query(
    db_path: str,
    column_map: dict,
    table: str = "results",
    extra_where: str = "",
) -> tuple:
    """Build a safe SELECT query for a .diaphora results table.

    Returns (sql, resolved_columns) where *resolved_columns* is a list of
    (standard_name, actual_name) tuples.  Callers iterate over *resolved_columns*
    to populate dicts with standardised keys.
    """
    available = get_table_columns(db_path, table)
    resolved = resolve_columns(available, column_map)
    actual_names = [name for _, name in resolved if name is not None]

    if not actual_names:
        # Fallback: SELECT * and let the caller handle missing columns
        sql = f"SELECT * FROM {table}"
        return sql, resolved

    select_clause = ", ".join(actual_names)
    sql = f"SELECT {select_clause} FROM {table}"
    if extra_where:
        sql += f" WHERE {extra_where}"
    return sql, resolved


def row_to_standard_dict(row: dict, resolved: list) -> dict:
    """Convert a row dict (actual column names) to standardised keys."""
    result = {}
    for standard, actual in resolved:
        if actual and actual in row:
            result[standard] = row[actual]
        else:
            result[standard] = None
    return result


def read_adaptive_table(
    db_path: str,
    column_map: dict,
    table: str = "results",
    extra_where: str = "",
    params: tuple = (),
    row_factory=None,
    limit: int | None = None,
    offset: int = 0,
    order_by: str = "",
) -> list:
    """Read rows from *table* in *db_path* using schema-adaptive queries.

    Returns a list of dicts with standardised keys (from *column_map*).
    Numeric-typed standard names (``ratio``) are coerced to float.
    """
    import sqlite3
    conn = get_connection(db_path)
    cur = conn.cursor()
    if row_factory:
        cur.row_factory = row_factory

    sql, resolved = safe_results_query(db_path, column_map, table, extra_where)
    if order_by:
        sql += f" ORDER BY {order_by}"
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params = tuple(params) + (limit, offset)
    # Never drop predicates or pagination on error.
    cur.execute(sql, params)

    rows = []
    for raw in cur.fetchall():
        d = dict(raw) if isinstance(raw, sqlite3.Row) else dict(zip([d[0] for d in cur.description], raw))

        # Coerce known numeric columns to float
        if "ratio" in d and d["ratio"] is not None:
            try:
                d["ratio"] = float(d["ratio"])
            except (ValueError, TypeError):
                pass

        standard = row_to_standard_dict(d, resolved)
        if standard.get("ratio") is not None:
            try:
                standard["ratio"] = float(standard["ratio"])
            except (ValueError, TypeError):
                pass
        rows.append(standard)
    return rows


# ---------------------------------------------------------------------------


def norm_addr(addr: str, use_decimal: bool = False) -> str:
    """Normalize a hex or decimal address to a lowercase hex string (no 0x prefix)."""
    s = addr.strip().lower()
    if use_decimal and s.isdigit():
        return hex(int(s)).removeprefix("0x")
    return s.removeprefix("0x")


def _detect_decimal(conn) -> bool:
    # Official exports store address values in decimal, including small RVAs.
    try:
        if conn.execute(
            "SELECT value FROM version WHERE value IS NOT NULL AND value != '' LIMIT 1"
        ).fetchone() is not None:
            return True
    except sqlite3.Error:
        pass
    try:
        cur = conn.cursor()
        cur.execute("SELECT address FROM functions LIMIT 1")
        row = cur.fetchone()
        if row and row[0]:
            s = row[0]
            if s.isdigit() and int(s) > 1000000:
                return True
    except Exception:
        pass
    return False


def get_query_addresses(conn_or_use_decimal, address: str) -> list[str]:
    """Get candidate address strings to query in the database.

    If the database uses decimal representation, this will return both the
    decimal string and the normalized hex string to ensure matches regardless of
    whether the input is hex or decimal, avoiding incorrect conversions.
    """
    if isinstance(conn_or_use_decimal, bool):
        use_decimal = conn_or_use_decimal
    else:
        use_decimal = _detect_decimal(conn_or_use_decimal)

    cleaned = address.strip().lower()
    if cleaned.startswith("0x"):
        # An explicit radix is authoritative; decimal exports must not query
        # the raw hexadecimal digits as an alternative decimal address.
        try:
            numeric = int(cleaned[2:], 16)
        except ValueError:
            return []
        if numeric < 0:
            return []
        if use_decimal:
            return [str(numeric)]
        return list(dict.fromkeys([format(numeric, "x"), cleaned[2:]]))

    addr_hex = norm_addr(address, False)
    if not use_decimal:
        return [addr_hex]

    candidates = []
    # If the input was decimal, keep it as is
    addr_clean = address.strip().lower()
    if addr_clean.isdigit():
        candidates.append(addr_clean)

    # Also try to convert hex to decimal
    try:
        addr_dec = str(int(addr_hex, 16))
        if addr_dec not in candidates:
            candidates.append(addr_dec)
    except ValueError:
        pass

    if addr_hex not in candidates:
        candidates.append(addr_hex)

    return candidates



def force_delete_file(path: str, retries: int = 3) -> bool:
    """Safely delete a file on Windows, killing idat.exe if locked."""
    if not os.path.exists(path):
        return True
    from .connection import close_connection
    close_connection(path)
    for attempt in range(retries):
        try:
            os.remove(path)
            return True
        except OSError as e:
            # WinError 32: Sharing violation
            if getattr(e, "winerror", 0) == 32 or "busy" in str(e).lower():
                subprocess.run(
                    ["taskkill", "/f", "/im", "idat.exe"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(0.5)
            else:
                raise
    return not os.path.exists(path)



def check_db(path: str) -> str | None:
    """Return an error string if *path* is not a readable Diaphora SQLite file, else None."""
    if not os.path.isfile(path):
        return f"File not found: {path}"
    try:
        conn = get_connection(path)
        # Force checkpoint so WAL data is visible in the main file
        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        conn.execute("SELECT count(*) FROM functions")
    except Exception as exc:
        close_connection(path)
        return f"Not a valid Diaphora export database: {path}\n{exc}"
    return None


def check_db_for_diff(path: str) -> str | None:
    """Validate the supported official diff schema and finalized metadata.

    Diff requires callgraph_primes in the program table, which is only
    written at the very end of a successful headless export.  If the
    program table is empty, the export likely crashed during
    finalization (see problem #3 in Problems.md).
    """
    err = check_db(path)
    if err:
        return err

    try:
        conn = get_connection(path)
        cur = conn.cursor()
        tables = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        missing_tables = sorted(set(DIFF_REQUIRED_COLUMNS) - tables)
        if missing_tables:
            close_connection(path)
            return f"Unsupported diff schema: required tables missing: {', '.join(missing_tables)}"
        for table, required in DIFF_REQUIRED_COLUMNS.items():
            missing = sorted(set(required) - get_table_columns(path, table))
            if missing:
                close_connection(path)
                return f"Unsupported diff schema: {table} missing columns: {', '.join(missing)}"
        version = conn.execute(
            "SELECT value FROM version WHERE value IS NOT NULL AND value != '' LIMIT 1"
        ).fetchone()
        if version is None:
            close_connection(path)
            return "Database export incomplete: version metadata is empty"

        cur.execute("SELECT count(*) FROM functions")
        funcs = cur.fetchone()[0]
        if funcs == 0:
            close_connection(path)
            return f"Database has 0 functions (export incomplete or empty)"

        cur.execute("SELECT count(*) FROM program")
        prog_rows = cur.fetchone()[0]
        if prog_rows == 0:
            close_connection(path)
            return (
                f"Database export incomplete: program table is empty "
                f"(export likely crashed before finalization). "
                f"Found {funcs} functions but missing callgraph metadata."
            )

        cur.execute(
            "SELECT callgraph_primes FROM program "
            "WHERE callgraph_primes IS NOT NULL AND callgraph_primes != ''"
        )
        if cur.fetchone() is None:
            close_connection(path)
            return "Database export incomplete: callgraph_primes is empty in program table"

        return None
    except sqlite3.Error as exc:
        close_connection(path)
        return f"Unsupported diff schema: {exc}"


def check_results_db(path: str) -> str | None:
    """Проверить, что файл является diff-results SQLite-базой Diaphora."""
    if not os.path.isfile(path):
        return f"Results file not found: {path}"

    conn = None
    should_close_cached = False
    try:
        conn = sqlite3.connect(path, timeout=10)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        missing = [name for name in ("config", "results") if name not in tables]
        if missing:
            should_close_cached = True
            return (
                f"Not a valid Diaphora diff results database: {path}\n"
                f"missing required table(s): {', '.join(missing)}"
            )
        return None
    except sqlite3.DatabaseError as exc:
        should_close_cached = True
        return f"Not a valid Diaphora diff results database: {path}\n{exc}"
    finally:
        if conn is not None:
            conn.close()
        if should_close_cached:
            close_connection(path)


def get_funcs_batch(
    db_path: str, addresses: list[str], *, addresses_are_hex: bool = False,
) -> dict[str, dict]:
    """Load multiple functions by address in batched queries.

    Automatically splits into chunks of 500 addresses to avoid SQLite's
    SQLITE_MAX_VARIABLE_NUMBER limit (default ~999 on most builds).

    Args:
        db_path: Path to a Diaphora .sqlite database.
        addresses: List of address strings.
        addresses_are_hex: Results/unmatched addresses are always hexadecimal;
            convert them exactly to decimal for official exports, without
            ambiguous raw-decimal fallbacks. Returned keys preserve inputs.

    Returns:
        {original_input_address: func_dict, ...}
        Only addresses that exist in the database are returned.
    """
    if not addresses or not os.path.isfile(db_path):
        return {}

    try:
        conn = get_connection(db_path)
        use_decimal = _detect_decimal(conn)

        result: dict[str, dict] = {}
        # Preserve every input alias, even when multiple selectors name one row.
        keys = []
        for orig in dict.fromkeys(addresses):
            if addresses_are_hex:
                try:
                    numeric = int(orig.strip().lower().removeprefix("0x"), 16)
                except (AttributeError, TypeError, ValueError):
                    continue
                if numeric < 0:
                    continue
                candidates = [str(numeric)] if use_decimal else list(dict.fromkeys(
                    [format(numeric, "x"), norm_addr(orig, False)]
                ))
            else:
                candidates = get_query_addresses(use_decimal, orig)
            keys.extend((candidate, orig) for candidate in candidates)

        # Process in chunks of 500 to avoid parameter-count limits
        chunk_size = 500
        for i in range(0, len(keys), chunk_size):
            chunk = keys[i:i + chunk_size]
            db_keys = [k for k, _ in chunk]
            key_to_origs: dict[str, list[str]] = {}
            for key, orig in chunk:
                key_to_origs.setdefault(key, []).append(orig)
            placeholders = ",".join("?" for _ in db_keys)
            cur = conn.cursor()
            cur.row_factory = sqlite3.Row
            cur.execute(
                f"SELECT address, name, nodes, edges, cyclomatic_complexity, "
                f"instructions, pseudocode, assembly, prototype, bytes_hash "
                f"FROM functions WHERE address IN ({placeholders})",
                db_keys,
            )
            for row in cur.fetchall():
                fd = dict(row)
                addr = fd.get("address", "")
                for orig in key_to_origs.get(addr, ()):
                    result[orig] = fd
        return result
    except Exception:
        return {}


def get_func(db_path: str, address: str = "", name: str = "") -> dict | None:
    """Return the full function row from an export .sqlite database.

    Returns a dict, or None if not found / DB invalid.
    """
    err = check_db(db_path)
    if err:
        return None
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.row_factory = sqlite3.Row
    if address:
        addrs = get_query_addresses(conn, address)
        if not addrs:
            return None
        placeholders = ",".join("?" for _ in addrs)
        cur.execute(
            f"SELECT address, name, nodes, edges, instructions, "
            f"cyclomatic_complexity, pseudocode, assembly, prototype, "
            f"bytes_hash, constants, mnemonics, loops, strongly_connected, "
            f"names, pseudocode_hash1, pseudocode_hash2 "
            f"FROM functions WHERE address IN ({placeholders})",
            addrs,
        )
    elif name:
        cur.execute(
            "SELECT address, name, nodes, edges, instructions, "
            "cyclomatic_complexity, pseudocode, assembly, prototype, "
            "bytes_hash, constants, mnemonics, loops, strongly_connected, "
            "names, pseudocode_hash1, pseudocode_hash2 "
            "FROM functions WHERE name = ?", (name,)
        )
    else:
        return None
    row = cur.fetchone()
    return dict(row) if row else None


def get_underlying_db_paths(results_path: str) -> tuple:
    """Return (primary_db, secondary_db) paths from a .diaphora config table."""
    try:
        conn = get_connection(results_path)
        cur = conn.cursor()
        cur.execute("SELECT main_db, diff_db FROM config")
        row = cur.fetchone()
        return (row[0], row[1]) if row else ("", "")
    except Exception:
        return ("", "")



def get_callgraph(db_path: str, func_address: str) -> dict:
    """Get callers and callees for a function from the callgraph table.

    Returns {"callers": [addr, ...], "callees": [addr, ...]}.
    """
    err = check_db(db_path)
    if err:
        return {"callers": [], "callees": []}
    try:
        conn = get_connection(db_path)
        cur = conn.cursor()
        use_decimal = _detect_decimal(conn)

        addrs = get_query_addresses(conn, func_address)
        placeholders = ",".join("?" for _ in addrs)
        cur.execute(f"SELECT id FROM functions WHERE address IN ({placeholders})", addrs)
        row = cur.fetchone()
        if not row:
            return {"callers": [], "callees": []}
        fid = row[0]

        callers = []
        callees = []
        cur.execute(
            "SELECT address, type FROM callgraph WHERE func_id = ?", (fid,)
        )
        for addr_str, ctype in cur.fetchall():
            norm_addr_str = norm_addr(addr_str, use_decimal)
            if ctype == "caller":
                callers.append(norm_addr_str)
            else:
                callees.append(norm_addr_str)
        return {"callers": callers, "callees": callees}
    except Exception:
        close_connection(db_path)
        raise


def resolve_func_names(db_path: str, addresses: list[str]) -> dict:
    """Resolve a list of addresses to {addr: name} in batched queries."""
    if not addresses:
        return {}
    conn = get_connection(db_path)
    cur = conn.cursor()
    use_decimal = _detect_decimal(conn)
    db_keys: list[str] = []
    db_to_origs: dict[str, list[str]] = {}
    for orig in dict.fromkeys(addresses):
        for cand in get_query_addresses(use_decimal, orig):
            db_keys.append(cand)
            db_to_origs.setdefault(cand, []).append(orig)

    if not db_keys:
        return {}

    result = {}
    chunk_size = 500
    for i in range(0, len(db_keys), chunk_size):
        chunk = db_keys[i:i + chunk_size]
        placeholders = ",".join("?" for _ in chunk)
        cur.execute(
            f"SELECT address, name FROM functions WHERE address IN ({placeholders})",
            chunk,
        )
        for addr, name in cur.fetchall():
            origs = db_to_origs.get(addr)
            if origs:
                for orig in origs:
                    result[orig] = name
            else:
                result[addr] = name
    return result
