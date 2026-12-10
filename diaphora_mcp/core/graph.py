"""
Diaphora MCP — callgraph analysis.

Compares mapped callers and callees for a function across two exported databases.
"""

from ..utils.sqlite import check_db, get_callgraph, resolve_func_names
from ..utils.format import dumps, err_json
from .mapping import resolve_pair, compare_neighbors


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
def get_changed_callgraph(
    db1_path: str,
    db2_path: str,
    address: str = "",
    name: str = "",
    match_results_path: str = "",
    address2: str = "",
    name2: str = "",
) -> str:
    """Compare the callers and callees of a function across two databases."""
    err1 = check_db(db1_path)
    if err1:
        return err_json(err1)
    err2 = check_db(db2_path)
    if err2:
        return err_json(err2)

    if not address and not name:
        return err_json("Provide either address or name")

    try:
        func1, func2, identity, mapping = resolve_pair(db1_path, db2_path, address, name, address2, name2, match_results_path)
    except ValueError as exc:
        return err_json(str(exc))
    if not func1:
        return err_json("Primary function selector is missing or ambiguous")
    if not func2:
        return dumps({"change_type": "unknown", "identity": identity, "warning": "Secondary identity is unresolved; no edge changes are inferred"})
    address = func1["address"]
    address2 = func2["address"]
    name1, name2 = func1["name"], func2["name"]
    cg1 = get_callgraph(db1_path, address)
    cg2 = get_callgraph(db2_path, address2)
    callers = compare_neighbors(db1_path, db2_path, cg1["callers"], cg2["callers"], mapping)
    callees = compare_neighbors(db1_path, db2_path, cg1["callees"], cg2["callees"], mapping)

    def _format_list(addrs, db_path):
        names = resolve_func_names(db_path, ["0x" + a for a in addrs])
        return [{"address": a, "name": names.get(a, names.get("0x" + a, "?"))} for a in addrs]

    def _output(delta, kind):
        return {"total_old": len(cg1[kind]), "total_new": len(cg2[kind]),
                "added": _format_list(delta["added"], db2_path),
                "removed": _format_list(delta["removed"], db1_path),
                "unchanged": delta["unchanged"],
                "unknown_old": _format_list(delta["unknown_old"], db1_path),
                "unknown_new": _format_list(delta["unknown_new"], db2_path)}

    return dumps({
        "function_name_old": name1,
        "function_name_new": name2,
        "address": address,
        "address_old": func1.get("address", "") if func1 else "",
        "address_new": func2.get("address", "") if func2 else "",
        "identity": identity,
        "callers": _output(callers, "callers"),
        "callees": _output(callees, "callees"),
        "summary": "Edges compared through resolved identity; unresolved neighbors remain unknown",
    }, indent=2, default=str)
