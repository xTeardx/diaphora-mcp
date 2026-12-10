import json
import sqlite3

from test_mapping_regressions import _make_function_db, _make_results
from diaphora_mcp.core.analysis import compare_functions
from diaphora_mcp.core.graph import get_changed_callgraph
from diaphora_mcp.core.mapping import FunctionMapping, resolve_pair


def pair(tmp_path, rebased=True):
    old, new, results = (tmp_path / n for n in ('old.sqlite', 'new.sqlite', 'diff.diaphora'))
    _make_function_db(old, '401000', '401010')
    _make_function_db(new, '501000' if rebased else '401000', '501010' if rebased else '401010')
    _make_results(results, old, new)
    return str(old), str(new), str(results)


def test_equal_address_is_not_identity(tmp_path):
    old, new, _ = pair(tmp_path, False)
    with sqlite3.connect(new) as conn:
        conn.execute("UPDATE functions SET name='unrelated', bytes_hash='different'")
    _, matched, _, _ = resolve_pair(old, new, address='401000')
    assert matched is None


def test_name_selector_uses_resolved_old_address_for_mapping(tmp_path):
    old, new, results = pair(tmp_path)
    with sqlite3.connect(new) as conn:
        conn.execute("UPDATE functions SET name='renamed' WHERE id=1")
    report = json.loads(compare_functions(old, new, name='root', match_results_path=results))
    assert report['function_new']['name'] == 'renamed'


def test_rebased_neighbors_are_unchanged(tmp_path):
    old, new, results = pair(tmp_path)
    report = json.loads(get_changed_callgraph(old, new, address='401000', match_results_path=results))
    assert report['callees']['unchanged'] == 1
    assert report['callees']['added'] == report['callees']['removed'] == []


def test_invalid_mapping_does_not_fall_back(tmp_path):
    old, new, _ = pair(tmp_path, False)
    report = json.loads(compare_functions(old, new, address='401000', match_results_path=str(tmp_path / 'missing.diaphora')))
    assert 'error' in report or report.get('secondary') is None
    assert 'function_new' not in report


def test_multimatches_are_not_overwritten():
    mapping = FunctionMapping.from_rows([
        {'address': '401000', 'address2': '501000'},
        {'address': '401000', 'address2': '502000'},
    ])
    assert mapping.by_old('401000') is None
    assert mapping.by_new('501000') is None


def test_rebased_decimal_neighbors_are_unchanged(tmp_path):
    old, new, results = (tmp_path / n for n in ('old.sqlite', 'new.sqlite', 'diff.diaphora'))
    _make_function_db(old, '4198400', '4198416')
    _make_function_db(new, '5246976', '5246992')
    _make_results(results, old, new, rows=[('00401000', 'root', '00501000', 'root'), ('00401010', 'child', '00501010', 'child')])
    report = json.loads(get_changed_callgraph(str(old), str(new), address='0x401000', match_results_path=str(results)))
    assert report['callees']['unchanged'] == 1


def test_explicit_target_keeps_authoritative_neighbor_mapping(tmp_path):
    old, new, results = pair(tmp_path)
    with sqlite3.connect(new) as conn:
        conn.execute("UPDATE functions SET name='sub_501010', bytes_hash='changed' WHERE id=2")
    report = json.loads(get_changed_callgraph(old, new, address='401000', address2='501000', match_results_path=results))
    assert report['callees']['unchanged'] == 1


def test_duplicate_primary_evidence_does_not_assign_same_new_identity(tmp_path):
    old, new, _ = pair(tmp_path)
    with sqlite3.connect(old) as conn:
        conn.execute("UPDATE functions SET name='root', bytes_hash='h1'")
    _, matched, _, _ = resolve_pair(old, new, address='401010')
    assert matched is None


def test_official_padded_hex_results_map_decimal_export_addresses(tmp_path):
    old, new, results = (tmp_path / n for n in ('old.sqlite', 'new.sqlite', 'diff.diaphora'))
    _make_function_db(old, '4198400', '4198416')
    _make_function_db(new, '5246976', '5246992')
    _make_results(results, old, new, rows=[('00401000', 'root', '00501000', 'root'), ('00401010', 'child', '00501010', 'child')])
    report = json.loads(compare_functions(str(old), str(new), name='root', match_results_path=str(results)))
    assert report['function_new']['address'] == '5246976'
    graph = json.loads(get_changed_callgraph(str(old), str(new), name='root', match_results_path=str(results)))
    assert graph['callees']['unchanged'] == 1
