# Tool reference

The server exposes **14 LLM-first core tools** returning compact JSON. Discover exact JSON schemas through MCP `tools/list`.

| Tool | Purpose |
| --- | --- |
| `check_environment` | Preflight check for IDA (`idat`), Diaphora, Python, and `DIAPHORA_OUTPUT_ROOT` |
| `export_idb_to_diaphora` | Export one IDB; explicit `headless`, `auto`, or `gui` backend |
| `batch_export_and_diff` | Validated headless export of old/new IDBs, diff, bounded first page (`limit=50`) |
| `diff_diaphora_dbs` | Compare existing official exports, preserving existing outputs |
| `get_diff_summary` | Aggregated match/unmatched counts and bounded examples |
| `get_diff_results` | Filtered and sorted SQL pages of matches and unmatched rows |
| `triage_patch` | Paginated, multi-sort, token-budgeted overview of changed functions (`ratio < 1.0`) with Diaphora provenance and unified diffs |
| `inspect_changed_function` | One-call deep inspection from `results_path` + `address`/`name` (deltas, constants delta, diff, callgraph delta) |
| `compare_functions_batch` | Batch-compare up to 25 functions in one call with `max_chars` token budget |
| `get_export_info` | Export metadata and function/instruction counts |
| `search_export_db` | Search function names, instruction counts, complexity |
| `get_function_pseudocode` | Retrieve available pseudocode/assembly and metadata |
| `compare_functions` | Code, measured deltas, and bounded unified diffs for a resolved old/new pair |
| `get_changed_callgraph` | Compare mapped neighbors; unresolved edges remain separate |

## Results pagination

`get_diff_results(results_path, match_type="all", min_ratio=0.0, limit=500, unmatched_limit=100, offset=0, unmatched_offset=0, sort_by="ratio", sort_order="asc")`

- Page sizes must be positive integers and are capped at 5000; offsets must be nonnegative integers.
- `sort_by`: `ratio`, `address`, `address2`, `name`, `name2`, or `type`; `sort_order`: `asc` or `desc`.
- Lower ratios come first by default, followed by a stable row tie-breaker.
- Follow `next_offset` and `next_unmatched_offset` independently until null. Counts cover complete sets; `total_matches` respects the match filter, `counts` gives all categories, and unmatched rows have their own total.
- Retain the same filter/sort arguments between pages. Result files must remain unchanged while paging.

## Function identity

Pass `match_results_path` for cross-version comparisons. An explicit second selector can identify the pair directly; otherwise supplied Diaphora mappings take precedence. Without a mapping, only unambiguous name/hash evidence can establish a candidate. Equal addresses alone do not identify corresponding functions. Missing or ambiguous matches are reported as unresolved; invalid match files return errors.

For code analysis, export with `use_decompiler=true` and `summaries_only=false`. Missing pseudocode is unavailable evidence, not proof that behavior stayed unchanged.

## Input/output contract

Inspection tools accept Diaphora exports; diff tools require the supported official Diaphora 3.4.1 schema baseline. Results tools expect `.diaphora` SQLite results, never an `.i64`/`.idb`. Old is primary; new is secondary. Newly generated exports/results must stay below `DIAPHORA_OUTPUT_ROOT` (or the documented input-directory fallback) and cannot replace an existing target.
