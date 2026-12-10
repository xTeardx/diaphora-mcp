[Read in English](README.md) · [Инструкция для AI-агента (`llms.txt`)](llms.txt)

# Diaphora MCP

[![CI](https://github.com/xTeardx/diaphora-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/xTeardx/diaphora-mcp/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**LLM-first MCP-сервер для автоматического сравнения бинарников через IDA Pro + [Diaphora](https://github.com/joxeankoret/diaphora).**
Все 14 инструментов возвращают компактный однострочный JSON с контролем бюджета токенов, реальными эвристиками самой Diaphora, unified diff и маппингом адресов при ребейзе.

```text
old.i64 + new.i64 ─▶ headless-экспорт ─▶ SQLite-экспорты + .diaphora-результаты
                                                  │
           triage_patch / inspect_changed_function / compare_functions_batch
```

## Установка силами AI-агента

Просто отправьте вашему ИИ-ассистенту (Claude Code, Cursor, Codex, Antigravity) этот промпт:

```text
Установи diaphora-mcp по инструкции https://raw.githubusercontent.com/xTeardx/diaphora-mcp/master/llms.txt, проверь окружение через `diaphora-mcp doctor --json` и настрой MCP-сервер.
```

## Быстрый старт вручную

Требования: Python 3.10+, IDA Pro (`idat.exe` / `idat64`) и плагин [Diaphora](https://github.com/joxeankoret/diaphora).

```powershell
git clone https://github.com/xTeardx/diaphora-mcp.git
cd diaphora-mcp
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\diaphora-mcp.exe doctor
.\.venv\Scripts\diaphora-mcp.exe config --client generic --output-root C:\diaphora-outputs
```

Вставьте сгенерированный JSON в конфиг вашего MCP-клиента и перезапустите клиент.

## Пайплайн работы для нейросети

1. **`check_environment`** — проверка `idat`, `DIAPHORA_DIR`, Python и `DIAPHORA_OUTPUT_ROOT`.
2. **`batch_export_and_diff`** — headless-экспорт `old.i64` + `new.i64` и запуск diff (`cleanup=False`).
3. **`triage_patch`** — пагинированный триаж изменённых функций с сортировкой (`ratio`, `delta_instructions`, `delta_complexity`), бюджетом `max_chars` и эвристикой `description` от Diaphora.
4. **`inspect_changed_function`** / **`compare_functions_batch`** — глубокий разбор функции в 1 вызов (дельты констант, кода и графа вызовов) или пакетное сравнение до 25 функций за раз.

## Инструменты (14)

| Категория | Инструменты |
| --- | --- |
| Диагностика | `check_environment` |
| Экспорт и Diff | `export_idb_to_diaphora`, `batch_export_and_diff`, `diff_diaphora_dbs` |
| Триаж и глубокий разбор | `triage_patch`, `inspect_changed_function`, `compare_functions_batch` |
| Поиск и запросы к БД | `get_diff_summary`, `get_diff_results`, `get_export_info`, `search_export_db`, `get_function_pseudocode` |
| Парный diff и граф | `compare_functions`, `get_changed_callgraph` |

## Документация

- [Инструкция для AI-агентов (`llms.txt`)](llms.txt)
- [Справочник инструментов](docs/TOOLS.md) · [Конфигурация](docs/CONFIGURATION.md) · [Сценарии](docs/WORKFLOWS.md) · [Ограничения](docs/LIMITATIONS.md)
- [Настройка GUI](GUI_INSTRUCTIONS.ru.md) · [Правила для агентов](AGENTS.md) · [Безопасность](SECURITY.md)

## Разработка

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q .
git diff --check
```
