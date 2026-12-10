[Read in English](README.md)

# Diaphora MCP

[![CI](https://github.com/xTeardx/diaphora-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/xTeardx/diaphora-mcp/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Сравнивайте две версии бинарника, разобранные в IDA, прямо из ИИ-ассистента — для **patch diffing, анализа 1-day/CVE и сравнения перебазированных бинарников**. Diaphora MCP экспортирует базы IDA, запускает [Diaphora](https://github.com/joxeankoret/diaphora) и даёт ассистенту быстрый триаж патчей в один вызов, unified diff кода, дельты графа вызовов и отчёты в Markdown.

По умолчанию доступны **13 базовых инструментов** (`check_environment`, `triage_patch`, `export_markdown_report`, `compare_functions`, `get_changed_callgraph` и др.) — это дополняет инструменты вроде `ida-pro-mcp` (анализ одного бинарника) полноценным межверсионным диффом.

[Быстрый старт](#быстрый-старт) · [Пайплайн патч-диффа](#пайплайн-патч-диффа) · [Примеры](#примеры) · [Инструменты](docs/TOOLS.md) · [Решение проблем](#решение-проблем)

```text
old.i64 + new.i64 ─▶ headless-экспорт ─▶ SQLite-экспорты + .diaphora-результаты
                                                  │
                       triage_patch / unified diff / граф вызовов / Markdown-отчёт
```

## Требования

- Python 3.10+, IDA Pro с `idat.exe`/`idat64` и установленный плагин Diaphora.
- Два бинарника, уже проанализированные и сохранённые в `.i64`/`.idb`.
- Локальный MCP-клиент: например, Codex, Claude Code или Cursor.
- Совместимый Hex-Rays — только если нужен псевдокод.

IDA и Diaphora устанавливаются отдельно. Проверка diff-схемы сейчас рассчитана на **Diaphora 3.4.1**; для других схем может понадобиться обновление совместимости. В Python, который запускает diff, должны быть установлены зависимости standalone-режима Diaphora.

## Быстрый старт

### 1. Установить сервер, проверить окружение и сгенерировать конфиг

```powershell
git clone https://github.com/xTeardx/diaphora-mcp.git
cd diaphora-mcp
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
New-Item -ItemType Directory -Force C:\diaphora-outputs | Out-Null

# Проверить готовность IDA Pro, Diaphora и каталога результатов:
.\.venv\Scripts\diaphora-mcp.exe doctor

# Сгенерировать готовый MCP-конфиг для клиента:
.\.venv\Scripts\diaphora-mcp.exe config --output-root C:\diaphora-outputs
```

### 2. Подключить MCP

Вставьте сгенерированный JSON в конфигурацию вашего клиента (Claude Code, Codex, Cursor и т.д.) или используйте шаблон ниже:

```json
{
  "mcpServers": {
    "diaphora": {
      "command": "C:/src/diaphora-mcp/.venv/Scripts/python.exe",
      "args": ["C:/src/diaphora-mcp/diaphora_mcp_server.py"],
      "env": {
        "IDAT_PATH": "C:/Program Files/IDA Professional 9.3/idat.exe",
        "DIAPHORA_DIR": "C:/Program Files/IDA Professional 9.3/plugins/diaphora",
        "DIAPHORA_OUTPUT_ROOT": "C:/diaphora-outputs"
      }
    }
  }
}
```

Клиент сам запускает сервер через stdio — отдельный веб-сервис поднимать не нужно. После изменения кода или переменных окружения перезапустите MCP. При успешном подключении будут видны **13 базовых инструментов** (`check_environment`, `triage_patch`, `export_markdown_report` и др.).

## Пайплайн патч-диффа

1. **`check_environment`** — проверить готовность `idat`, `DIAPHORA_DIR`, Python и `DIAPHORA_OUTPUT_ROOT`.
2. **`batch_export_and_diff`** — выполнить headless-экспорт `old.i64` + `new.i64` и получить `.diaphora`-результаты.
3. **`triage_patch`** — в один вызов получить список изменённых функций (`ratio < 1.0`) с дельтами инструкций/сложности и компактным unified diff псевдокода/ассемблера.
4. **`compare_functions` / `get_changed_callgraph`** — детально разобрать конкретную функцию со встроенным unified diff и маппингом адресов (`match_results_path`).
5. **`export_markdown_report`** — сформировать готовый Markdown-отчёт по патчу.

### 3. Попросить ИИ сравнить файлы

```text
Через Diaphora сравни C:/analysis/old.i64 — старую версию —
с C:/analysis/new.i64 — новой. Результаты сохрани в
C:/diaphora-outputs/run-001. Используй headless-экспорт с ассемблером,
сохрани экспорты. Покажи сводку, затем просмотри partial matches
и объясни изменения кода в интересных функциях.
Для сравнения функций и графов используй mapping из результатов.
```

Для каждого запуска выбирайте **новый каталог**. Существующие файлы экспорта и результатов не перезаписываются.

## Примеры

JSON ниже — **аргументы инструментов MCP**, а не команды терминала. ИИ может вызвать соответствующий инструмент напрямую. Пути и адрес `0x401000` приведены для примера: берите настоящие значения из результатов своего запуска.

### 1. Экспортировать и сравнить две базы IDA

Инструмент: **`batch_export_and_diff`**. Первый файл — старая версия, второй — новая.

```json
{
  "idb1_path": "C:/analysis/old.i64",
  "idb2_path": "C:/analysis/new.i64",
  "output_dir": "C:/diaphora-outputs/run-001",
  "export_mode": "headless",
  "use_decompiler": false,
  "summaries_only": false,
  "cleanup": false,
  "limit": 100,
  "unmatched_limit": 50
}
```

Этот вариант сохраняет ассемблер и не требует Hex-Rays. Выберите нужный профиль:

| Детализация | `use_decompiler` | `summaries_only` | Для чего |
| --- | --- | --- | --- |
| Только сводки | `false` | `true` | Быстрый первый проход без подробного кода |
| Ассемблер | `false` | `false` | Сравнение дизассемблированного кода без декомпилятора |
| Ассемблер + псевдокод | `true` | `false` | Анализ с совместимым Hex-Rays; экспорт дольше |

Сохраните пути из ответа:

```text
OLD_SQLITE = steps.export1.output
NEW_SQLITE = steps.export2.output
RESULTS    = steps.diff.output
```

В этом примере внутри `run-001` появятся `old.diaphora.sqlite`, `new.diaphora.sqlite` и `old_vs_new.diaphora`. При одинаковых именах входных файлов экспорты получают разные префиксы `old_` и `new_`. Оставьте `cleanup=false`, если после diff хотите читать код функций.

### 2. Получить сводку и посмотреть изменённые совпадения

Инструмент: **`get_diff_summary`**.

```json
{
  "results_path": "C:/diaphora-outputs/run-001/old_vs_new.diaphora"
}
```

Инструмент: **`get_diff_results`**. Здесь первыми идут partial matches с меньшим ratio.

```json
{
  "results_path": "C:/diaphora-outputs/run-001/old_vs_new.diaphora",
  "match_type": "partial",
  "min_ratio": 0.0,
  "limit": 50,
  "offset": 0,
  "unmatched_limit": 50,
  "unmatched_offset": 0,
  "sort_by": "ratio",
  "sort_order": "asc"
}
```

`partial` — категория сопоставления Diaphora, а не доказательство изменения поведения. Для всех поддерживаемых категорий используйте `match_type="all"`. В ответе есть статистика, полное количество подходящих совпадений, сами совпадения, несопоставленные функции, `next_offset` и `next_unmatched_offset`.

Для следующей страницы перенесите возвращённые смещения в новый вызов, сохранив фильтры и сортировку. Например, если оба значения равны `50`, передайте `offset=50` и `unmatched_offset=50`. Значение `null` означает, что соответствующий список закончился; его смещение больше не увеличивайте. Списки листаются независимо. Размер страницы должен быть положительным, максимум — 5000. Для просмотра самых похожих совпадений сначала используйте `sort_order="desc"`.

### 3. Сравнить функцию и её граф вызовов

Инструмент: **`compare_functions`**.

```json
{
  "db1_path": "C:/diaphora-outputs/run-001/old.diaphora.sqlite",
  "db2_path": "C:/diaphora-outputs/run-001/new.diaphora.sqlite",
  "address": "0x401000",
  "match_results_path": "C:/diaphora-outputs/run-001/old_vs_new.diaphora"
}
```

Ответ содержит `function_old`, `function_new`, доступный ассемблер/псевдокод, измеримые различия и основание сопоставления. Вместо `address` можно использовать `name`. Если переданы оба поля, приоритет у адреса: для поиска по имени уберите `address`.

Инструмент **`get_changed_callgraph`** принимает те же аргументы из примера. Он сопоставляет адреса вызывающих и вызываемых функций перед сравнением, а неразрешённые связи показывает отдельно от подтверждённых изменений рёбер.

Используйте адреса с **префиксом `0x`**, чтобы явно указать hex. Передавайте `match_results_path`, когда результат Diaphora доступен: так учитываются перенос адресов и переименования. Само совпадение адресов не доказывает соответствие функций. Неоднозначный или отсутствующий match остаётся неразрешённым, а не объявляется удалением. Для вручную проверенной пары можно явно передать `address2` или `name2`.

### 4. Найти функцию и прочитать код

Инструмент: **`search_export_db`**. В `name_pattern` используется SQL LIKE: `%` соответствует любой последовательности символов.

```json
{
  "db_path": "C:/diaphora-outputs/run-001/old.diaphora.sqlite",
  "name_pattern": "%parse%",
  "min_instructions": 20,
  "limit": 20
}
```

Инструмент **`get_function_pseudocode`** возвращает доступный псевдокод **и ассемблер**, несмотря на название.

```json
{
  "db_path": "C:/diaphora-outputs/run-001/old.diaphora.sqlite",
  "address": "0x401000"
}
```

Если псевдокод пустой, сделайте новый экспорт в другой каталог с `use_decompiler=true` и `summaries_only=false`, используя совместимый декомпилятор. Для информации об экспорте вызовите `get_export_info` с `db_path`.

### 5. Сравнить готовые экспорты

Инструмент: **`diff_diaphora_dbs`**. Повторный экспорт из IDA не нужен — используются готовые официальные SQLite-экспорты.

```json
{
  "db1_path": "C:/diaphora-outputs/run-001/old.diaphora.sqlite",
  "db2_path": "C:/diaphora-outputs/run-001/new.diaphora.sqlite",
  "output_path": "C:/diaphora-outputs/another-diff.diaphora"
}
```

Для одного нового экспорта используйте `export_idb_to_diaphora` с `idb_path`, новым `output_path` и `export_mode="headless"`.

## Инструменты

| Инструмент | Назначение |
| --- | --- |
| `export_idb_to_diaphora` | Экспорт одной сохранённой базы IDA |
| `batch_export_and_diff` | Экспорт обеих баз и сравнение |
| `diff_diaphora_dbs` | Сравнение готовых экспортов |
| `get_diff_summary` | Статистика и короткие примеры |
| `get_diff_results` | Результаты с фильтрами, сортировкой и страницами |
| `get_export_info` | Метаданные и количество функций/инструкций |
| `search_export_db` | Поиск функций |
| `get_function_pseudocode` | Чтение ассемблера/псевдокода |
| `compare_functions` | Сравнение сопоставленной пары |
| `get_changed_callgraph` | Изменения сопоставленных связей вызовов |

Точные сигнатуры доступны через MCP `tools/list`. Подробности: [справочник инструментов](docs/TOOLS.md).

## Режимы экспорта и настройки

| Режим | Поведение |
| --- | --- |
| `headless` | Запускает IDA без GUI и проверяет diff-схему; рекомендуется для сравнения |
| `auto` | Сначала активный GUI-мост, затем headless при необходимости |
| `gui` | Только нужная открытая GUI-сессия; без headless fallback |

`batch_export_and_diff` требует `headless`.

| Переменная окружения | Назначение |
| --- | --- |
| `IDAT_PATH` | Полный путь к headless-исполняемому файлу IDA |
| `DIAPHORA_DIR` | Каталог со скриптами Diaphora |
| `DIAPHORA_OUTPUT_ROOT` | Существующий корневой каталог для новых экспортов и результатов |
| `DIAPHORA_PYTHON` | Python для diff; по умолчанию интерпретатор самого MCP |
| `DIAPHORA_ENABLE_LEGACY_TOOLS` | Ровно `1` включает прежний интерфейс из 21 инструмента |

Дополнительные matching, оценки, security-фильтры, отчёты, перенос метаданных и диагностика включаются отдельно. Добавьте эту запись в объект `env` конфигурации и перезапустите сервер:

```json
{
  "DIAPHORA_ENABLE_LEGACY_TOOLS": "1"
}
```

Это эвристические инструменты: оценки не доказывают одинаковое поведение, исправление уязвимости или причину изменений. [Настройки](docs/CONFIGURATION.md) · [Подключение GUI](GUI_INSTRUCTIONS.ru.md).

## Решение проблем

| Ситуация | Что сделать |
| --- | --- |
| Файл результата уже существует | Выбрать новый каталог запуска или имя файла |
| Путь вне разрешённого корня | Выбрать путь внутри `DIAPHORA_OUTPUT_ROOT`; заранее создать корень |
| В result tool передали IDB | Использовать возвращённый `.diaphora.sqlite` или `.diaphora` по назначению |
| Соответствие отсутствует или неоднозначно | Проверить порядок старой/новой версии и mapping; изучить кандидатов вручную |
| Пустой ассемблер/псевдокод | Проверить профиль и сделать новый подробный экспорт |
| Экспорт или diff идут долго | Увеличить таймаут MCP-клиента, посмотреть локальные `logs/`, начать со сводок |
| База заблокирована открытой IDA | Закрыть сессию или использовать GUI-режим для одиночного экспорта |
| Схема не поддерживается | Переэкспортировать поддерживаемой версией Diaphora; проверить отсутствующие таблицы/поля |

Matching остаётся эвристическим: высокий ratio — основание для проверки, а не доказательство. Несопоставленные функции не считаются подтверждёнными добавлениями/удалениями. Бинарники, IDB, экспорты и логи не добавляйте в Git. [Workflow](docs/WORKFLOWS.md) · [Ограничения](docs/LIMITATIONS.md) · [Безопасность](SECURITY.md).

## Разработка

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q .
git diff --check
```

Регрессионные тесты используют синтетические базы и подменённые процессы IDA. Настоящий экспорт через IDA проверяется отдельно на локальной установке. [Участие в проекте](CONTRIBUTING.md) · [Инструкции агентам](AGENTS.md).
