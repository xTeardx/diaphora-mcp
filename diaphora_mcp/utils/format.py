"""
Diaphora MCP — formatting utilities.
"""

import json
from typing import Any


def dumps(data: Any, *, indent: int | None = None, default: Any = None) -> str:
    """Serialize to compact JSON by default to minimize LLM token usage."""
    if default is None:
        default = str
    if indent is None:
        return json.dumps(data, separators=(",", ":"), default=default)
    return json.dumps(data, indent=indent, default=default)


def err_json(msg: str, extra: dict[str, Any] | None = None) -> str:
    """Shortcut for ``{"error": msg}`` with optional extra fields."""
    d: dict[str, Any] = {"error": msg}
    if extra:
        d.update(extra)
    return dumps(d)
