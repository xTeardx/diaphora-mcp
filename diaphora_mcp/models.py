"""
Diaphora MCP — shared data models and constants.
"""

# ---------------------------------------------------------------------------
# Diaphora match-type filter
# ---------------------------------------------------------------------------
MATCH_TYPES = {
    "best": ("best",),
    "partial": ("partial",),
    "unreliable": ("unreliable",),
    "multimatch": ("multimatch",),
    "all": ("best", "partial", "unreliable", "multimatch"),
}
