"""
Path bootstrap helper — call ensure_model_on_path() before importing anything
from the model package when running from outside the model/ directory.
"""

from __future__ import annotations

import sys
from pathlib import Path

_MODEL_DIR = Path(__file__).parent          # .../model/
_ROOT_DIR  = _MODEL_DIR.parent              # .../cybersecurity_expert_agents/


def ensure_model_on_path() -> None:
    """Add model/ and repo root to sys.path (idempotent)."""
    for p in (str(_MODEL_DIR), str(_ROOT_DIR)):
        if p not in sys.path:
            sys.path.insert(0, p)
