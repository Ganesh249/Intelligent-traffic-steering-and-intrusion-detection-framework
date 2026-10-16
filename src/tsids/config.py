"""Configuration loading.

The whole framework is driven by a single YAML file (``config/default.yaml``).
Paths inside it are resolved relative to the repository root.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

# <repo>/src/tsids/config.py -> parents[2] == <repo>
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "default.yaml"


def _deep_update(base: dict, override: dict) -> dict:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_update(base[key], value)
        else:
            base[key] = value
    return base


def load_config(path: str | Path | None = None, overrides: dict | None = None) -> dict[str, Any]:
    """Load the YAML config, optionally applying a nested ``overrides`` dict."""
    cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
    with open(cfg_path, "r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if overrides:
        cfg = _deep_update(copy.deepcopy(cfg), overrides)
    return cfg


def resolve_path(relative: str | Path) -> Path:
    """Resolve a config path (e.g. ``artifacts/threat_model.joblib``) against the repo root."""
    p = Path(relative)
    return p if p.is_absolute() else REPO_ROOT / p
