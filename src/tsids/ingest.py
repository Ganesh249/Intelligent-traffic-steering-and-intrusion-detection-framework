"""Stage 1 - traffic ingestion: load and validate flow records from CSV."""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from .generator import RAW_COLUMNS


def validate_flows(df: pd.DataFrame) -> pd.DataFrame:
    """Check the schema, coerce dtypes and drop unusable rows."""
    missing = [c for c in RAW_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"flow data is missing required columns: {missing}")
    out = df.copy()
    out["protocol"] = out["protocol"].astype(str).str.upper()
    for col in RAW_COLUMNS:
        if col != "protocol":
            out[col] = pd.to_numeric(out[col], errors="coerce")
    out = out.dropna(subset=RAW_COLUMNS).reset_index(drop=True)
    out["dst_port"] = out["dst_port"].astype(int)
    if "ts" not in out.columns:
        out.insert(0, "ts", range(len(out)))
    return out


def load_flows_csv(path: str | Path, column_map: dict[str, str] | None = None) -> pd.DataFrame:
    """Load flows from CSV.

    ``column_map`` renames columns of an external export (e.g. CICFlowMeter) to the
    framework schema: ``{"Destination Port": "dst_port", ...}``.  Columns that do not
    exist in the export must be derived by the caller before ingestion.
    """
    df = pd.read_csv(path)
    if column_map:
        df = df.rename(columns=column_map)
    return validate_flows(df)
