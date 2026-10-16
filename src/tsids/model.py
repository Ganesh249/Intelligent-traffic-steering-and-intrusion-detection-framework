"""Stage 2 (part 3) - machine-learning threat model (multi-class RandomForest)."""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from .features import MODEL_FEATURES, add_derived


class ThreatModel:
    """Predicts the attack type of a flow; ``P(threat) = 1 - P(benign)``."""

    def __init__(self, cfg: dict):
        m = cfg["model"]
        self.cfg = cfg
        self.clf = RandomForestClassifier(
            n_estimators=m["n_estimators"], max_depth=m["max_depth"],
            min_samples_leaf=m["min_samples_leaf"], class_weight="balanced_subsample",
            n_jobs=-1, random_state=cfg["seed"],
        )
        self.classes_: list[str] = []

    # -- training / inference ----------------------------------------------------------
    def _matrix(self, df: pd.DataFrame) -> pd.DataFrame:
        if not set(MODEL_FEATURES) <= set(df.columns):   # accept raw frames or ones already carrying every feature
            df = add_derived(df, self.cfg)
        return df[MODEL_FEATURES]

    def fit(self, df: pd.DataFrame) -> "ThreatModel":
        self.clf.fit(self._matrix(df), df["label"])
        self.classes_ = list(self.clf.classes_)
        return self

    def predict_proba(self, df: pd.DataFrame) -> pd.DataFrame:
        proba = self.clf.predict_proba(self._matrix(df))
        return pd.DataFrame(proba, columns=self.classes_, index=df.index)

    def predict(self, df: pd.DataFrame) -> pd.Series:
        proba = self.predict_proba(df)
        return proba.idxmax(axis=1)

    def threat_probability(self, proba: pd.DataFrame) -> pd.Series:
        return 1.0 - proba["benign"]

    # -- evaluation --------------------------------------------------------------------
    def evaluate(self, df: pd.DataFrame) -> dict:
        """Multi-class and binary (attack vs benign) metrics on a labelled frame."""
        proba = self.predict_proba(df)
        pred = proba.idxmax(axis=1)
        labels = self.classes_
        p, r, f, s = precision_recall_fscore_support(df["label"], pred, labels=labels, zero_division=0)
        per_class = {
            lab: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]), "support": int(s[i])}
            for i, lab in enumerate(labels)
        }
        y_true = (df["label"] != "benign").to_numpy()
        y_pred = (pred != "benign").to_numpy()
        tp = int((y_true & y_pred).sum()); fp = int((~y_true & y_pred).sum())
        fn = int((y_true & ~y_pred).sum()); tn = int((~y_true & ~y_pred).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        return {
            "accuracy": float((pred == df["label"]).mean()),
            "per_class": per_class,
            "binary": {
                "precision": prec, "recall": rec,
                "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
                "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
                "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            },
            "labels": labels,
            "confusion_matrix": confusion_matrix(df["label"], pred, labels=labels).tolist(),
        }

    def feature_importance(self) -> dict[str, float]:
        imp = self.clf.feature_importances_
        order = np.argsort(imp)[::-1]
        return {MODEL_FEATURES[i]: float(imp[i]) for i in order}

    # -- persistence -------------------------------------------------------------------
    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"clf": self.clf, "classes": self.classes_, "features": MODEL_FEATURES}, path)

    @classmethod
    def load(cls, path: str | Path, cfg: dict) -> "ThreatModel":
        blob = joblib.load(path)
        if blob["features"] != MODEL_FEATURES:
            raise ValueError("saved model was trained with a different feature set; retrain it")
        obj = cls(cfg)
        obj.clf = blob["clf"]
        obj.classes_ = blob["classes"]
        return obj
