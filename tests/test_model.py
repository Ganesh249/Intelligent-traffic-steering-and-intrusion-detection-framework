import pytest

from tsids.model import ThreatModel


def test_model_detects_attacks_on_heldout(trained):
    model, test = trained
    m = model.evaluate(test)
    assert m["accuracy"] > 0.92
    assert m["binary"]["recall"] > 0.90
    assert m["binary"]["false_positive_rate"] < 0.06
    assert set(m["labels"]) == set(model.classes_)


def test_probabilities_are_valid(model, scored):
    proba = model.predict_proba(scored)
    assert (proba.sum(axis=1) - 1).abs().max() < 1e-6
    assert model.threat_probability(proba).between(0, 1).all()


def test_save_load_roundtrip(tmp_path, cfg, model, trained):
    _, test = trained
    p = tmp_path / "m.joblib"
    model.save(p)
    loaded = ThreatModel.load(p, cfg)
    assert (loaded.predict(test.head(200)) == model.predict(test.head(200))).all()


def test_load_rejects_incompatible_feature_set(tmp_path, cfg):
    import joblib
    p = tmp_path / "bad.joblib"
    joblib.dump({"clf": None, "classes": [], "features": ["x"]}, p)
    with pytest.raises(ValueError, match="different feature set"):
        ThreatModel.load(p, cfg)


def test_feature_importance_sums_to_one(model):
    assert sum(model.feature_importance().values()) == pytest.approx(1.0, abs=1e-6)
