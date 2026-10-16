import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tsids.config import load_config  # noqa: E402


@pytest.fixture(scope="session")
def cfg():
    # smaller training/test sets keep the suite fast; everything else is the default config
    return load_config(overrides={"data": {"train_flows": 8000, "test_flows": 3000, "scenario_seconds": 60,
                                           "campaigns": [
                                               {"kind": "port_scan", "start": 5, "end": 15, "rate": 35},
                                               {"kind": "syn_flood", "start": 20, "end": 35, "rate": 110},
                                               {"kind": "dns_tunnel", "start": 38, "end": 48, "rate": 40},
                                               {"kind": "dns_flood", "start": 50, "end": 58, "rate": 80}],
                                           "flash_crowds": [{"type": "web", "start": 30, "end": 50, "multiplier": 2.0}]}})


@pytest.fixture(scope="session")
def trained(cfg):
    from tsids.pipeline import train_model
    model, test = train_model(cfg)
    return model, test


@pytest.fixture(scope="session")
def model(trained):
    return trained[0]


@pytest.fixture(scope="session")
def scored(cfg, model):
    from tsids.generator import generate_scenario
    from tsids.pipeline import score_flows
    return score_flows(generate_scenario(cfg, 5), model, cfg)
