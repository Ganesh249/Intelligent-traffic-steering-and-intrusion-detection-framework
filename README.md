# Policy-Based Intelligent Traffic Steering and Intrusion Detection

Simulation framework for secure network monitoring (B.Tech project). Work in progress.

**Review 2 status:** ML threat model, risk scoring, policy engine with four baselines, virtual
IDS/Web/DNS endpoints with queues, offline simulator, SQLite decision log.

    pip install -r requirements-dev.txt
    python scripts/train_model.py
    python scripts/run_simulation.py --strategy policy --seed 11

See `docs/architecture.md` and `docs/methodology.md`. Dashboard and evaluation follow in Review 3.
