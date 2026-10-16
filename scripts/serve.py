#!/usr/bin/env python3
"""Start the backend API and the dashboard (http://127.0.0.1:8000)."""
import _bootstrap  # noqa: F401
import argparse

import uvicorn

from tsids.api import create_app
from tsids.config import load_config


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=None)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    app = create_app(cfg=load_config(a.config))
    print(f"dashboard: http://{a.host}:{a.port}   API docs: http://{a.host}:{a.port}/docs")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
