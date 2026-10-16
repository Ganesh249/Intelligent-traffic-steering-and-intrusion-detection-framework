PY ?= python3

.PHONY: help install train test eval figures serve screenshots clean docker-build docker-run all

help:            ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

install:         ## install runtime + dev dependencies
	$(PY) -m pip install -r requirements-dev.txt

train:           ## train the ML threat model -> artifacts/threat_model.joblib
	$(PY) scripts/train_model.py

test:            ## run the unit/integration tests and syntax-check the dashboard JS
	$(PY) -m pytest -q
	node --check dashboard/app.js

eval:            ## full evaluation -> results/metrics.json + results/figures/*.png
	$(PY) scripts/run_evaluation.py

figures:         ## redraw figures from results/metrics.json
	$(PY) scripts/make_figures.py

serve:           ## start API + dashboard on http://127.0.0.1:8000
	$(PY) scripts/serve.py

screenshots:     ## capture dashboard screenshots (server must be running; needs playwright)
	$(PY) scripts/capture_screenshots.py

all: install train test eval   ## everything except serving

clean:           ## remove generated runtime files (keeps committed results/)
	rm -rf artifacts/*.joblib data/*.db .pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

docker-build:    ## build the image
	docker build -t tsids .

docker-run:      ## run the dashboard in Docker on port 8000
	docker run --rm -p 8000:8000 tsids
