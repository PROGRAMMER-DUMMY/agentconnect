UV ?= uv
PYTHON_VERSION ?= 3.12
RUN = $(UV) run --frozen --python $(PYTHON_VERSION)
DEV = $(RUN) --extra dev

.PHONY: help demo setup serve doctor test check test-browser test-reviews

help:
	@echo "make demo          Start a disposable local trace with sample data"
	@echo "make setup         Install locked runtime and development dependencies"
	@echo "make serve         Run the configured HTTP Hub after initialization"
	@echo "make doctor        Inspect the configured local store and settings"
	@echo "make test          Run the test suite and report optional skips"
	@echo "make check         Run formatting, lint, type checks and tests"
	@echo "make test-browser  Run the dashboard test with Chromium installed"
	@echo "make test-reviews  Check private reviews with simulated providers"

demo:
	$(RUN) --isolated python examples/quickstart.py

setup:
	$(UV) sync --frozen --python $(PYTHON_VERSION) --extra dev

serve:
	$(RUN) agentconnect serve

doctor:
	$(RUN) agentconnect doctor --json

test:
	$(DEV) python -m pytest -q -rs

test-reviews:
	$(DEV) python -m pytest -q tests/test_reviews.py tests/test_mcp_http_e2e.py::test_live_private_review_connector

check:
	$(DEV) ruff format --check src tests examples
	$(DEV) ruff check src tests examples
	$(DEV) mypy src examples
	$(MAKE) test

test-browser:
	$(DEV) --with playwright==1.61.0 python -m pytest -q tests/test_oauth_and_web.py::test_dashboard_read_only_trace
