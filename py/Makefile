.PHONY: check fmt fmt-check lint test check-e2e

UV_RUN := uv run --locked --extra pq

check: fmt-check lint test check-e2e

fmt:
	@$(UV_RUN) ruff format

fmt-check:
	@$(UV_RUN) ruff format --check

lint:
	@$(UV_RUN) ruff check

test:
	@$(UV_RUN) pytest -q

check-e2e:
	@$(UV_RUN) pytest e2e --collect-only -q
