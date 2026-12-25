.PHONY: check fmt fmt-check lint test

check: fmt-check lint test

fmt:
	@cargo fmt

fmt-check:
	@cargo fmt --check

lint:
	@cargo clippy --locked --all-targets -- -D warnings

test:
	@cargo test --locked
