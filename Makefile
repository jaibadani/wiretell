.PHONY: check test lint data ebpf

check: lint test

lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo check -p wiretell-core --no-default-features
	cd ml && uv run ruff format --check . && uv run ruff check .

test:
	cargo test
	cd ml && uv run pytest -q

data:
	cd ml && uv run wiretell-ml cesnet --out ../data/cesnet

# Needs nightly Rust and bpf-linker, see docs/05-kernel.md
ebpf:
	cd crates/ebpf && cargo build --release
