.PHONY: check test lint data ebpf web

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
	cd ml && uv run wiretell-ml quic --out ../data/quic

# Needs nightly Rust and bpf-linker, see docs/05-kernel.md
ebpf:
	cd crates/ebpf && cargo build --release

# The browser build of the classifier, and the files the site serves
web:
	cargo build -p wiretell-web --target wasm32-unknown-unknown --profile wasm
	cp target/wasm32-unknown-unknown/wasm/wiretell_web.wasm web/public/wiretell.wasm
	gzip -9nc models/apps.wtm > web/public/apps.wtm.gz
	mkdir -p web/lib/data && cp results/*.json web/lib/data/
