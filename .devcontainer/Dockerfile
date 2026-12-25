# Development image: the Rust toolchain plus the components that CI uses
# (cargo fmt, cargo clippy).
FROM docker.io/library/rust:1.100.1-trixie@sha256:8bece81029a52ffc1e021b36a8488a00df85aed23332054ac1040d83d6f23e16

RUN rustup component add rustfmt clippy
