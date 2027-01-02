# Development image: the Rust toolchain plus the components that CI uses
# (cargo fmt, cargo clippy).
FROM docker.io/library/rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f

RUN rustup component add rustfmt clippy
