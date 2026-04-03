# ── Stage 1: build feeder-rs ──────────────────────────────────────────────────
FROM rust:slim-bookworm AS builder

WORKDIR /build

# Cache dependency compilation separately from source changes.
COPY Cargo.toml .
RUN mkdir src && echo 'fn main(){}' > src/main.rs \
    && cargo build --release \
    && rm -f target/release/deps/feeder*

COPY src ./src
RUN touch src/main.rs && cargo build --release

# ── Stage 2: minimal runtime ──────────────────────────────────────────────────
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/feeder /usr/local/bin/feeder-rs

CMD ["feeder-rs"]
