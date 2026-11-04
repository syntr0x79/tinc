# Development/test environment only; no release binaries are published.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential meson ninja-build pkg-config python3 libcmocka-dev \
    netbase libssl-dev zlib1g-dev liblz4-dev liblzo2-dev ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
