# ─── RAVEN Toolkit Dockerfile ────────────────────────────────────────────────
# Multi-stage build: Go + Rust + Python in one optimized image
#
# Build:   docker build -t raven-toolkit .
# Run:     docker run -it --rm -v $(pwd)/reports:/raven/reports raven-toolkit bash
# CTF:     docker run -it --rm -v $(pwd):/work raven-toolkit raven classify /work/challenge.txt

# ── Stage 1: Build Go binaries ────────────────────────────────────────────────
FROM golang:1.21-alpine AS go-builder

WORKDIR /build

# Build recon module
COPY recon-go/ ./recon-go/
RUN cd recon-go && \
    mkdir -p bin && \
    go build -ldflags="-s -w" -o bin/raven-recon . 2>/dev/null || echo "Go recon build: check syntax"

# Build web module
COPY web-go/ ./web-go/
RUN cd web-go && \
    mkdir -p bin && \
    go build -ldflags="-s -w" -o bin/raven-web . 2>/dev/null || echo "Go web build: check syntax"

# ── Stage 2: Build Rust binary ────────────────────────────────────────────────
FROM rust:1.75-alpine AS rust-builder

RUN apk add --no-cache musl-dev

WORKDIR /build
COPY forensic-rust/ ./forensic-rust/
RUN cd forensic-rust && \
    cargo build --release 2>/dev/null || echo "Rust build: check dependencies"

# ── Stage 3: Final Python image ───────────────────────────────────────────────
FROM python:3.11-slim

LABEL org.opencontainers.image.title="RAVEN Toolkit"
LABEL org.opencontainers.image.description="CTF & Authorized Security Testing Toolkit"
LABEL org.opencontainers.image.version="1.0.0"

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils \
    file \
    xxd \
    netcat-openbsd \
    curl \
    wget \
    git \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Create raven user
RUN useradd -m -s /bin/bash raven

WORKDIR /raven

# Copy Python source
COPY cli/ ./cli/
COPY crypto-py/ ./crypto-py/
COPY pwn-py/ ./pwn-py/
COPY ai-assistant/ ./ai-assistant/
COPY configs/ ./configs/
COPY wordlists/ ./wordlists/
COPY requirements.txt .

# Copy compiled Go binaries
COPY --from=go-builder /build/recon-go/bin/ ./recon-go/bin/
COPY --from=go-builder /build/web-go/bin/ ./web-go/bin/

# Copy compiled Rust binary
COPY --from=rust-builder /build/forensic-rust/target/release/raven-forensic ./forensic-rust/target/release/ 2>/dev/null || true

# Install Python deps
RUN pip install --no-cache-dir rich requests pycryptodome 2>/dev/null; \
    pip install --no-cache-dir pwntools 2>/dev/null || echo "pwntools optional"

# Create directories
RUN mkdir -p reports logs && chown -R raven:raven /raven

# Install raven CLI globally
RUN echo '#!/bin/bash\npython3 /raven/cli/raven.py "$@"' > /usr/local/bin/raven && \
    chmod +x /usr/local/bin/raven

USER raven

ENTRYPOINT ["python3", "/raven/cli/raven.py"]
CMD ["--help"]
