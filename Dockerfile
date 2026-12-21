# syntax=docker/dockerfile:1
#
# Single image containing BOTH the FastAPI backend and the static
# frontend, plus the recon CLI tools the backend prefers when available
# (subfinder, httpx, naabu, katana, dnsx, ffuf, gau, feroxbuster, nmap).
#
# Every one of those tools is OPTIONAL from the app's point of view - each
# stage in app/tools/*.py checks `which("toolname")` and transparently
# falls back to a pure-Python implementation if the binary isn't found.
# That means this image degrades gracefully even if a particular tool
# fails to build on some exotic platform; nothing here is a hard
# requirement for the app to run.
#
# This builds NATIVELY for whatever architecture `docker build` runs on -
# amd64 on Windows/Linux/Intel Mac Docker Desktop, arm64 on Apple Silicon
# Mac or an ARM Linux host/server. Docker automatically pulls the matching
# base image variant for each, and Go/Rust compile for the host's own
# architecture by default, so no cross-compilation flags are needed for
# ordinary `docker build` usage. See DOCKER.md for multi-arch `buildx`
# notes if you specifically want to build one image for multiple
# architectures at once (e.g. to push to a registry for both).
#
# NOTE on "Windows Docker": Docker Desktop on Windows runs Linux
# containers (via WSL2/Hyper-V) by default and almost everyone uses it
# that way - this image targets that mode, which is what "docker on
# Windows" means in the vast majority of real-world setups. True native
# Windows containers (Windows Server Core base images) are a separate,
# rarely-used Docker mode that these Linux-only recon binaries can't run
# under; if you deliberately switched Docker Desktop to "Windows
# containers" mode, switch it back to "Linux containers" (the default) to
# use this image.
#
# DNS NOTE: Docker bind-mounts /etc/resolv.conf read-only into build
# containers, so you CANNOT override DNS with `RUN echo ... > /etc/resolv.conf`
# inside the Dockerfile - it fails with "Read-only file system". If you hit
# transient DNS failures during build (curl exit 6), configure DNS on the
# Docker daemon side instead:
#   - daemon.json: {"dns": ["8.8.8.8", "1.1.1.1"]}  (then restart docker)
#   - or per-build: docker build --dns 8.8.8.8 --dns 1.1.1.1 .
# All curl calls below use --retry-all-errors to ride out transient blips.

########################################
# Stage 1: build the Go-based recon tools
########################################
FROM golang:1.23-bookworm AS gotools

# naabu and katana link against libpcap via CGO; everything else here is
# pure Go and doesn't strictly need these, but installing once up front is
# simpler than special-casing each RUN line.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential libpcap-dev git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV GOBIN=/out
# Let `go install` automatically download whatever toolchain version a
# module declares as its minimum (e.g. subfinder now requires Go 1.25+),
# instead of hard-failing when it's newer than this base image's Go. This
# is the officially supported mechanism for exactly this situation and
# means future minimum-Go-version bumps in these tools won't break the
# build again - Go just fetches the right toolchain on demand.
ENV GOTOOLCHAIN=auto
# Fewer parallel compile jobs = lower peak memory (avoids "signal: killed" on small Docker Desktop VMs).
ENV GOFLAGS="-p=2"
RUN mkdir -p /out

# Helper: try each version reference in order (newest first, then a pinned
# older release), and NEVER fail the whole image build if a tool cannot be
# compiled - the app falls back to its Python implementation for that tool
# (see header comment). A loud WARNING is printed so it is easy to spot.
COPY <<"EOF" /usr/local/bin/goinstall
#!/bin/sh
for ref in "$@"; do
  echo ">>> go install $ref"
  if go install -v "$ref"; then exit 0; fi
  echo ">>> FAILED: $ref"
done
echo "WARNING: could not build $1 - the app will use its Python fallback for this tool" >&2
exit 0
EOF
RUN chmod +x /usr/local/bin/goinstall

# Pure-Go tools - fast, no CGO required.
RUN goinstall github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7
RUN goinstall github.com/projectdiscovery/httpx/cmd/httpx@latest github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9
RUN goinstall github.com/projectdiscovery/dnsx/cmd/dnsx@latest github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.1
RUN goinstall github.com/ffuf/ffuf/v2@latest github.com/ffuf/ffuf/v2@v2.1.0
RUN goinstall github.com/lc/gau/v2/cmd/gau@latest github.com/lc/gau/v2/cmd/gau@v2.2.4

# CGO-based tools (need libpcap, installed above).
RUN CGO_ENABLED=1 goinstall github.com/projectdiscovery/naabu/v2/cmd/naabu@latest github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.1
RUN CGO_ENABLED=1 goinstall github.com/projectdiscovery/katana/cmd/katana@latest github.com/projectdiscovery/katana/cmd/katana@v1.1.0

# Print what actually got built so a silent DNS failure during `go install`
# is visible in the build log instead of just missing tools at runtime.
RUN echo ">>> Tools built into /out:" && ls -1 /out && \
    echo ">>> Expected: subfinder httpx dnsx ffuf gau naabu katana" && \
    echo ">>> Any missing tool = build-host DNS was broken; rebuild with" && \
    echo ">>>   docker build --dns 8.8.8.8 --dns 1.1.1.1 ."


########################################
# Stage 2: fetch feroxbuster (Rust - prebuilt binary, no cargo build here)
########################################
FROM debian:bookworm-slim AS feroxbuster

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# NOTE: Do NOT write /etc/resolv.conf here - it is a read-only bind mount
# during builds (fails with "Read-only file system"). DNS is controlled by
# the Docker daemon; see header comment.
#
# We use --retry-all-errors so transient DNS failures (curl exit 6) are
# retried rather than aborting the whole build. If retries are exhausted
# we degrade gracefully: the app falls back to ffuf/Python for dir_fuzz.
RUN mkdir -p /out && set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) fname="x86_64-linux-feroxbuster.zip" ;; \
      arm64) fname="aarch64-linux-feroxbuster.zip" ;; \
      *) echo "[feroxbuster] unsupported arch '$arch' - skipping, dir_fuzz will use ffuf/Python fallback instead"; exit 0 ;; \
    esac; \
    if curl -fsSL --retry 8 --retry-delay 3 --retry-all-errors \
         --connect-timeout 15 --max-time 120 \
         -o /tmp/ferox.zip \
         "https://github.com/epi052/feroxbuster/releases/latest/download/${fname}"; then \
        unzip -o /tmp/ferox.zip -d /out; \
        chmod +x /out/feroxbuster; \
        echo "[feroxbuster] installed successfully"; \
    else \
        echo "[feroxbuster] download failed after retries - dir_fuzz will use ffuf/Python fallback instead"; \
    fi


########################################
# Stage 3: final runtime image
########################################
FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="recon-chain" \
      org.opencontainers.image.description="Self-hosted multi-stage recon/asset-discovery tool"

# - nmap: service/version enrichment stage
# - libpcap0.8: naabu's runtime dependency (SYN scan mode)
# - libatomic1: required by Playwright's bundled Node driver (screenshots)
# - curl: container healthcheck + tini download below
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl ca-certificates libpcap0.8 libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# tini (PID 1 init) - fetched as a static binary rather than via apt, since
# the package name/availability varies across base-image distros and this
# way is verified to work regardless. Used for correct signal handling /
# zombie reaping across the two processes entrypoint.sh supervises.
#
# Same retry hardening as the feroxbuster fetch above; tini is a hard
# requirement for clean `docker stop`, so if this fails the build should
# fail loudly (no graceful fallback here).
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) tfile="tini-static-amd64" ;; \
      arm64) tfile="tini-static-arm64" ;; \
      *) echo "unsupported arch '$arch' for tini" && exit 1 ;; \
    esac; \
    curl -fsSL --retry 8 --retry-delay 3 --retry-all-errors \
      --connect-timeout 15 --max-time 120 \
      -o /usr/bin/tini \
      "https://github.com/krallin/tini/releases/download/v0.19.0/${tfile}"; \
    chmod +x /usr/bin/tini

# Recon CLI tools compiled/fetched in the stages above. Copying only the
# built binaries (not the Go toolchain or build deps) keeps this final
# image far smaller than building everything in one stage would.
COPY --from=gotools /out/ /usr/local/bin/
COPY --from=feroxbuster /out/ /usr/local/bin/

# Print the final tool inventory so missing tools are visible at build time.
RUN echo ">>> Final /usr/local/bin tools:" && \
    ls -1 /usr/local/bin/ | grep -E '^(subfinder|httpx|dnsx|ffuf|gau|naabu|katana|feroxbuster)$' || true

WORKDIR /app

# --- Python deps (cached separately from app code so code-only changes
#     don't bust this layer and force a full reinstall) ---
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt \
    && pip install --no-cache-dir playwright \
    && playwright install --with-deps chromium

# --- App code ---
COPY backend/app /app/backend/app
COPY backend/wordlists /app/backend/wordlists
COPY frontend /app/frontend
COPY docker/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# Everything the app writes at runtime (SQLite DB, screenshots, uploaded
# wordlists) gets symlinked into this one directory by entrypoint.sh, so
# mounting a single volume here (`-v recon_data:/app/data`) is enough to
# persist all of it across `docker rm`/upgrades.
RUN mkdir -p /app/data

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend \
    RECON_API_KEY="" \
    RECON_DATABASE_URL="sqlite:////app/data/recon.db" \
    RECON_FRONTEND_PORT=8080 \
    RECON_BACKEND_PORT=8000

EXPOSE 8000 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD curl -fsS "http://localhost:${RECON_BACKEND_PORT}/health" || exit 1

# tini as PID 1 correctly forwards SIGTERM/SIGINT from `docker stop` to
# entrypoint.sh's children and reaps any zombie processes the scan tools
# leave behind - without it, `docker stop` on this multi-process image
# would just hang until the timeout and get SIGKILLed instead of shutting
# down cleanly.
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/app/entrypoint.sh"]
