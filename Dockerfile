FROM kalilinux/kali-rolling:latest

LABEL maintainer="AutoHunt"
LABEL description="Automated bug bounty recon and scanning platform"

# ── System packages ───────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-dev \
    python3-venv \
    git \
    curl \
    wget \
    nmap \
    nikto \
    sqlmap \
    wafw00f \
    whatweb \
    dnsutils \
    openvpn \
    wireguard-tools \
    golang-go \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf-2.0-0 \
    libcairo2 \
    redis-tools \
    && rm -rf /var/lib/apt/lists/*

# ── Go tools ──────────────────────────────────────────────────────────
ENV GOPATH=/root/go
ENV PATH=$PATH:/root/go/bin

COPY go-tools.lock install-go-tools.sh /tmp/
RUN bash /tmp/install-go-tools.sh /tmp/go-tools.lock

# Download nuclei templates
RUN nuclei -update-templates -silent || true

# ── Python dependencies ───────────────────────────────────────────────
WORKDIR /app
COPY requirements.txt .
RUN python3 -m venv /opt/autohunt-venv
ENV PATH="/opt/autohunt-venv/bin:${PATH}"
RUN python -m pip install --no-cache-dir -r requirements.txt

# ── Copy application ──────────────────────────────────────────────────
COPY . .

# Create results directory
RUN mkdir -p /app/results

# ── Entrypoint ────────────────────────────────────────────────────────
ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
