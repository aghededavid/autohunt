FROM kalilinux/kali-rolling:latest

LABEL maintainer="AutoHunt"
LABEL description="Automated bug bounty recon and scanning platform"

# ── System packages ───────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3.11 \
    python3-pip \
    python3-dev \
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
    wireguard \
    golang-go \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf2.0-0 \
    libcairo2 \
    redis-tools \
    && rm -rf /var/lib/apt/lists/*

# ── Go tools ──────────────────────────────────────────────────────────
ENV GOPATH=/root/go
ENV PATH=$PATH:/root/go/bin

COPY go-tools.lock /tmp/go-tools.lock
RUN while read -r bin pkg; do \
        case "$bin" in ""|\#*) continue ;; esac; \
        echo "Installing $bin from $pkg"; \
        go install "$pkg"; \
    done < /tmp/go-tools.lock

# Download nuclei templates
RUN nuclei -update-templates -silent || true

# ── Python dependencies ───────────────────────────────────────────────
WORKDIR /app
COPY requirements.txt .
RUN pip3 install --break-system-packages --no-cache-dir -r requirements.txt

# ── Copy application ──────────────────────────────────────────────────
COPY . .

# Create results directory
RUN mkdir -p /app/results

# ── Entrypoint ────────────────────────────────────────────────────────
ENTRYPOINT ["python3", "main.py"]
CMD ["--help"]
