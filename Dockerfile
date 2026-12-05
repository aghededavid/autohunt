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

RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install github.com/hahwul/dalfox/v2@latest && \
    go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest && \
    go install github.com/haccer/subjack@latest && \
    go install github.com/tomnomnom/assetfinder@latest && \
    go install github.com/lc/gau/v2/cmd/gau@latest && \
    go install github.com/trufflesecurity/trufflehog/v3@latest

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
