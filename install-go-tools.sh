#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LOCK_FILE="${1:-$SCRIPT_DIR/go-tools.lock}"
GOPATH="${GOPATH:-$(go env GOPATH)}"
GOBIN="${GOBIN:-$GOPATH/bin}"
export GOPATH GOBIN
mkdir -p "$GOBIN"

install_go_tool() {
    local pkg=$1
    local bin=$2
    echo "[+] Installing $bin from $pkg..."
    go install "$pkg"
}

# TruffleHog's Go module has replace directives, so install its pinned release archive.
install_trufflehog() (
    local pkg=$1
    local version="${pkg##*@}"
    local arch checksum archive tmpdir

    case "$(dpkg --print-architecture)" in
        amd64|arm64) arch="$(dpkg --print-architecture)" ;;
        *)
            echo "[-] Unsupported TruffleHog architecture: $(dpkg --print-architecture)" >&2
            exit 1
            ;;
    esac

    case "$version:$arch" in
        v3.100.1:amd64)
            checksum="b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69"
            ;;
        v3.100.1:arm64)
            checksum="017b4f2124199c164579caff85c07839be1c79f6e5908b0f1dd3bccc775c6452"
            ;;
        *)
            echo "[-] No verified TruffleHog release checksum for $version/$arch" >&2
            exit 1
            ;;
    esac

    archive="trufflehog_${version#v}_linux_${arch}.tar.gz"
    tmpdir="$(mktemp -d)"
    trap 'rm -rf -- "$tmpdir"' EXIT

    echo "[+] Downloading verified TruffleHog release $version for $arch..."
    curl --fail --location --silent --show-error \
        "https://github.com/trufflesecurity/trufflehog/releases/download/$version/$archive" \
        --output "$tmpdir/$archive"
    printf '%s  %s\n' "$checksum" "$archive" > "$tmpdir/checksums.txt"
    if ! (cd "$tmpdir" && sha256sum --check --status checksums.txt); then
        echo "[-] TruffleHog archive checksum verification failed" >&2
        exit 1
    fi

    tar -xzf "$tmpdir/$archive" -C "$tmpdir" trufflehog
    install -m 0755 "$tmpdir/trufflehog" "$GOBIN/trufflehog"
)

while read -r bin pkg; do
    [[ -z "$bin" || "$bin" == \#* ]] && continue
    if [[ "$bin" == "trufflehog" ]]; then
        install_trufflehog "$pkg"
    else
        install_go_tool "$pkg" "$bin"
    fi
done < "$LOCK_FILE"
