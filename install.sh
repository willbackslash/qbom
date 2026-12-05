#!/bin/sh
# Install a prebuilt qbom release binary (Linux and macOS, x86_64 and arm64).
#
#   curl -sSfL https://raw.githubusercontent.com/willbackslash/qbom/main/install.sh | sh
#   curl -sSfL https://raw.githubusercontent.com/willbackslash/qbom/main/install.sh | sh -s -- -v v0.1.0 -b /usr/local/bin
#
# Options (or environment variables):
#   -v VERSION   release tag to install, e.g. v0.1.0 (QBOM_VERSION, default: latest)
#   -b BINDIR    installation directory (QBOM_BINDIR, default: $HOME/.local/bin)
#
# QBOM_BASE_URL overrides the download location (used by qbom's own CI).
set -eu

REPO="willbackslash/qbom"
VERSION="${QBOM_VERSION:-latest}"
BINDIR="${QBOM_BINDIR:-${HOME:-.}/.local/bin}"

usage() {
    sed -n '2,12p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'
}

while getopts "v:b:h" opt; do
    case "$opt" in
        v) VERSION="$OPTARG" ;;
        b) BINDIR="$OPTARG" ;;
        h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

err() {
    echo "qbom install: $*" >&2
    exit 1
}

case "$(uname -s)" in
    Linux) os="unknown-linux-musl" ;;
    Darwin) os="apple-darwin" ;;
    *) err "unsupported OS $(uname -s). Download a release from https://github.com/$REPO/releases or run: cargo install --locked --git https://github.com/$REPO qbom" ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) arch="x86_64" ;;
    aarch64 | arm64) arch="aarch64" ;;
    *) err "unsupported architecture $(uname -m)" ;;
esac
target="${arch}-${os}"
asset="qbom-${target}.tar.gz"

if [ -n "${QBOM_BASE_URL:-}" ]; then
    base="$QBOM_BASE_URL"
elif [ "$VERSION" = "latest" ]; then
    base="https://github.com/$REPO/releases/latest/download"
else
    case "$VERSION" in v*) ;; *) VERSION="v$VERSION" ;; esac
    base="https://github.com/$REPO/releases/download/$VERSION"
fi

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        err "curl or wget is required"
    fi
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        err "sha256sum or shasum is required to verify the download"
    fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "qbom install: downloading $asset ($VERSION)"
download "$base/$asset" "$tmp/$asset" || err "download failed: $base/$asset"
download "$base/$asset.sha256" "$tmp/$asset.sha256" || err "download failed: $base/$asset.sha256"

expected="$(cut -d' ' -f1 <"$tmp/$asset.sha256")"
actual="$(sha256 "$tmp/$asset")"
[ "$expected" = "$actual" ] || err "checksum mismatch for $asset (expected $expected, got $actual)"

tar -xzf "$tmp/$asset" -C "$tmp"
mkdir -p "$BINDIR"
cp "$tmp/qbom" "$BINDIR/qbom.tmp"
chmod 755 "$BINDIR/qbom.tmp"
mv "$BINDIR/qbom.tmp" "$BINDIR/qbom"

echo "qbom install: installed $("$BINDIR/qbom" --version) to $BINDIR/qbom"
case ":${PATH:-}:" in
    *":$BINDIR:"*) ;;
    *) echo "qbom install: note: $BINDIR is not in PATH" ;;
esac
