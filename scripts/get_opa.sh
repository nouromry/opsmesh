#!/usr/bin/env bash
# Download OPA, check it against the SHA256 published with the release, and only then install it.
#   ./scripts/get_opa.sh                         # OPA 1.23.3 into ~/bin
#   OPA_VERSION=1.23.3 BIN_DIR=/usr/local/bin ./scripts/get_opa.sh
set -euo pipefail

VERSION="${OPA_VERSION:-1.23.3}"
BIN_DIR="${BIN_DIR:-$HOME/bin}"
BASE="https://github.com/open-policy-agent/opa/releases/download/v$VERSION"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)               ASSET=opa_linux_amd64_static;  OUT=opa ;;
  Linux-aarch64|Linux-arm64)  ASSET=opa_linux_arm64_static;  OUT=opa ;;
  Darwin-x86_64)              ASSET=opa_darwin_amd64;        OUT=opa ;;
  Darwin-arm64)               ASSET=opa_darwin_arm64_static; OUT=opa ;;
  MINGW*|MSYS*|CYGWIN*)       ASSET=opa_windows_amd64.exe;   OUT=opa.exe ;;
  *) echo "no OPA build known for $(uname -s)-$(uname -m)"; exit 1 ;;
esac

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/$ASSET" "$BASE/$ASSET"
curl -fsSL -o "$TMP/$ASSET.sha256" "$BASE/$ASSET.sha256"
expected="$(cut -d' ' -f1 "$TMP/$ASSET.sha256")"
actual="$(sha256 "$TMP/$ASSET")"
if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
  echo "SHA256 mismatch for $ASSET: expected '$expected', got '$actual'. Not installed."
  exit 1
fi
mkdir -p "$BIN_DIR"
install -m 0755 "$TMP/$ASSET" "$BIN_DIR/$OUT"
echo "OPA $VERSION installed at $BIN_DIR/$OUT (sha256 $actual)"
