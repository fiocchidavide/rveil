#!/usr/bin/env bash
# Fill in an opener for a release: its version and the SHA-256 of each
# binary it may download (rveil-<os>-<arch>, with .exe for Windows, in <dir>).
# The opener is share/open.sh unless open.ps1 is named.
#   scripts/render-open.sh <version> <dir> > open.sh
#   scripts/render-open.sh <version> <dir> open.ps1 > open.ps1
set -euo pipefail
version=$1 dir=$2 opener=${3:-open.sh}
repo=$(cd "$(dirname "$0")/.." && pwd)
sum() {
    if command -v shasum >/dev/null; then shasum -a 256 "$1" | cut -d' ' -f1; else sha256sum "$1" | cut -d' ' -f1; fi
}
script=$(cat "$repo/share/$opener")
script=${script//@VERSION@/$version}
for target in darwin-arm64 darwin-amd64 linux-arm64 linux-amd64 windows-arm64 windows-amd64; do
    placeholder=@SHA256_$(printf '%s' "${target//-/_}" | tr '[:lower:]' '[:upper:]')@
    binary=$dir/rveil-$target
    case $target in windows-*) binary+=.exe ;; esac
    if [ -f "$binary" ]; then
        script=${script//$placeholder/$(sum "$binary")}
    else
        script=${script//$placeholder/missing}
    fi
done
printf '%s\n' "$script"
