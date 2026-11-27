#!/usr/bin/env bash
# Scan the module graph for advisories with zero exceptions.
# Build govulncheck with GOTOOLCHAIN=auto so upstream tool Go-version bumps
# never break local/CI GOTOOLCHAIN=local checks, then run the scan itself
# under the caller's toolchain.
set -euo pipefail
cd "$(dirname "$0")/.."
tool_dir="$(mktemp -d)"
trap 'rm -rf "$tool_dir"' EXIT
GOBIN="$tool_dir" GOTOOLCHAIN=auto go install golang.org/x/vuln/cmd/govulncheck@latest
"$tool_dir/govulncheck" ./...
