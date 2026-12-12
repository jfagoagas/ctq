#!/usr/bin/env bash
# Writes an OpenVEX document for ctq to the given file.
#
#   GOOS=linux GOARCH=amd64 .github/scripts/openvex.sh ctq-linux.openvex.json
#
# govulncheck walks the call graph for the GOOS/GOARCH in the environment and
# says, for each known vulnerability in the Go toolchain or a module, whether
# ctq can reach the vulnerable code. openvex.jq then rewrites the document so
# grype can apply it to a syft SBOM (grype <sbom> --vex <file>).
#
# Reachability differs per platform (build tags), so generate one document per
# platform, with the same Go toolchain that builds the binary.
#
# Needs go and jq.
set -euo pipefail

out="${1:?usage: GOOS=<os> GOARCH=<arch> openvex.sh <output-file>}"
case "$out" in
  /*) ;;
  *) out="$PWD/$out" ;;
esac
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Run from the repo root, so go.mod picks the toolchain. From any other
# directory govulncheck reports the machine's default Go as the stdlib version,
# and the statements then match nothing in the SBOM.
cd "$here/../.."

# An exact version: the module proxy checksum pins the code.
# Keep in sync with the govulncheck job in ci.yml.
govulncheck_version=v1.8.0

bin="$(mktemp -d)"
trap 'rm -rf "$bin"' EXIT

# Build govulncheck for this machine, not for the target platform.
env -u GOOS -u GOARCH GOBIN="$bin" \
  go install "golang.org/x/vuln/cmd/govulncheck@$govulncheck_version"

author="ctq"
if [ -n "${GITHUB_REPOSITORY:-}" ]; then
  author="https://github.com/$GITHUB_REPOSITORY"
fi

# In openvex mode govulncheck exits 0 even when ctq is affected: the verdict is
# in the document, and grype is what fails the build.
"$bin/govulncheck" -format openvex ./... |
  jq --arg author "$author" -f "$here/openvex.jq" > "$out"
