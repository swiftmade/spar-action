#!/usr/bin/env bash
# Installs pinned, checksum-verified scanners into ~/.cache/spar/tools (cached between runs).
set -euo pipefail

TOOLS="$HOME/.cache/spar/tools"
mkdir -p "$TOOLS"

case "${RUNNER_ARCH:-X64}" in
  X64) arch=x64 ;;
  ARM64) arch=arm64 ;;
  *) echo "::error::spar supports X64 and ARM64 runners, not $RUNNER_ARCH"; exit 1 ;;
esac

# name, version, url, sha256 (per architecture)
TRIVY_VERSION=0.77.0
GITLEAKS_VERSION=8.30.1
OPENGREP_VERSION=2.2.0
if [ "$arch" = x64 ]; then
  TRIVY_URL="https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
  TRIVY_SHA=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
  GITLEAKS_URL="https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
  GITLEAKS_SHA=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
  OPENGREP_URL="https://github.com/opengrep/opengrep/releases/download/v$OPENGREP_VERSION/opengrep_linux_x86"
  OPENGREP_SHA=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
else
  TRIVY_URL="https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz"
  TRIVY_SHA=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
  GITLEAKS_URL="https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz"
  GITLEAKS_SHA=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
  OPENGREP_URL="https://github.com/opengrep/opengrep/releases/download/v$OPENGREP_VERSION/opengrep_linux_aarch64"
  OPENGREP_SHA=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca
fi

fetch() { # url sha256 destination
  curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet - || { echo "::error::Checksum mismatch for $1"; rm -f "$3"; exit 1; }
}

if [ ! -x "$TOOLS/trivy" ]; then
  fetch "$TRIVY_URL" "$TRIVY_SHA" "$RUNNER_TEMP/trivy.tgz"
  tar -xzf "$RUNNER_TEMP/trivy.tgz" -C "$TOOLS" trivy
fi
if [ ! -x "$TOOLS/gitleaks" ]; then
  fetch "$GITLEAKS_URL" "$GITLEAKS_SHA" "$RUNNER_TEMP/gitleaks.tgz"
  tar -xzf "$RUNNER_TEMP/gitleaks.tgz" -C "$TOOLS" gitleaks
fi
if [ ! -x "$TOOLS/opengrep" ]; then
  fetch "$OPENGREP_URL" "$OPENGREP_SHA" "$TOOLS/opengrep"
  chmod +x "$TOOLS/opengrep"
fi

{
  echo "SPAR_TOOLS=$TOOLS"
  echo "SPAR_TRIVY_VERSION=$TRIVY_VERSION"
  echo "SPAR_GITLEAKS_VERSION=$GITLEAKS_VERSION"
  echo "SPAR_OPENGREP_VERSION=$OPENGREP_VERSION"
} >> "$GITHUB_ENV"
