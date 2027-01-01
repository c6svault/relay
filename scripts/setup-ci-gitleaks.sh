#!/usr/bin/env bash
# Install only the checksum-pinned scanner into this job's disposable directory.
set -euo pipefail
: "${RUNNER_TEMP:?requires job-owned temporary storage}"
: "${GITHUB_PATH:?requires the Actions path file}"
version=8.30.1
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)
    archive="gitleaks_${version}_linux_x64.tar.gz"
    digest=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
  Linux/aarch64|Linux/arm64)
    archive="gitleaks_${version}_linux_arm64.tar.gz"
    digest=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
  *) printf '%s\n' 'Unsupported CI scanner platform' >&2; exit 1 ;;
esac
folder=$(mktemp -d "$RUNNER_TEMP/c6s-gitleaks.XXXXXX")
trap 'rm -rf "$folder"' EXIT
trap 'exit 1' INT TERM
curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error \
  --connect-timeout 15 --max-time 60 --retry 2 --retry-delay 1 \
  --output "$folder/archive.tar.gz" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${version}/${archive}"
printf '%s  %s\n' "$digest" "$folder/archive.tar.gz" | sha256sum --check --status
tar -xzf "$folder/archive.tar.gz" -C "$folder" gitleaks
chmod 0755 "$folder/gitleaks"
test "$("$folder/gitleaks" version)" = "$version"
rm "$folder/archive.tar.gz"
printf '%s\n' "$folder" >> "$GITHUB_PATH"
trap - EXIT INT TERM
