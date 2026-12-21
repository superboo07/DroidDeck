#!/usr/bin/env bash
# **Runs on the host, before the container exists** (devcontainer.json's
# initializeCommand -- VS Code, the devcontainer CLI and claude.sh alike).
#
# 1. The image is built here, with a plain `podman build` (rootless, as you),
#    and the container config only names it. The dev container tooling never
#    builds it: its generated Dockerfile-with-features build lives outside the
#    build context (Docker's buildx bake refuses it outright), and a plain build
#    of this directory is the same on every engine. Layer caching keeps it
#    quick when nothing changed; "Rebuild Container" runs it again.
#    CLAUDE_CODE_VERSION in the host environment (stable, latest -- the
#    default -- or a version) picks Claude Code. **A channel is resolved to its
#    current version number here**, and that number is the build arg: with the
#    channel name as the arg the layer's cache key never changed, so the image
#    kept whichever release was current at the first build, forever. A new
#    release now rebuilds that layer (and only the ones after it) on the next
#    start; offline, the channel name is passed and the cached layer is kept.
#
# 2. The host's global git identity -- user.name and user.email, those two
#    values only -- is written to .devcontainer/git-identity.env (gitignored by
#    `*.env`) for apply-git-identity.sh to put into the container's own git
#    config, so nobody types it in again. **Nothing else is read from the host's
#    git config** (no signing key, no credential helper, no includes), and the
#    file is a copy of two strings, not a mount.
#
# 3. The host's local CA anchors go into the image (below), so private-CA
#    servers the host trusts are trusted in here too.
set -euo pipefail

cd "$(dirname "$0")/.."

# The plugin-data volume is mounted inside the read-only plugins bind, where
# runc cannot create its mountpoint, and Claude Code on the host can remove the
# empty directory.
mkdir -p "$HOME/.claude/skills" "$HOME/.claude/plugins/data"

if ! command -v podman >/dev/null 2>&1; then
    echo "error: this dev container is run by rootless Podman, and podman is not on PATH." >&2
    exit 1
fi

# Host identity -> workspace file. Rewritten on every start so it follows the
# host; removed when the host has none, so a stale one never lingers.
identity=.devcontainer/git-identity.env
rm -f "$identity"
if command -v git >/dev/null 2>&1; then
    for key in user.name user.email; do
        value=$(git config --global --get "$key" 2>/dev/null || true)
        if [ -n "$value" ]; then
            git config -f "$identity" "$key" "$value"
        fi
    done
fi

claude_version=${CLAUDE_CODE_VERSION:-latest}
case $claude_version in
    stable|latest)
        resolved=$(curl -fsSL --max-time 10 "https://downloads.claude.ai/claude-code-releases/$claude_version" 2>/dev/null || true)
        if [[ $resolved =~ ^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$ ]]; then
            claude_version=$resolved
        else
            echo "warning: could not look up Claude Code's '$claude_version' release; keeping the image's cached one." >&2
        fi
        ;;
esac
build_args=(--build-arg "CLAUDE_CODE_VERSION=$claude_version")

# **The host's own CA trust anchors -- public certificates, not credentials** --
# go into the image, so a server signed by a private CA (a self-hosted git
# forge, a registry) is trusted in here as it is on the host. Without them git
# fails with "server verification failed: certificate signer not trusted".
# Only the directories where an admin adds a CA are read (Debian/Ubuntu, Arch,
# Fedora), never the distro's own bundle, and only PEM certificates; each is
# copied as <name>.crt, the one extension update-ca-certificates takes. A named
# build context, so nothing is written into the workspace; empty when the host
# has no local CA, which changes nothing in the image.
host_ca=$(mktemp -d)
trap 'rm -rf "$host_ca"' EXIT
for dir in /usr/local/share/ca-certificates /etc/ca-certificates/trust-source/anchors /etc/pki/ca-trust/source/anchors; do
    [ -d "$dir" ] || continue
    while IFS= read -r -d '' cert; do
        grep -q -- '-----BEGIN CERTIFICATE-----' "$cert" 2>/dev/null || continue
        name=$(basename -- "$cert")
        name=$(printf '%s' "${name%.*}" | tr -c 'A-Za-z0-9._-' '_')
        cp -- "$cert" "$host_ca/$name.crt"
    done < <(find -L "$dir" -type f -print0 2>/dev/null)
done
build_args+=(--build-context "hostca=$host_ca")

podman build "${build_args[@]}" -t localhost/droiddeck-devcontainer:latest .devcontainer
