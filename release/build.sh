#!/usr/bin/env bash
# Builds linux-amd64-casaos-user-service-<version>.tar.gz (same layout as the upstream release asset).
#
# Local, reproducible (this is how it is verified):
#   docker run --rm --platform linux/amd64 -v "$PWD":/src -v "$(git rev-parse --git-common-dir)":"$(git rev-parse --git-common-dir)":ro -w /src golang:1 release/build.sh
# (the extra mount is only needed for git worktrees, so the commit hash and timestamp can be read)
# CI runs the same script after actions/setup-go. Output: dist/<tarball> and dist/<tarball>.sha256
#
# Needs: Go (the go.mod "go" line is 1.26.0; GOTOOLCHAIN pins 1.26.12), network (go generate and modules), git, GNU tar.
# No cloud-drive OAuth credentials are involved in this service.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

VERSION="${1:-$(cat release/VERSION)}" # e.g. v0.4.18
NAME="linux-amd64-casaos-user-service-${VERSION}.tar.gz"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.12}"
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 # all deps are pure Go (glebarez/sqlite), so a static binary needs no C toolchain

tar --version | grep -q 'GNU tar' || { echo "GNU tar required" >&2; exit 1; }

git() { command git -c safe.directory='*' "$@"; }
COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
[[ "${COMMIT}" != unknown ]] || echo "warning: no git metadata, build is not reproducible" >&2
DATE="$(date -u -d "@${EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"

# the generated API code is not checked in
go generate

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
cp -a build "${STAGE}/build"

go build -trimpath -buildvcs=false \
	-tags "musl netgo osusergo" \
	-ldflags "-s -w -extldflags '-static' -X main.commit=${COMMIT} -X main.date=${DATE}" \
	-o "${STAGE}/build/sysroot/usr/bin/casaos-user-service" .

# the binary reports common/version.go: it must match the release version
[[ "$("${STAGE}/build/sysroot/usr/bin/casaos-user-service" -v)" == "${VERSION}" ]] || { echo "common/version.go does not match ${VERSION}" >&2; exit 1; }

mkdir -p dist
(
	cd "${STAGE}"
	# files and symlinks only, no directory entries - same as upstream's goreleaser archive
	{
		find build \( -type f -o -type l \) ! -name casaos-user-service | LC_ALL=C sort
		echo build/sysroot/usr/bin/casaos-user-service # last, like upstream
	} |
		tar --no-recursion --owner=0 --group=0 --numeric-owner --mtime="@${EPOCH}" -T - -cf - | gzip -9n
) >"dist/${NAME}"

(cd dist && sha256sum "${NAME}" >"${NAME}.sha256")
echo "built dist/${NAME}"
