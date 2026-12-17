#!/bin/sh
# shellcheck disable=SC2029 # remote commands are built locally on purpose
# Mirror a GitHub release's static agent binaries on
# https://distroproof.com/dl/agent/<version>/ (with latest.txt).
#
#   scripts/publish-site.sh [--no-latest] VERSION
#   scripts/publish-site.sh --set-latest VERSION
#
# Downloads distroproof-agent-<target>.tar.gz and SHA256SUMS from the
# release vVERSION of github.com/Distroproof/agent (the files the release
# workflow built), verifies them, uploads them to a staging folder on the web
# server and publishes them with the root helper distroproof-agent-publish
# (scripts/server/), which verifies every checksum again, refuses to
# overwrite a published version and switches latest.txt atomically. The
# mirror therefore serves the release's exact bytes.
#
# Environment: DISTROPROOF_PUBLISH_HOST (ssh alias, default burncodeMain2),
# DISTROPROOF_PUBLISH_SUDO_ITEM (macOS keychain service holding the sudo
# password, default burncodeNew-sudo). The password goes to sudo over stdin;
# it is never printed.
set -eu

HOST="${DISTROPROOF_PUBLISH_HOST:-burncodeMain2}"
SUDO_ITEM="${DISTROPROOF_PUBLISH_SUDO_ITEM:-burncodeNew-sudo}"
REPO=https://github.com/Distroproof/agent
die() { echo "publish-site: $*" >&2; exit 1; }

sudo_remote() {
    # $1: remote command run as root.
    security find-generic-password -s "$SUDO_ITEM" -w |
        ssh "$HOST" "sudo -S -p '' $1"
}

if [ "${1:-}" = "--set-latest" ]; then
    [ $# -eq 2 ] || die "usage: $0 --set-latest VERSION"
    sudo_remote "/usr/local/bin/distroproof-agent-publish --set-latest '$2'"
    exit 0
fi
latest_flag=""
if [ "${1:-}" = "--no-latest" ]; then latest_flag=" --no-latest"; shift; fi
[ $# -eq 1 ] || die "usage: $0 [--no-latest] VERSION"
version="$1"
case "$version" in *[!0-9A-Za-z.+-]* | "") die "invalid version: $version" ;; esac

dist=$(mktemp -d)
trap 'rm -rf "$dist"' EXIT
curl -fsSL --retry 3 -o "$dist/SHA256SUMS" "$REPO/releases/download/v$version/SHA256SUMS" ||
    die "release v$version has no SHA256SUMS"
files=$(awk '{ sub(/^\*/, "", $2); print $2 }' "$dist/SHA256SUMS")
for f in $files; do
    case "$f" in distroproof-agent-*.tar.gz) ;; *) die "unexpected file in SHA256SUMS: $f" ;; esac
    curl -fsSL --retry 3 -o "$dist/$f" "$REPO/releases/download/v$version/$f" || die "download of $f failed"
done
(cd "$dist" && shasum -a 256 -c SHA256SUMS) || die "checksum verification failed"

staging="distroproof-agent-staging-$version-$$"
ssh "$HOST" "mkdir -m 0700 ~/$staging"
# shellcheck disable=SC2086 # $files is a list of plain release file names
(cd "$dist" && scp -q SHA256SUMS $files "$HOST:$staging/")
status=0
sudo_remote "/usr/local/bin/distroproof-agent-publish '$version' \"\$HOME/$staging\"$latest_flag" || status=$?
ssh "$HOST" "rm -rf ~/$staging"
[ "$status" -eq 0 ] || die "publishing failed (exit $status)"

curl -fsS "https://distroproof.com/dl/agent/$version/SHA256SUMS" >/dev/null &&
    echo "https://distroproof.com/dl/agent/$version/ is live (latest: $(curl -fsS https://distroproof.com/dl/agent/latest.txt))"
