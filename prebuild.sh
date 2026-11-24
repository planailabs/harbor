#!/usr/bin/env bash
#
# Fill the xzar cache with what CI is about to need: the dev shell every job
# runs in, the runner image itself, and the Rust packages, which the flake
# check would otherwise build again.
#
# Needs XZAR_TOKEN, which only protected pipelines get — an unprotected
# branch skips the job rather than failing it.
set -euo pipefail

cd "$(dirname "$0")"

if [ -z "${XZAR_TOKEN:-}" ]; then
  echo "XZAR_TOKEN is not set; skipping the cache prebuild."
  echo "That is expected on a pipeline without protected variables."
  exit 0
fi

xzar config add-server planai https://xzar.plan.ai "$XZAR_TOKEN"

upload() {
  # The cache refuses now and then under load; the job is cheap to retry and
  # expensive to lose.
  while ! xzar --server planai upload --pin "$1" --desc "$(readlink -f "$2")" --leave-after-abandon 1m "$2"; do true; done
}

build() {
  # A cold `harbor-server` build prints nothing for 30-60 minutes, and GitLab
  # fails a running job that sends no trace updates for ~30 minutes
  # (`failure_reason: no_updates_running`). Pipeline 3621 / job 9029 died that
  # way in the middle of the harbor-server derivation with no failing command,
  # so keep the trace alive while the build runs.
  local heartbeat
  ( while sleep 60; do
      printf '[heartbeat] nix build .#%s still running after %ss\n' "$1" "$SECONDS"
    done ) &
  heartbeat=$!
  local status=0
  nix build ".#$1" -o "result-$2" || status=$?
  kill "$heartbeat" 2>/dev/null || true
  wait "$heartbeat" 2>/dev/null || true
  if [ "$status" -ne 0 ]; then
    return "$status"
  fi
  upload "harbor/$2" "result-$2"
  rm -f "result-$2"
}

build devShells.x86_64-linux.default devshell
build image image
build harbor-server server
build harbor-proxy proxy
build harbor-mocks mocks
