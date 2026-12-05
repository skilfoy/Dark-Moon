#!/usr/bin/env bash
# Load this fork without contacting a license portal or pulling images.
# Images must already be on the host (`docker load`). Data already on disk is kept.
set -euo pipefail
cd "$(dirname "$0")"

if [[ -n "${DARKMOON_LICENSE_KEY:-}" ]]; then
  echo "This install does not use a Darkmoon license key. Unset DARKMOON_LICENSE_KEY." >&2
  exit 2
fi

if [[ "${1:-}" == "--pull" ]]; then
  echo "Air-gap install refuses to pull images." >&2
  exit 2
fi

mkdir -p darkmoon-settings/full reports sessions workflows
touch darkmoon-settings/full/.airgap
echo "Air-gap layout is ready. Compose override: docker compose -f docker-compose.yml -f docker-compose.airgap.yml up -d"
echo "Command center, after the image is loaded: cd mcp && DARKMOON_DATA_DIR=\$PWD/../darkmoon-settings python -m full"
