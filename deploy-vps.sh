#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker install karanawa..."
  curl -fsSL https://get.docker.com | sh
fi
docker compose up -d --build
echo "SMART SECURITY PATROL publish una. Browser eke open karanna: http://SERVER-IP:8787"
echo "Data backup: data/db.json file eka copy karala thiyaganna."
