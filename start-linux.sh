#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
export HOST=${HOST:-0.0.0.0}
export PORT=${PORT:-8787}
echo "SMART SECURITY PATROL start wenawa: http://localhost:8787"
exec node server.js
