#!/usr/bin/env bash
# Passive DAST: starts the server and client images and runs the OWASP ZAP baseline scan against each.
# Usage: scripts/dast.sh <server-image> <client-image>
# Writes reports/zap-server.json, reports/zap-client.json (+ .html). Used by CI and for local before/after runs.
set -euo pipefail

SERVER_IMAGE="${1:?server image}"
CLIENT_IMAGE="${2:?client image}"
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy:2.17.1"

mkdir -p reports
chmod 777 reports # the ZAP container runs as a different uid

cleanup() { docker rm -f dast-server dast-client >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

docker run -d --name dast-server -e JWT_SECRET="$(openssl rand -hex 32)" -P "$SERVER_IMAGE" >/dev/null
docker run -d --name dast-client -P "$CLIENT_IMAGE" >/dev/null

# Returns the first published host port of container $1 that answers HTTP on path $2.
# (A base image can EXPOSE ports the app does not listen on, e.g. nginx exposes 80.)
find_url() {
  local name="$1" path="$2" port
  for _ in $(seq 1 40); do
    for port in $(docker port "$name" | sed 's/.*://' | sort -u); do
      if curl -fs -o /dev/null "http://127.0.0.1:$port$path"; then
        echo "http://127.0.0.1:$port$path"
        return 0
      fi
    done
    sleep 1
  done
  echo "no port of $name answered on $path" >&2
  return 1
}

SERVER_URL="$(find_url dast-server /api/comments)"
CLIENT_URL="$(find_url dast-client /)"

scan() {
  local name="$1" url="$2"
  # -I: do not fail on warnings. Exit code 1/2 only mean "alerts found".
  docker run --rm --network host -v "$PWD/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap-baseline.py -t "$url" -J "zap-$name.json" -r "zap-$name.html" -I -m 1 >/dev/null || true
  echo "zap-$name: $(jq '[.site[].alerts[]] | length' "reports/zap-$name.json") alerts"
}

scan server "$SERVER_URL"
scan client "$CLIENT_URL"
