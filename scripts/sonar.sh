#!/usr/bin/env bash
# Local SonarQube Community Edition analysis, for the tool comparison (not part of CI).
# Usage: SONAR_PASSWORD=... scripts/sonar.sh <source-dir> <project-key> <summary-file>
#   e.g. SONAR_PASSWORD='choose-a-local-password' scripts/sonar.sh . react-sast-after reports/sonar.json
# Starts SonarQube from docker-compose.sonar.yml if needed, analyses <source-dir>/apps and writes a JSON summary.
set -euo pipefail

SRC="$(cd "${1:?source dir}" && pwd)"
KEY="${2:?project key}"
OUT="${3:?summary file}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
HOST="http://localhost:9000"
# Password for the local, throwaway admin account. Never commit it; pass it in the environment.
SONAR_PASSWORD="${SONAR_PASSWORD:?set SONAR_PASSWORD (min. 12 characters) for the local SonarQube admin}"
# A fresh SonarQube instance ships with this documented default login and forces a change on first use.
FIRST_RUN_LOGIN="admin:admin"
ADMIN_LOGIN="admin:${SONAR_PASSWORD}"

docker compose -f "$HERE/docker-compose.sonar.yml" up -d >/dev/null

echo "waiting for SonarQube..."
for _ in $(seq 1 120); do
  status="$(curl -fs "$HOST/api/system/status" 2>/dev/null | jq -r .status 2>/dev/null || true)"
  [ "$status" = "UP" ] && break
  sleep 3
done
[ "$status" = "UP" ] || { echo "SonarQube did not start" >&2; exit 1; }

# First start only: replace the default password. Fails harmlessly afterwards.
curl -s -u "$FIRST_RUN_LOGIN" -X POST "$HOST/api/users/change_password" \
  -d login=admin -d previousPassword=admin --data-urlencode "password=$SONAR_PASSWORD" >/dev/null || true

TOKEN="$(curl -fs -u "$ADMIN_LOGIN" -X POST "$HOST/api/user_tokens/generate" -d "name=scan-$KEY-$RANDOM" | jq -r .token)" || {
  echo "could not authenticate with SONAR_PASSWORD. If this SonarQube volume was created with another password, reset it:" >&2
  echo "  docker compose -f docker-compose.sonar.yml down -v" >&2
  exit 1
}

docker run --rm -v "$SRC:/usr/src" -w /usr/src sonarsource/sonar-scanner-cli \
  -Dsonar.host.url=http://host.docker.internal:9000 -Dsonar.token="$TOKEN" \
  -Dsonar.projectKey="$KEY" -Dsonar.projectName="$KEY" \
  -Dsonar.sources=apps -Dsonar.exclusions='**/node_modules/**,**/dist/**,**/*.test.ts' -Dsonar.scm.disabled=true \
  -Dsonar.working.directory=/tmp/.scannerwork -Dsonar.qualitygate.wait=true >/tmp/sonar-scan.log 2>&1 || {
    # A failing quality gate exits non-zero; that is a result, not an error. Real failures show in the log.
    grep -q "QUALITY GATE STATUS" /tmp/sonar-scan.log || { tail -20 /tmp/sonar-scan.log >&2; exit 1; }
  }

api() { curl -fs -H "Authorization: Bearer $TOKEN" "$HOST$1"; }
issues() { api "/api/issues/search?componentKeys=$KEY&types=$1&ps=1&resolved=false" | jq .total; }
measure() { api "/api/measures/component?component=$KEY&metricKeys=$1" | jq -r ".component.measures[0].value // \"0\""; }

mkdir -p "$(dirname "$OUT")"
jq -n \
  --argjson vulnerabilities "$(issues VULNERABILITY)" \
  --argjson bugs "$(issues BUG)" \
  --argjson smells "$(issues CODE_SMELL)" \
  --argjson hotspots "$(api "/api/hotspots/search?project=$KEY&ps=1" | jq .paging.total)" \
  --arg security_rating "$(measure security_rating)" \
  --arg ncloc "$(measure ncloc)" \
  '{vulnerabilities:$vulnerabilities, hotspots:$hotspots, bugs:$bugs, smells:$smells, securityRating:$security_rating, ncloc:($ncloc|tonumber)}' >"$OUT"

echo "sonar summary for $KEY:"
cat "$OUT"
