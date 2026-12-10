#!/usr/bin/env bash
# End-to-end smoke test for OpenTDF Platform with authentik + Claims ERS.
#
# Demonstrates:
#   1. OIDC discovery + JWKS from authentik, republished by OpenTDF well-known config
#   2. Signed JWT access tokens with custom authorization claims (department, groups)
#   3. Policy provisioning via otdfctl as opentdf-admin
#   4. TDF encryption with an attribute requirement (department=finance)
#   5. Authorized decrypt succeeding for alice (department=finance)
#   6. Unauthorized decrypt failing for bob (department=marketing)
#
# Prerequisites:
#   - docker compose -f examples/idp/authentik/docker-compose.yaml up -d
#   - go run ./service migrate --config-file examples/idp/authentik/opentdf-authentik.yaml
#   - go run ./service start   --config-file examples/idp/authentik/opentdf-authentik.yaml
#   - curl, jq, base64, and go (or OTDFCTL=/path/to/otdfctl)

set -euo pipefail

AUTHENTIK_URL="${AUTHENTIK_URL:-http://localhost:9000}"
AUTHENTIK_ISSUER="${AUTHENTIK_ISSUER:-${AUTHENTIK_URL}/application/o/opentdf/}"
OPENTDF_HOST="${OPENTDF_HOST:-http://localhost:8080}"
CLIENT_ID="${CLIENT_ID:-opentdf}"
NAMESPACE="${NAMESPACE:-demo.opentdf.io}"
ATTR_NAME="${ATTR_NAME:-department}"
ATTR_VALUE="${ATTR_VALUE:-finance}"
ATTR_FQN="https://${NAMESPACE}/attr/${ATTR_NAME}/value/${ATTR_VALUE}"

# Local development app-password tokens defined in blueprints/opentdf-blueprint.yaml.
ADMIN_USER="${ADMIN_USER:-opentdf-admin}"
ADMIN_TOKEN="${ADMIN_TOKEN:-opentdf-admin-secret}"
ALICE_USER="${ALICE_USER:-alice}"
ALICE_TOKEN="${ALICE_TOKEN:-alice-secret}"
BOB_USER="${BOB_USER:-bob}"
BOB_TOKEN="${BOB_TOKEN:-bob-secret}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required command '$1' not found in PATH" >&2
    exit 1
  fi
}

require_cmd curl
require_cmd jq
require_cmd base64

b64() {
  printf '%s' "$1" | base64 | tr -d '\n'
}

make_creds_json() {
  local user="$1"
  local token="$2"
  local secret
  secret="$(b64 "${user}:${token}")"
  jq -cn \
    --arg cid "$CLIENT_ID" \
    --arg csec "$secret" \
    '{clientId: $cid, clientSecret: $csec, scopes: ["openid", "profile", "opentdf"]}'
}

decode_jwt_payload() {
  local payload
  payload="$(printf '%s' "$1" | cut -d'.' -f2 | tr '_-' '/+')"
  case $(( ${#payload} % 4 )) in
    2) payload="${payload}==" ;;
    3) payload="${payload}=" ;;
  esac
  printf '%s' "$payload" | base64 -d 2>/dev/null || printf '%s' "$payload" | base64 -D
}

wait_for_url() {
  local label="$1"
  local url="$2"
  local attempts="${3:-30}"
  for i in $(seq 1 "$attempts"); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    if [ "$i" -eq "$attempts" ]; then
      echo "ERROR: timed out waiting for ${label} at ${url}" >&2
      exit 1
    fi
    sleep 2
  done
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ -n "${OTDFCTL:-}" ]; then
  OTDFCTL_BIN="$OTDFCTL"
else
  require_cmd go
  REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
  OTDFCTL_BIN="${TMP_DIR}/otdfctl"
  echo "==> Building otdfctl..."
  (cd "${REPO_ROOT}/otdfctl" && go build -o "$OTDFCTL_BIN" .)
fi

echo "==> 1. Verifying authentik OIDC discovery and JWKS..."
DISCOVERY_URL="${AUTHENTIK_ISSUER}.well-known/openid-configuration"
wait_for_url "authentik OIDC discovery" "$DISCOVERY_URL" 45
DISCOVERY_JSON="$(curl -fsS "$DISCOVERY_URL")"
DISCOVERED_ISSUER="$(printf '%s' "$DISCOVERY_JSON" | jq -r '.issuer')"
JWKS_URI="$(printf '%s' "$DISCOVERY_JSON" | jq -r '.jwks_uri')"
TOKEN_ENDPOINT="$(printf '%s' "$DISCOVERY_JSON" | jq -r '.token_endpoint')"
echo "    issuer:         ${DISCOVERED_ISSUER}"
echo "    jwks_uri:       ${JWKS_URI}"
echo "    token_endpoint: ${TOKEN_ENDPOINT}"

JWKS_KEY_COUNT="$(curl -fsS "$JWKS_URI" | jq '.keys | length')"
if [ "$JWKS_KEY_COUNT" -lt 1 ]; then
  echo "ERROR: expected at least 1 public key at ${JWKS_URI} (check asymmetric signing_key on OAuth2 provider)" >&2
  exit 1
fi
echo "    jwks keys:      ${JWKS_KEY_COUNT}"

echo "==> 2. Verifying OpenTDF well-known configuration..."
OPENTDF_WK_URL="${OPENTDF_HOST}/.well-known/opentdf-configuration"
wait_for_url "OpenTDF well-known" "$OPENTDF_WK_URL" 30
PLATFORM_ISSUER="$(curl -fsS "$OPENTDF_WK_URL" | jq -r '.platform_issuer')"
echo "    platform_issuer: ${PLATFORM_ISSUER}"
if [ "$PLATFORM_ISSUER" != "$DISCOVERED_ISSUER" ]; then
  echo "ERROR: platform_issuer (${PLATFORM_ISSUER}) does not match authentik issuer (${DISCOVERED_ISSUER})" >&2
  exit 1
fi

echo "==> 3. Inspecting authentik JWT claims for alice and bob..."
fetch_token() {
  local user="$1"
  local token="$2"
  local secret
  secret="$(b64 "${user}:${token}")"
  curl -fsS -X POST "$TOKEN_ENDPOINT" \
    -u "${CLIENT_ID}:${secret}" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-urlencode "grant_type=client_credentials" \
    --data-urlencode "scope=openid profile opentdf" \
    | jq -r '.access_token'
}

ALICE_JWT="$(fetch_token "$ALICE_USER" "$ALICE_TOKEN")"
ALICE_CLAIMS="$(decode_jwt_payload "$ALICE_JWT")"
echo "    alice claims: $(printf '%s' "$ALICE_CLAIMS" | jq -c '{iss, aud, sub, preferred_username, groups, department}')"

BOB_JWT="$(fetch_token "$BOB_USER" "$BOB_TOKEN")"
BOB_CLAIMS="$(decode_jwt_payload "$BOB_JWT")"
echo "    bob claims:   $(printf '%s' "$BOB_CLAIMS" | jq -c '{iss, aud, sub, preferred_username, groups, department}')"

ADMIN_CREDS="$(make_creds_json "$ADMIN_USER" "$ADMIN_TOKEN")"
ALICE_CREDS="$(make_creds_json "$ALICE_USER" "$ALICE_TOKEN")"
BOB_CREDS="$(make_creds_json "$BOB_USER" "$BOB_TOKEN")"

echo "==> 4. Registering local KAS and provisioning policy as ${ADMIN_USER}..."
KAS_ID="$("$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
  policy kas-registry list --json \
  | jq -r --arg uri "$OPENTDF_HOST" '.keyAccessServers[]? | select(.uri == $uri) | .id' | head -n 1)"

if [ -z "$KAS_ID" ]; then
  KAS_ID="$("$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
    policy kas-registry create --uri "$OPENTDF_HOST" --name local-kas --json | jq -r '.id')"
  echo "    registered local KAS ${OPENTDF_HOST} (${KAS_ID})"
else
  echo "    reusing registered KAS ${OPENTDF_HOST} (${KAS_ID})"
fi

NS_ID="$("$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
  policy namespaces list --json \
  | jq -r --arg name "$NAMESPACE" '.namespaces[]? | select(.name == $name) | .id' | head -n 1)"

if [ -z "$NS_ID" ]; then
  NS_ID="$("$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
    policy namespaces create --name "$NAMESPACE" --json | jq -r '.id')"
  echo "    created namespace ${NAMESPACE} (${NS_ID})"
else
  echo "    reusing namespace ${NAMESPACE} (${NS_ID})"
fi

ATTR_VAL_ID="$("$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
  policy attributes list --json \
  | jq -r --arg fqn "$ATTR_FQN" '.attributes[]?.values[]? | select(.fqn == $fqn) | .id' | head -n 1)"

if [ -z "$ATTR_VAL_ID" ]; then
  ATTR_VAL_ID="$("$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
    policy attributes create \
      --namespace "$NS_ID" \
      --name "$ATTR_NAME" \
      --rule ANY_OF \
      --value "$ATTR_VALUE" \
      --json | jq -r '.values[0].id')"
  echo "    created attribute ${ATTR_FQN} (value id: ${ATTR_VAL_ID})"
else
  echo "    reusing attribute ${ATTR_FQN} (value id: ${ATTR_VAL_ID})"
fi

EXISTING_SM="$("$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
  policy subject-mappings list --json \
  | jq -r --arg vid "$ATTR_VAL_ID" '.subjectMappings[]? | select(.attributeValue.id == $vid) | .id' | head -n 1)"

if [ -z "$EXISTING_SM" ]; then
  "$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ADMIN_CREDS" \
    policy subject-mappings create \
      --attribute-value-id "$ATTR_VAL_ID" \
      --action read \
      --subject-condition-set-new '[{
        "condition_groups": [{
          "boolean_operator": 1,
          "conditions": [{
            "subject_external_selector_value": ".department",
            "operator": 1,
            "subject_external_values": ["finance"]
          }]
        }]
      }]' --json >/dev/null
  echo "    created subject mapping: .department IN [\"finance\"] -> read on ${ATTR_FQN}"
else
  echo "    reusing subject mapping (${EXISTING_SM})"
fi

echo "==> 5. Encrypting sample payload with ${ATTR_FQN} as ${ALICE_USER}..."
PLAINTEXT="Quarterly financial forecast — restricted to finance department."
printf '%s' "$PLAINTEXT" > "${TMP_DIR}/secret.txt"
"$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ALICE_CREDS" \
  encrypt "${TMP_DIR}/secret.txt" \
  --attr "$ATTR_FQN" \
  --out "${TMP_DIR}/secret.txt.tdf"

echo "==> 6. Decrypting as ${ALICE_USER} (department=finance) — expecting SUCCESS..."
"$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$ALICE_CREDS" \
  decrypt "${TMP_DIR}/secret.txt.tdf" \
  --out "${TMP_DIR}/decrypted-alice.txt"

DECRYPTED="$(cat "${TMP_DIR}/decrypted-alice.txt")"
if [ "$DECRYPTED" != "$PLAINTEXT" ]; then
  echo "ERROR: decrypted content did not match plaintext" >&2
  exit 1
fi
echo "    PASS: ${ALICE_USER} decrypted payload successfully."

echo "==> 7. Decrypting as ${BOB_USER} (department=marketing) — expecting DENIAL..."
if "$OTDFCTL_BIN" --host "$OPENTDF_HOST" --with-client-creds "$BOB_CREDS" \
  decrypt "${TMP_DIR}/secret.txt.tdf" \
  --out "${TMP_DIR}/decrypted-bob.txt" >/dev/null 2>&1; then
  echo "ERROR: expected decrypt to be denied for ${BOB_USER}, but it succeeded!" >&2
  exit 1
fi
echo "    PASS: ${BOB_USER} was denied decrypt as expected."

echo ""
echo "All checks passed: OpenTDF Platform authenticated and authorized via authentik + Claims ERS."
