# Fetch a token once, before polling: authentication failures are not readiness failures.
get_access_token() {
  local response
  response=$(curl --fail --silent --show-error --max-time 5 \
    -X POST -H "Content-Type: application/x-www-form-urlencoded" \
    -d "client_id=$CLIENT_ID" \
    -d "client_secret=$CLIENT_SECRET" \
    -d "grant_type=client_credentials" \
    "$TOKEN_ENDPOINT") || return

  jq -er '.access_token | select(type == "string" and length > 0)' <<< "$response"
}

# Retry the policy's actual assertions until they pass or the deadline expires.
# The assertion function receives the maximum duration of its grpcurl request.
# Chain assertions with && because Bash disables errexit inside this condition.
wait_for_policy() {
  local timeout=$1
  local assertion=$2
  local deadline=$((SECONDS + timeout))
  local remaining request_timeout last_failure

  while (( (remaining = deadline - SECONDS) > 0 )); do
    request_timeout=$remaining
    if (( request_timeout > 5 )); then
      request_timeout=5
    fi
    if last_failure=$("$assertion" "$request_timeout" 2>&1); then
      return 0
    fi
    if (( SECONDS < deadline )); then
      sleep 1
    fi
  done

  printf 'Timed out after %s seconds waiting for %s. Last failure:\n%s\n' \
    "$timeout" "$assertion" "$last_failure" >&2
  return 1
}
