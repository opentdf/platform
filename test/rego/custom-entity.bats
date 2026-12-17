#!/usr/bin/env bats

load helpers

# Set up environment variables or any required setup
setup() {
  export BATS_LIB_PATH="${BATS_LIB_PATH}:/usr/lib"
  bats_load_library bats-support
  bats_load_library bats-assert
  bats_load_library bats-file
  bats_load_library bats-detik/detik.bash
  export BASE_URL="localhost:8080"
  export CLIENT_ID="opentdf"
  export CLIENT_SECRET="secret"
  export TOKEN_ENDPOINT="http://localhost:8888/auth/realms/opentdf/protocol/openid-connect/token"
}

assert_custom_entitlements() {
  run grpcurl -max-time "$1" -H "Authorization: Bearer $ACCESS_TOKEN" \
    -d "$JSON_BODY" \
    "$BASE_URL" authorization.AuthorizationService/GetEntitlements

  assert_success &&
    assert_output --partial "https://scenario.com/attr/working_group/value/blue" &&
    assert_output --partial "https://example.com/attr/attr1/value/value1" &&
    assert_output --partial "https://example.net/attr/attr1/value/value1" &&
    assert_output --partial "\"entityId\": \"custom-rego\""
}

@test "Get client's credentials and call AuthorizationService.GetEntitlements" {
  # Get access token
  run get_access_token
  assert_success
  ACCESS_TOKEN=$output

  # Step 2: Call AuthorizationService.GetEntitlements
  JSON_BODY=$(cat <<EOF
{
  "entities": [
    {
      "id": "custom-rego",
      "client_id": "opentdf"
    }
  ]
}
EOF
)

  wait_for_policy 30 assert_custom_entitlements
}
