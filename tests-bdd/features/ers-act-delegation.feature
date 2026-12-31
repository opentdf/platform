@ers-act-delegation
Feature: ERS RFC 8693 act delegation transformer
  The opt-in "delegation" chain transformer expands RFC 8693 "act" claims in a
  token into actor entities appended to the token's entity chain. Actors are
  Entity_Claims entities with category SUBJECT by default, so the v2 PDP only
  permits when the user and every actor are entitled.

  These scenarios use the default keycloak ERS mode: keycloak resolves the user,
  and the actor claims are resolved as-is. Entity tokens are unsigned because ERS
  reads them without verifying the signature. Each scenario starts its own
  platform because the ERS configuration differs.

  Background:
    Given a user exists with username "alice" and email "alice@opentdf.test" and the following attributes:
      | name       | value           |
      | department | ["engineering"] |

  Scenario: Delegated token emits the actor chain and the decision includes the actor
    Given a local platform with ERS chain transformers:
      """
      - name: delegation
      """
    And I submit a request to create a namespace with name "delegation.test" and reference id "ns_delegation"
    And I send a request to create an attribute with:
      | namespace_id  | name       | rule  | values                |
      | ns_delegation | department | anyOf | engineering,marketing |
    Then the response should be successful
    Given a condition group referenced as "cg_user" with an "or" operator with conditions:
      | selector_value           | operator | values      |
      | .attributes.department[] | in       | engineering |
    And a subject set referenced as "ss_user" containing the condition groups "cg_user"
    And I send a request to create a subject condition set referenced as "scs_user" containing subject sets "ss_user"
    And a condition group referenced as "cg_actor" with an "or" operator with conditions:
      | selector_value | operator | values     |
      | .sub           | in       | npe-client |
    And a subject set referenced as "ss_actor" containing the condition groups "cg_actor"
    And I send a request to create a subject condition set referenced as "scs_actor" containing subject sets "ss_actor"
    And I send a request to create a subject mapping with:
      | reference_id | attribute_value                                           | condition_set_name | standard actions | custom actions |
      | sm_user      | https://delegation.test/attr/department/value/engineering | scs_user           | read             |                |
      | sm_actor     | https://delegation.test/attr/department/value/engineering | scs_actor          | read             |                |
    Then the response should be successful
    Given an unsigned access token stored as "obo_token" with claims:
      """
      {"azp":"opentdf","preferred_username":"alice","act":{"sub":"npe-client"}}
      """
    And an unsigned access token stored as "rogue_obo_token" with claims:
      """
      {"azp":"opentdf","preferred_username":"alice","act":{"sub":"rogue-npe"}}
      """
    When I create entity chains from token "obo_token"
    Then the response should be successful
    And the entity chain should contain 3 entities
    And entity 3 in the entity chain should be a "SUBJECT" claims entity with "sub" equal to "npe-client"
    And entity 3 in the entity chain should be a "SUBJECT" claims entity with "delegation_depth" equal to "1"
    When I send a decision request for token "obo_token" for "read" action on resource "https://delegation.test/attr/department/value/engineering"
    Then the response should be successful
    And I should get a "PERMIT" decision response
    When I send a decision request for token "rogue_obo_token" for "read" action on resource "https://delegation.test/attr/department/value/engineering"
    Then the response should be successful
    And I should get a "DENY" decision response

  Scenario: Nested act beyond max_depth fails closed
    Given a local platform with ERS chain transformers:
      """
      - name: delegation
        config:
          max_depth: 1
      """
    And an unsigned access token stored as "nested_token" with claims:
      """
      {"azp":"opentdf","preferred_username":"alice","act":{"sub":"gateway-npe","act":{"sub":"npe-client"}}}
      """
    When I create entity chains from token "nested_token"
    Then the response should be unsuccessful

  Scenario: require_may_act permits an authorized actor and rejects others
    Given a local platform with ERS chain transformers:
      """
      - name: delegation
        config:
          require_may_act: true
      """
    And I submit a request to create a namespace with name "may-act.test" and reference id "ns_may_act"
    And I send a request to create an attribute with:
      | namespace_id | name       | rule  | values                |
      | ns_may_act   | department | anyOf | engineering,marketing |
    Then the response should be successful
    Given a condition group referenced as "cg_may_act" with an "or" operator with conditions:
      | selector_value           | operator | values      |
      | .attributes.department[] | in       | engineering |
      | .sub                     | in       | npe-client  |
    And a subject set referenced as "ss_may_act" containing the condition groups "cg_may_act"
    And I send a request to create a subject condition set referenced as "scs_may_act" containing subject sets "ss_may_act"
    And I send a request to create a subject mapping with:
      | reference_id | attribute_value                                        | condition_set_name | standard actions | custom actions |
      | sm_may_act   | https://may-act.test/attr/department/value/engineering | scs_may_act        | read             |                |
    Then the response should be successful
    Given an unsigned access token stored as "authorized_token" with claims:
      """
      {"azp":"opentdf","preferred_username":"alice","may_act":{"sub":"npe-client"},"act":{"sub":"npe-client"}}
      """
    And an unsigned access token stored as "unauthorized_token" with claims:
      """
      {"azp":"opentdf","preferred_username":"alice","may_act":{"sub":"other-npe"},"act":{"sub":"npe-client"}}
      """
    And an unsigned access token stored as "missing_may_act_token" with claims:
      """
      {"azp":"opentdf","preferred_username":"alice","act":{"sub":"npe-client"}}
      """
    When I create entity chains from token "authorized_token"
    Then the response should be successful
    And the entity chain should contain 3 entities
    When I send a decision request for token "authorized_token" for "read" action on resource "https://may-act.test/attr/department/value/engineering"
    Then the response should be successful
    And I should get a "PERMIT" decision response
    When I create entity chains from token "unauthorized_token"
    Then the response should be unsuccessful
    When I try a decision request for token "unauthorized_token" for "read" action on resource "https://may-act.test/attr/department/value/engineering"
    Then the response should be unsuccessful
    When I create entity chains from token "missing_may_act_token"
    Then the response should be unsuccessful

  Scenario: Delegation is off by default and act claims are ignored
    Given an empty local platform
    And I submit a request to create a namespace with name "no-delegation.test" and reference id "ns_no_delegation"
    And I send a request to create an attribute with:
      | namespace_id     | name       | rule  | values                |
      | ns_no_delegation | department | anyOf | engineering,marketing |
    Then the response should be successful
    Given a condition group referenced as "cg_no_delegation" with an "or" operator with conditions:
      | selector_value           | operator | values      |
      | .attributes.department[] | in       | engineering |
    And a subject set referenced as "ss_no_delegation" containing the condition groups "cg_no_delegation"
    And I send a request to create a subject condition set referenced as "scs_no_delegation" containing subject sets "ss_no_delegation"
    And I send a request to create a subject mapping with:
      | reference_id     | attribute_value                                              | condition_set_name | standard actions | custom actions |
      | sm_no_delegation | https://no-delegation.test/attr/department/value/engineering | scs_no_delegation  | read             |                |
    Then the response should be successful
    Given an unsigned access token stored as "rogue_obo_token" with claims:
      """
      {"azp":"opentdf","preferred_username":"alice","act":{"sub":"rogue-npe"}}
      """
    When I create entity chains from token "rogue_obo_token"
    Then the response should be successful
    And the entity chain should contain 2 entities
    And the entity chain should not contain claims entities
    When I send a decision request for token "rogue_obo_token" for "read" action on resource "https://no-delegation.test/attr/department/value/engineering"
    Then the response should be successful
    And I should get a "PERMIT" decision response
