@authorization @hierarchy-value-position
Feature: Explicit hierarchy position on attribute value create
  CreateAttributeValue accepts an optional 0-based position for HIERARCHY
  definitions (0 is the highest rank). Without a position the new value is
  appended at the lowest rank. The position decides the value's rank in
  hierarchy decisioning.

  Background:
    Given a user exists with username "alice" and email "alice@example.com" and the following attributes:
      | name      | value      |
      | clearance | ["secret"] |
    And an empty local platform
    And I submit a request to create a namespace with name "example.com" and reference id "ns1"
    And I send a request to create an attribute with:
      | namespace_id | name       | rule      | values            |
      | ns1          | clearance  | hierarchy | top_secret,secret |
      | ns1          | department | anyOf     | eng               |
    Then the response should be successful
    And a condition group referenced as "cg_clearance_secret" with an "or" operator with conditions:
      | selector_value           | operator | values |
      | .attributes.clearance[]  | in       | secret |
    And a subject set referenced as "ss_clearance_secret" containing the condition groups "cg_clearance_secret"
    And I send a request to create a subject condition set referenced as "scs_clearance_secret" containing subject sets "ss_clearance_secret"
    And I send a request to create a subject mapping with:
      | reference_id        | attribute_value                                  | condition_set_name   | standard actions | custom actions |
      | sm_clearance_secret | https://example.com/attr/clearance/value/secret  | scs_clearance_secret | read             |                |
    Then the response should be successful
    And there is a "user_name" subject entity with value "alice" and referenced as "alice"

  Scenario: A value created at a position is ranked there
    When I send a request to create the attribute value "elevated" on attribute "https://example.com/attr/clearance" at position 1
    Then the response should be successful
    And the attribute "https://example.com/attr/clearance" should have values in order "top_secret,elevated,secret"
    When I send a decision request for entity chain "alice" for "read" action on resource "https://example.com/attr/clearance/value/elevated"
    Then the response should be successful
    And I should get a "DENY" decision response

  Scenario: A value created without a position is appended at the lowest rank
    When I send a request to create the attribute value "public" on attribute "https://example.com/attr/clearance"
    Then the response should be successful
    And the attribute "https://example.com/attr/clearance" should have values in order "top_secret,secret,public"
    When I send a decision request for entity chain "alice" for "read" action on resource "https://example.com/attr/clearance/value/public"
    Then the response should be successful
    And I should get a "PERMIT" decision response

  Scenario: A value can be created at the highest rank
    When I send a request to create the attribute value "compartmented" on attribute "https://example.com/attr/clearance" at position 0
    Then the response should be successful
    And the attribute "https://example.com/attr/clearance" should have values in order "compartmented,top_secret,secret"

  Scenario: A position past the end is rejected
    When I send a request to create the attribute value "too_far" on attribute "https://example.com/attr/clearance" at position 3
    Then the response should be unsuccessful
    And the attribute "https://example.com/attr/clearance" should have values in order "top_secret,secret"

  Scenario: A negative position is rejected
    When I send a request to create the attribute value "negative" on attribute "https://example.com/attr/clearance" at position -1
    Then the response should be unsuccessful
    And the attribute "https://example.com/attr/clearance" should have values in order "top_secret,secret"

  Scenario: A position on a non-hierarchy definition is rejected
    When I send a request to create the attribute value "hr" on attribute "https://example.com/attr/department" at position 0
    Then the response should be unsuccessful
    And the attribute "https://example.com/attr/department" should have values in order "eng"
