@authorization @subject-condition-case-fold
Feature: Subject-condition case folding
  The authorization service compares string claims against subject-condition
  values exactly by default. Setting authorization subject_condition_case to
  "fold" folds ASCII letters on both sides, so a claim "ENGINEERING" satisfies
  a condition value "engineering". Non-ASCII characters still have to match
  exactly under "fold", so look-alikes such as U+017F (long s) do not fold to
  "s".

  Scenario: Exact matching (default) denies a claim that differs only in case
    Given a local platform with platform template "cukes/resources/platform.claims_ers.template" and keycloak template "cukes/resources/keycloak_base.template"
    And I submit a request to create a namespace with name "case-exact.test" and reference id "ns_case"
    And I send a request to create an attribute with:
      | namespace_id | name       | rule  | values                |
      | ns_case      | department | anyOf | engineering,marketing |
    Then the response should be successful
    Given a condition group referenced as "cg_case" with an "or" operator with conditions:
      | selector_value | operator | values      |
      | .department    | in       | engineering |
    And a subject set referenced as "ss_case" containing the condition groups "cg_case"
    And I send a request to create a subject condition set referenced as "scs_case" containing subject sets "ss_case"
    And I send a request to create a subject mapping with:
      | reference_id | attribute_value                                          | condition_set_name | standard actions | custom actions |
      | sm_case      | https://case-exact.test/attr/department/value/engineering | scs_case           | read             |                |
    Then the response should be successful
    Given there is a claims subject entity referenced as "upper" with claims:
      """
      {"userName":"upper","department":"ENGINEERING"}
      """
    And there is a claims subject entity referenced as "lower" with claims:
      """
      {"userName":"lower","department":"engineering"}
      """
    When I send a decision request for entity chain "upper" for "read" action on resource "https://case-exact.test/attr/department/value/engineering"
    Then the response should be successful
    And I should get a "DENY" decision response
    When I send a decision request for entity chain "lower" for "read" action on resource "https://case-exact.test/attr/department/value/engineering"
    Then the response should be successful
    And I should get a "PERMIT" decision response

  Scenario: Folding permits a claim that differs only in ASCII case
    Given a local platform with platform template "cukes/resources/platform.subject_condition_case_fold.template" and keycloak template "cukes/resources/keycloak_base.template"
    And I submit a request to create a namespace with name "case-fold.test" and reference id "ns_case"
    And I send a request to create an attribute with:
      | namespace_id | name       | rule  | values                |
      | ns_case      | department | anyOf | engineering,marketing |
      | ns_case      | clearance  | anyOf | secret                |
    Then the response should be successful
    Given a condition group referenced as "cg_dept" with an "or" operator with conditions:
      | selector_value | operator | values      |
      | .department    | in       | engineering |
    And a condition group referenced as "cg_clearance" with an "or" operator with conditions:
      | selector_value | operator | values |
      | .clearance     | in       | secret |
    And a subject set referenced as "ss_dept" containing the condition groups "cg_dept"
    And a subject set referenced as "ss_clearance" containing the condition groups "cg_clearance"
    And I send a request to create a subject condition set referenced as "scs_dept" containing subject sets "ss_dept"
    And I send a request to create a subject condition set referenced as "scs_clearance" containing subject sets "ss_clearance"
    And I send a request to create a subject mapping with:
      | reference_id | attribute_value                                         | condition_set_name | standard actions | custom actions |
      | sm_dept      | https://case-fold.test/attr/department/value/engineering | scs_dept           | read             |                |
      | sm_clearance | https://case-fold.test/attr/clearance/value/secret       | scs_clearance      | read             |                |
    Then the response should be successful
    Given there is a claims subject entity referenced as "upper" with claims:
      """
      {"userName":"upper","department":"ENGINEERING","clearance":"ſecret"}
      """
    When I send a decision request for entity chain "upper" for "read" action on resource "https://case-fold.test/attr/department/value/engineering"
    Then the response should be successful
    And I should get a "PERMIT" decision response
    When I send a decision request for entity chain "upper" for "read" action on resource "https://case-fold.test/attr/department/value/marketing"
    Then the response should be successful
    And I should get a "DENY" decision response
    When I send a decision request for entity chain "upper" for "read" action on resource "https://case-fold.test/attr/clearance/value/secret"
    Then the response should be successful
    And I should get a "DENY" decision response
