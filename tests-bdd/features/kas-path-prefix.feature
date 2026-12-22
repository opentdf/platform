@kas-path-prefix @stateless
Feature: Encrypt and decrypt through a KAS mounted under a path prefix
  Some deployments publish the platform behind a path-routed gateway, so KAS
  is reachable only under a prefix such as https://gw.example/gateway/kas.

  SDK clients created with WithKASPathPrefixPreservation keep that prefix
  when they fetch the KAS public key during encrypt and when they call
  rewrap during decrypt. Clients without the option keep the long-standing
  behavior and dial only scheme://host:port of the KAS URL.

  Each scenario starts a local reverse proxy that serves the platform only
  under the given prefix and returns 404 for every other path.

  Background:
    Given a user exists with username "alice" and email "alice@demo.com" and the following attributes:
      | name           | value              |
      | department     | ["engineering"]    |
      | classification | ["confidential"]   |
    And a user exists with username "bob" and email "bob@demo.com" and the following attributes:
      | name           | value       |
      | department     | ["finance"] |
      | classification | ["public"]  |
    And a default local platform
    And a KAS gateway serving the platform under path prefix "/gateway"

  Scenario: Path-prefixed KAS — engineering user decrypts engineering-bound TDF
    Given a user token for "alice" with KAS path prefix preservation stored as "alice_gw_tok"
    When I encrypt plaintext "hello gateway" with attributes "https://demo.com/attr/department/value/engineering" through the KAS gateway stored as "tdf1"
    And using token "alice_gw_tok", decrypt "tdf1" through the KAS gateway stored as "plain1"
    Then the decryption stored as "plain1" should succeed with plaintext "hello gateway"
    And the KAS gateway should have received KAS requests under its path prefix

  Scenario: Path-prefixed KAS — ABAC still denies a finance user
    Given a user token for "bob" with KAS path prefix preservation stored as "bob_gw_tok"
    When I encrypt plaintext "hello gateway" with attributes "https://demo.com/attr/department/value/engineering" through the KAS gateway stored as "tdf2"
    And using token "bob_gw_tok", decrypt "tdf2" through the KAS gateway stored as "plain2"
    Then the decryption stored as "plain2" should be denied

  Scenario: Without path prefix preservation the SDK dials the host root
    Given a user token for "alice" stored as "alice_tok"
    When I encrypt plaintext "hello gateway" with attributes "https://demo.com/attr/department/value/engineering" through the KAS gateway stored as "tdf3"
    And using token "alice_tok", decrypt "tdf3" through the KAS gateway stored as "plain3"
    Then the decryption stored as "plain3" should fail without an access decision
    And the KAS gateway should have received a rewrap request outside its path prefix
