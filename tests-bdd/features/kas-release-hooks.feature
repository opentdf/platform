@kas-release-hooks @stateless
Feature: KAS rewrap with no key release hooks configured
  Key release hooks are opt-in. They are Go code registered in a custom
  platform build (server.WithKeyReleaseHooks or release.RegisterHook plus
  services.kas.release_hooks), so the stock platform image has none.
  With no hooks configured, rewrap must behave exactly as before: ABAC
  permits release the key and ABAC denials are still denied.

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
    And a user token for "alice" stored as "alice_tok"
    And a user token for "bob" stored as "bob_tok"

  Scenario: No release hooks - permitted rewrap releases the key
    When I encrypt plaintext "release me" with attributes "https://demo.com/attr/department/value/engineering" stored as "rh_tdf1"
    And using token "alice_tok", decrypt "rh_tdf1" stored as "rh_plain1"
    Then the decryption stored as "rh_plain1" should succeed with plaintext "release me"

  Scenario: No release hooks - ABAC denial is unchanged
    When I encrypt plaintext "keep me" with attributes "https://demo.com/attr/department/value/engineering" stored as "rh_tdf2"
    And using token "bob_tok", decrypt "rh_tdf2" stored as "rh_plain2"
    Then the decryption stored as "rh_plain2" should be denied
