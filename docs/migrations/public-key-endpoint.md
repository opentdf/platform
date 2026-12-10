# KAS PublicKey deprecation

The KAS `PublicKey` RPC is deprecated, along with the already-deprecated
`LegacyPublicKey` RPC. Both remain available with their existing behavior during
the deprecation period and will be removed in a future release.

Applications should select encryption keys from attribute key mappings. When
attributes provide no keys, configure a platform Base Key and obtain its public
key material from the well-known configuration. A KAS URL alone is not a
replacement for a configured encryption key.

Before upgrading to a release that removes these endpoints, migrate all clients
that call them, including SDK versions that use PublicKey as a fallback. Ensure
attribute key mappings or a Base Key are configured: encryption will fail when
neither supplies a key. Applications that explicitly supply encryption keys can
continue to do so.

This deprecation does not change key-management APIs or existing-TDF decryption.
