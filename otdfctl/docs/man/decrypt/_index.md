---
title: Decrypt a TDF file
command:
  name: decrypt
  arbitraryArgs:
    - file
  flags:
    - name: out
      shorthand: o
      description: 'The file destination for decrypted content to be written instead of stdout.'
      default: ''
    - name: tdf-type
      shorthand: t
      description: Deprecated. TDF type is now auto-detected.
    - name: no-verify-assertions
      description: >
        Skip assertion signature, hash, and payload-binding checks. Set explicitly to false
        to enable verification even without configured keys, using the payload key as fallback.
      default: false
    - name: session-key-algorithm
      description: >
        EXPERIMENTAL: The type of session key algorithm to use for decryption
      enum:
        - rsa:2048
        - ec:secp256r1
        - ec:secp384r1
        - ec:secp521r1
        - mlkem:768
        - mlkem:1024
      default: rsa:2048
    - name: with-assertion-verification-keys
      description: >
        EXPERIMENTAL: path to JSON file of keys to verify signed assertions. An empty key set skips assertion verification. See examples for more information.
    - name: kas-allowlist
      description: A custom allowlist of comma-separated KAS Urls, e.g. `https://example.com/kas,http://localhost:8080`. If none specified, the platform will use the list of KASes in the KAS registry. To ignore the allowlist, use a quoted wildcard e.g. `--kas-allowlist '*'` **WARNING:** Bypassing the allowlist may expose you to potential security risks, as untrusted KAS URLs could be used.
    - name: offset
      description: >
        EXPERIMENTAL: Plaintext byte offset to start decrypting from. Only the segments covering the requested range are read.
      default: 0
    - name: length
      description: >
        EXPERIMENTAL: Number of plaintext bytes to decrypt starting at --offset. A negative value (the default, -1) decrypts to the end.
      default: -1
---

Decrypt a Trusted Data Format (TDF) file and output the contents to stdout or a file in the current working directory.

The first argument is the TDF file with path from the current working directory being decrypted.

## Examples

Various ways to decrypt a TDF file

```shell
# decrypt file and write to standard output
otdfctl decrypt hello.txt.tdf

# decrypt file and write to hello.txt file
otdfctl decrypt hello.txt.tdf -o hello.txt

# decrypt piped TDF content and write to hello.txt file
cat hello.txt.tdf | otdfctl decrypt -o hello.txt
```

Decrypt a plaintext byte range -- EXPERIMENTAL

```shell
# decrypt 4096 bytes starting at plaintext offset 1048576
otdfctl decrypt big.tdf --offset 1048576 --length 4096
```

Output is streamed: if decryption fails partway (for example on a tampered
segment), stdout may already hold the verified segments before it, and the
command exits non-zero. A regular file given with `-o` is only written on success;
a symlink, device or fifo is opened and truncated before decryption starts.

Advanced piping is supported

```shell
$ echo "hello world" | otdfctl encrypt | otdfctl decrypt | cat
hello world
```

## Session Key Algorithm -- EXPERIMENTAL

The session-key-algorithm specifies the algorithm to use for the session key. The available options are (default: rsa:2048):

- rsa:2048
- ec:secp256r1
- ec:secp384r1
- ec:secp521r1
- mlkem:768
- mlkem:1024

Example

```shell
# Decrypt a file using the ec:secp256r1 algorithm for the session key
# EXPERIMENTAL
otdfctl decrypt hello.txt --session-key-algorithm ec:secp256r1

# Decrypt a file using a pure ML-KEM-768 session key
# EXPERIMENTAL
otdfctl decrypt hello.txt --session-key-algorithm mlkem:768
```

### ZTDF Assertion Verification (experimental)

To verify the signed assertions (metadata bound to the TDF), you can provide verification keys. The supported assertion signing algorithms are HS256 and RS256 so the keys provided should either be an HS256 key or a public RS256 key.

```shell
# decrypt file and write to standard output
otdfctl decrypt hello.txt.tdf --with-assertion-verification-keys my_assertion_verification_keys.json
```

Where my_assertion_verification_keys.json looks like:

```json
{"keys":{"assertion1":{ "alg":"HS256","key":"k0cn4xBcY+49z5gs4OHUs/kbQ3/T8p+uUW9pIQ/9aqE="},"assertion2":{ "alg":"RS256","key":"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCsgKCAQEAmr0wRsdXN0O9NiltxoGy\nC6ZYwHbdiPVzvOnm9ven5g7Fpm3HOmygdi021WX1OlSua+OSrXGPjM2xbY3LTrFH\nQXQEITjraXQRp5vlKDbBnOrtjYDaKazBXgTYVdelE4AIAuQaGoTudMasHBGiLPEW\niTL4ySec0NzHn2s72Q4hn5/KJpIJOGqj0SlNViufdNylkjrJ3apoYFv1Mhwi3EF/\niFZQ5encDDJmcG/UYF3msbuHRzArJJQ733BNRvicWF/nqixKxprvm8Ts8a54tr8N\nZ7cEu1u5G6AY/pZFGk4ml8q3v5o1ja7xw2dgpJlS8Tl88tUzs+7GG8Ib8n7mHqeP\nTQIDAQAB\n-----END PUBLIC KEY-----\n"}}}
```

Each entry under `keys` verifies only the assertion whose `id` is exactly that name. To verify every other assertion with one key, add a `defaultKey` of the same form:

```json
{"keys":{"assertion1":{"alg":"HS256","key":"k0cn4xBcY+49z5gs4OHUs/kbQ3/T8p+uUW9pIQ/9aqE="}},"defaultKey":{"alg":"RS256","key":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"}}
```

A `defaultKey` applies to every assertion without its own entry, including assertions bound with the payload key, such as the `system-metadata` assertion that Java writers add, so such files fail verification. To check only specific assertions with a configured key, list them under `keys` instead.

When the file contains at least one key, each assertion is verified with its entry under `keys`, otherwise `defaultKey`, otherwise the payload key. Any unknown member at the top level or inside a key entry is an error. A key that cannot be used, including an empty HS256 secret or an HS256 key given as PEM text, is reported with `reason=configuration-error`. A missing, unreadable, zero-byte, `null`, or malformed file is also an error.

If no verification keys file is provided, or its `keys` map is empty and it has no `defaultKey`, assertion verification is skipped. For a TDF containing assertions, `decrypt` warns on stderr that their contents are untrusted. This also skips assertion hash and payload-binding checks; payload integrity checks still run.

To explicitly request verification even without configured keys, use `--no-verify-assertions=false`. This restores the previous payload-key verification behavior when the keys file is absent or its key set is empty. With a nonempty key set, verification uses the configured keys and the fallback order above.

`--no-verify-assertions` (or `--no-verify-assertions=true`) skips assertion checks even when a nonempty keys file is supplied; a supplied file must still be readable and valid. Explicitly skipping checks does not produce the automatic-skip warning. These defaults apply to the CLI; Go SDK defaults are unchanged.
