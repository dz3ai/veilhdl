# Security Policy and Threat Model

## Supported versions

Security fixes are provided for the current `0.1.x` development line. This project
implements a legacy interoperability format and has not been independently audited.

## What IEEE 1735 V1 protects

The V1 digital envelope encrypts HDL source for one or more RSA public-key recipients.
Each protected region uses an independent random AES session key and IV. The session
key is wrapped with RSAES-PKCS1-v1_5, and the payload is encrypted with AES-CBC.

## Important limitations

- **No authenticated encryption.** AES-CBC is malleable, and V1 has no MAC, AEAD tag,
  or rights digest. A modified ciphertext is not reliably detectable. Length, PKCS#7
  padding, and UTF-8 checks catch some malformed or accidental changes only.
- **No rights enforcement.** Rights expressions and V2 common/tool blocks are outside
  this implementation. Rejected unknown directives prevent silent acceptance of some
  unsupported semantics, but V1 itself does not protect authorization metadata.
- **Legacy RSA padding.** RSAES-PKCS1-v1_5 is used for EDA compatibility. The
  implementation does not switch to OAEP because that would change the wire format.
- **Legacy key sizes.** Encryption denies RSA recipients below 2048 bits unless the
  caller explicitly opts in with `--allow-legacy-rsa`. Small keys are cryptographically
  weak even when the encryption primitive works.
- **Public-key provenance is not authentication.** A registry fingerprint proves only
  that later reads match the registered content. It does not prove that the key came
  from the vendor. Import from official sources, verify fingerprints out of band, and
  use `--sha256` when importing material from a URL or document.
- **No vendor certification.** Passing the test suite or OpenSSL interoperability does
  not establish that a particular EDA tool version accepts an envelope. Test with each
  target tool and required license before delivery.
- **Unencrypted private-key files only.** The CLI accepts unencrypted PEM RSA private
  keys. Store them with restrictive filesystem permissions, never commit them, and
  never include private keys in encrypted source deliveries. The tool does not print
  private keys, session keys, or decrypted content on failure.
- **Registry concurrency.** Registry updates are atomic for one operation, but the
  registry directory does not currently use a cross-process lock. Do not run
  concurrent fetch/import commands against the same registry directory; serialize them
  externally if multiple jobs share a workspace.
- **Metadata hardening is not a substitute for integrity.** Control/format characters
  and Unicode separators are rejected in pragma strings and key identities so malformed
  metadata is not echoed to terminals. V1 ciphertext itself remains unauthenticated.

## Operational guidance

1. Use only official vendor key material for vendor recipients.
2. Verify a key's SHA-256 fingerprint against a second official channel when possible.
3. Prefer AES-128-CBC or stronger; avoid legacy RSA recipients unless required.
4. Keep source, keyring, registry, and private-key paths separate. Back up the
   registry, but treat the private keys as sensitive secrets.
5. If integrity or fine-grained rights are required, use a format that provides them,
   such as a current vendor V2 flow, rather than treating V1 as tamper-proof.
6. Do not include real private keys or proprietary HDL in bug reports or public issue
   attachments.

## File handling

The CLI validates paths before writing, refuses to overwrite existing outputs without
`--force`, and uses temporary sibling files followed by replacement. Multi-file writes
attempt rollback if a replacement fails. A process or filesystem failure during a
rollback can still leave an intermediate state; keep version control or backups when
overwriting valuable files. On POSIX systems, decrypted plaintext outputs are written
with mode `0600` so recovered HDL is not made world-readable by a fixed `0644` mode.

## License

VeilHDL is released under the [MIT License](LICENSE).
