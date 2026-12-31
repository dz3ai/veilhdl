# VeilHDL IEEE 1735 V1 Python Toolkit Design

Date: 2026-12-30

Status: Approved and implemented (V1 profile); renamed to VeilHDL and released under MIT

## 1. Goal and scope

Build a new Python library and command-line tool that can protect and recover
HDL source using the IEEE 1735 Version 1 digital-envelope model:

- one random AES session key per protected region;
- the session key encrypted with each recipient's RSA public key;
- HDL text encrypted with AES-CBC;
- keys and ciphertext encoded as Base64 inside `protect` pragmas.

The first release targets the interoperability profile used by V1 encryption
scripts and described by public EDA documentation. It is not a complete
implementation of IEEE 1735-2014 and will not accept every V1 extension.

Supported:

- Verilog and SystemVerilog source, and VHDL source, treated as UTF-8 text;
- `version = 1` envelopes;
- RSAES-PKCS1-v1_5 session-key wrapping with RSA keys;
- AES-128-CBC, AES-192-CBC, and AES-256-CBC data encryption;
- Base64-encoded key and data blocks;
- one or more recipient key blocks in an envelope;
- replacing explicit protection marker pairs in a file, or protecting the
  complete file when no marker pair is present;
- inspection, decryption with one or more candidate RSA private keys, and
  key-pair generation for local use;
- discovering public keys shipped with local AMD Vivado, Siemens
  Questa/ModelSim, and Intel Quartus Prime Pro installations, importing public
  keys from official documentation blocks or key files, and registering them
  in a provenance-recording key registry.

Not supported in this release:

- Version 2 common/tool blocks, rights expressions, conditional rights, or
  rights digests;
- DES, 3DES, RC2/RC4, CTR modes, or algorithms other than the AES-CBC methods
  listed above;
- externalized envelopes and key-recipe files;
- inline `key_public_key` blocks as an encryption source;
- encrypted or password-protected private-key files;
- binary input, HDL syntax validation, or rewriting unprotected source;
- vendor public keys bundled with the package, automatic extraction from
  vendor binaries or PDF files, or unattended scraping of vendor portals;
- silently trusting a fetched key as authentic without recording its source
  and SHA-256 fingerprint;
- claims of EDA-tool certification.

VeilHDL is released under the MIT License; see `LICENSE`.

## 2. Compatibility and security position

The standard-compatible envelope is intentionally not altered to add modern
cryptography. V1 uses RSAES-PKCS1-v1_5 and unauthenticated AES-CBC. It has no
MAC or authenticated rights data. These properties are part of the compatibility
target and must be documented rather than silently "fixed" in the V1 format.

The implementation must not use OAEP or HMAC in a V1 envelope. A future hardened
mode, if requested, must be a separately named, non-IEEE-1735 format. A future
V2 implementation must be a separate, explicitly selected format.

The local machine has no usable VCS, Xcelium, Questa, Vivado, or Quartus
executable. Automated tests and OpenSSL interoperability checks establish
correctness of the implemented profile but are not EDA acceptance. The project
documentation must keep those two claims separate.

## 3. User-facing interfaces

### 3.1 Package and commands

The distribution and import package are named `veilhdl`. The console entry
point is `veilhdl`.

Commands:

```text
veilhdl keygen [--bits 3072] [--out-dir DIR] [--prefix NAME] [--force]
veilhdl encrypt INPUT --keyring FILE [--output FILE]
                     [--language {verilog,vhdl}] [--data-method METHOD]
                     [--line-length N] [--allow-legacy-rsa] [--force]
veilhdl decrypt INPUT --key FILE [--key FILE ...] [--output FILE] [--force]
veilhdl inspect INPUT [--json]
veilhdl keys fetch --vendor {amd,siemens,intel} [--tool-root DIR]
                    [--key-name NAME] [--registry-dir DIR] [--force] [--json]
veilhdl keys import SOURCE
                    --vendor {amd,siemens,intel,synopsys,cadence,other}
                    [--owner OWNER] [--key-name NAME] [--sha256 HEX]
                    [--registry-dir DIR] [--force] [--json]
veilhdl keys list [--registry-dir DIR] [--json]
```

Defaults:

- `keygen`: 3072-bit RSA, output directory `.`, prefix `veilhdl`, files
  `<prefix>-private.pem` and `<prefix>-public.pem`;
- `encrypt`: output `<stem>.protected<suffix>`, AES-128-CBC, Base64 line length
  76, language inferred from the input suffix;
- `decrypt`: output `<stem>.decrypted<suffix>`;
- decrypted plaintext output is written with mode `0600` on POSIX systems;
- vendor key registry: `--registry-dir` defaults to `vendor-keys` in the
  current directory;
- all file-writing commands refuse to overwrite an existing output unless
  `--force` is supplied; output may never resolve to the input path even with
  `--force`.

`--line-length` accepts an integer from 16 through 4096.

The CLI reads and writes UTF-8. Source files are handled as text without
normalizing line endings outside generated envelope text.

Exit status is 0 on success and 2 for usage, validation, policy, key, or
decryption failures. A failure must not leave a new or partially written output
file. Successful writes use a temporary file in the destination directory and
an atomic replace.

### 3.2 Vendor key acquisition and registry

`keys fetch` discovers IEEE 1735 public keys shipped in local EDA tool
installations:

- AMD: `Vivado/<version>/data/pubkey` under a Vivado installation;
- Siemens: the installation's `keyring` directory for Questa/ModelSim;
- Intel: `quartus/common/misc/public_keys` under a Quartus Prime Pro
  installation.

`--tool-root` may name the public-key directory, the tool/version directory, or
the installation root. When omitted, discovery uses the relevant tool
environment variables and a narrow search derived from the executable found on
`PATH`. It never scans an entire drive. `--key-name` selects one registered
name. Discovery fails with actionable guidance when no supported installation
is found. Public keys for Synopsys VCS and Cadence Xcelium/Incisive are not
assumed to have a portable file location and are handled through `keys import`.

`keys import SOURCE` reads a local file or an HTTPS URL. SOURCE may be:

- one or more `key_public_key` pragma blocks as published in vendor
  documentation or shipped header files; owner and key name come from the
  pragma metadata and a block claiming a non-RSA method is rejected;
- a raw PEM public key, PEM RSA public key, PEM X.509 certificate with an RSA
  subject key, or Base64 DER SubjectPublicKeyInfo, in which case `--owner` and
  `--key-name` are required.

`--owner` and `--key-name` are rejected when SOURCE contains key-block
metadata. `--sha256` is an optional expected SHA-256 fingerprint of the
normalized DER SubjectPublicKeyInfo; it requires SOURCE to yield exactly one
key. For a URL, TLS certificate verification stays enabled, only HTTPS is
accepted (including redirects), response size is limited to 2 MiB, and an
import without `--sha256` emits a warning. The user supplies the official URL;
Synopsys and Cadence pages that require login are not scraped.

Registration stores:

```text
vendor-keys/
  registry.json
  keyring.toml
  keys/<owner>-<key-name>-<fingerprint-prefix>.pem
```

- `keys/` contains normalized SubjectPublicKeyInfo PEM files;
- `registry.json` is schema version 1 and records, for each key, owner, key
  name, RSA bits, SHA-256 of the DER SubjectPublicKeyInfo, relative PEM path,
  source kind, vendor, local path or URL, and UTC import time;
- `keyring.toml` is generated with the same schema accepted by `encrypt
  --keyring` and relative paths into `keys/`.

The registry directory is tool-managed. Fetching or importing an owner/name
pair with the same fingerprint is idempotent. A different fingerprint for an
existing owner/name is rejected unless `--force` is supplied, in which case the
new key replaces the old entry. The registry is written atomically and a failed
registration must not leave a key file referenced by a missing or stale
entry. No private key is accepted or stored by the registry. A recorded
fingerprint proves content identity, not vendor authenticity; users must obtain
material from an official source.

`keys list` shows registered metadata without key payloads. Registry files
contain public material only.

### 3.3 Keyring file

The encrypt keyring is TOML:

```toml
[[recipient]]
key_owner = "Example Vendor"
key_name = "EXAMPLE-RSA-1"
public_key = "keys/example-public.pem"
```

Each entry requires exactly `key_owner`, `key_name`, and `public_key`. Relative
public-key paths resolve against the directory containing the keyring file.
Owner/name pairs must be non-empty, contain no double quote or control
character, and be unique within the keyring. At least one recipient is required.

Public-key files may be PEM SubjectPublicKeyInfo, PEM PKCS#1 RSA public keys, an
unencrypted PEM X.509 certificate whose subject public key is RSA, or a plain
Base64 DER SubjectPublicKeyInfo block. Private-key files are unencrypted PEM
PKCS#8 or PKCS#1 RSA keys. Non-RSA keys and malformed files are rejected.

Encryption defaults to a 2048-bit minimum RSA modulus. `--allow-legacy-rsa`
permits smaller keys for interoperability with legacy recipients while issuing a
warning. Generated keys must be at least 2048 bits. Decryption accepts legacy
keys and issues a warning when they are used.

### 3.4 Library interface

Public API:

```python
from veilhdl import (
    Language,
    Recipient,
    inspect_protected,
    protect,
    unprotect,
)

protected: str = protect(
    source: str,
    recipients: Sequence[Recipient],
    *,
    language: Language,
    data_method: str = "aes128-cbc",
    line_length: int = 76,
    allow_legacy_rsa: bool = False,
) -> str

plaintext: str = unprotect(
    source: str,
    private_keys: Sequence[RSAPrivateKey],
) -> str

infos = inspect_protected(source: str)
```

`Language` has `VERILOG` and `VHDL` members. `Recipient` is an immutable value
containing `key_owner`, `key_name`, and a loaded RSA public key.
`inspect_protected` returns immutable metadata for each envelope; it never
returns decrypted content or private material. Decryption requires at least one
private key and decrypts every envelope or raises an error. API failures raise
typed exceptions deriving from `IEEE1735Error`:

- `MalformedEnvelopeError` for broken syntax, encoding, lengths, or padding;
- `UnsupportedFeatureError` for a recognized but unsupported version,
  algorithm, directive, or use model;
- `PolicyError` for an unsafe recipient key or invalid recipient metadata;
- `DecryptionError` when no supplied private key can recover a session key that
  decrypts an envelope;
- `KeyringError` for keyring, key-file, and key-generation failures.

## 4. Architecture

The package is split by responsibility:

- `markers.py`: language detection, canonical markers, marker validation, and
  replacement of marked regions;
- `envelope.py`: V1 pragma parsing, envelope metadata, canonical envelope
  rendering, and cryptographic envelope operations;
- `crypto.py`: RSA key loading/generation, PKCS#1 v1.5 wrapping, AES-CBC
  encryption/decryption, and random material generation;
- `keyring.py`: TOML keyring parsing and path/metadata validation;
- `key_sources.py`: extraction and normalization of public keys from pragma
  blocks, raw key files, and HTTPS responses;
- `vendor_registry.py`: vendor catalog, local tool discovery, registry
  persistence, and generated keyring output;
- `api.py`: high-level protect/unprotect/inspect behavior and input policy;
- `models.py`: immutable public and internal data models;
- `errors.py`: typed exceptions;
- `cli.py` and `__main__.py`: command parsing, file safety, human/JSON output.

`crypto.py` owns all primitives. It exposes no deterministic or caller-supplied
randomness in the public API. `envelope.py` depends on `crypto.py` and owns
format-specific byte layout. `api.py` composes envelopes and marker handling;
it does not implement cryptography or pragma syntax itself.

## 5. V1 envelope format

Each protected region becomes one independent envelope with its own random
session key and AES IV. Each recipient gets one key block in that envelope.

Canonical form (a Verilog example; VHDL uses `` `protect`` instead of
`` `pragma protect``):

```text
`pragma protect begin_protected
`pragma protect version = 1
`pragma protect encrypt_agent = "veilhdl"
`pragma protect data_method = "aes128-cbc"
`pragma protect key_keyowner = "Example Vendor"
`pragma protect key_keyname = "EXAMPLE-RSA-1"
`pragma protect key_method = "rsa"
`pragma protect encoding = (enctype = "base64", line_length = 76, bytes = 256)
`pragma protect key_block
<wrapped-key-base64>
`pragma protect encoding = (enctype = "base64", line_length = 76, bytes = 160)
`pragma protect data_block
<encrypted-payload-base64>
`pragma protect end_protected
```

Rules:

- generated output uses one directive per property line and LF newlines;
- `key_keyowner` and `key_keyname` come from the recipient configuration and
  are escaped as ordinary double-quoted pragma string values; double quotes,
  Unicode control/format characters, and line/paragraph separators are rejected;
- `key_method` is `rsa` and `data_method` is lowercase
  `aes128-cbc`, `aes192-cbc`, or `aes256-cbc`;
- the key block payload is the raw RSA ciphertext of the session key;
- the session key length equals 16, 24, or 32 bytes for 128, 192, or 256-bit
  AES respectively;
- the data block payload is `16-byte IV || AES-CBC ciphertext` with PKCS#7
  padding; `bytes` is the binary length of that combined payload;
- Base64 uses the standard alphabet with padding, wrapped to the requested
  line length, and `bytes` is the decoded byte count;
- no plaintext is emitted for an empty protected block; empty marker regions
  and empty input are rejected;
- a random failure is not retried with weaker parameters; errors identify the
  envelope index and recipient/key metadata where available but never include
  session keys or decrypted content.

Parsing accepts common formatting variants while keeping strict cryptographic
validation: directives may combine comma-separated assignments, whitespace
around tokens is ignored, and algorithm names are matched case-insensitively.
A block keyword such as `key_public_key` may also appear at the end of a combined
assignment line. A single file-leading UTF-8 BOM is hidden from directive matching
while source offsets continue to cover the original text. Duplicate semantic
properties within their scope and unsafe Unicode control/format/separator
characters are rejected; per-key metadata may repeat across separate key blocks.
Version, algorithm, encoding, structure, Base64, declared byte lengths, block
lengths, PKCS#7 padding, and required fields are validated. Unknown directives
inside an envelope are rejected rather than ignored, so unsupported rights or
license semantics cannot be bypassed silently. Safe descriptive fields such as
`author`, `author_info`, `comment`, `encrypt_agent`, and `encrypt_agent_info`
are accepted and ignored.

V1 has no rights MAC. Inspection reports structural metadata only and must not
label a file "verified" or "tamper-proof".

## 6. HDL handling

Language inference:

- `.v`, `.sv`, `.vh`, `.svh` -> Verilog;
- `.vhd`, `.vhdl`, `.vhdp` -> VHDL;
- an unknown suffix requires an explicit language in the CLI; the library API
  always takes an explicit `Language`.

For a new encryption, if any canonical marker pair is found:

- marker lines must contain only the directive plus optional whitespace;
- markers may use either supported syntax regardless of formatting language;
- pairs must be non-nested, balanced, and enclose non-empty text;
- content between each pair is encrypted independently and each marker pair,
  including its marker line endings, is replaced by one envelope;
- text outside the pairs is preserved byte-for-byte.

If no marker pair exists, the complete input is encrypted as one envelope.
Input containing any existing `begin_protected` envelope is rejected rather
than double-encrypted, whether or not marker pairs are also present.
A single file-leading UTF-8 BOM is ignored for directive and marker matching,
while offsets still cover the original text. A BOM outside a protected region
is preserved; one on a replaced marker line is removed with that marker.

For decryption, every supported V1 envelope in the document is replaced by its
decrypted content. The operation is all-or-nothing. Text outside envelopes is
preserved. Unsupported or malformed pragma regions fail before any output is
written.

## 7. Vendor key discovery and import

The vendor catalog owns owner-independent discovery facts: environment
variables, executable names, and relative public-key directory layouts. It
does not contain vendor key bytes or owner/key-name defaults for raw key files.
Metadata for registered recipients always comes from the vendor pragma block
or explicit import arguments.

Vivado discovery recognizes `data/pubkey` beneath the version directory named
by `XILINX_VIVADO`, a bounded set of `Vivado/<version>` and
`<version>/Vivado` layouts below an explicit tool root, or `data/pubkey`
beneath the root beside a `vivado` executable found on `PATH`.
Questa/ModelSim discovery recognizes `keyring` beneath `QUESTA_HOME`,
`MODELSIM`, `MODEL_TECH`, ancestors of a `vsim` executable on `PATH`, or the
explicit tool root. Quartus discovery recognizes
`quartus/common/misc/public_keys` or `common/misc/public_keys` beneath
`QUARTUS_ROOTDIR`, ancestors of a `quartus_sh` executable on `PATH`, or the
explicit tool root. Directory searches use bounded globs and do not recurse
without limit.

Tool key directories may contain unrelated files. A candidate file must be a
regular, non-symlink file no larger than 2 MiB and valid UTF-8 text. Files that
yield no recognizable key material are skipped. A candidate that clearly
contains malformed key-block syntax, a non-RSA method, or an invalid RSA key
fails discovery so a corrupted vendor key is not silently ignored. Parsed keys
are deduplicated by normalized fingerprint within one fetch.

The HTTP importer uses an injectable opener for tests but production calls use
the standard library with normal TLS verification, a redirect handler that refuses
non-HTTPS targets before following them, and a fixed timeout. It also checks the
final URL scheme after redirects, enforces the size limit while reading, decodes
UTF-8, and runs the same block/raw-key extraction and RSA validation as file import.

Registration validates owner/key-name metadata before writing, computes the
fingerprint from the normalized DER SubjectPublicKeyInfo, creates a
filesystem-safe key basename, and writes files through temporary siblings and
atomic replacement. Key files are written before the registry index and
generated keyring. On failure, newly created files from that operation are
removed and pre-existing registry content is left intact. Updates to one registry
directory are atomic per operation but are not serialized against concurrent
writers; callers sharing a registry must serialize fetch/import commands externally.

## 8. Decryption and key selection

For each envelope, supplied private keys are tried against each key block. A
raw RSA decrypt that yields the expected session-key length produces a
candidate key. Candidates are then checked by AES-CBC decryption and valid
PKCS#7 unpadding of the data block. The first unambiguous candidate is used.
Malformed key payloads, unsupported key lengths, and decryption failures are
handled without exposing padding details beyond a generic decryption error.
If a key block decrypts but the data does not, decryption continues with other
candidates; if none succeeds, the whole operation fails. Ambiguous successful
matches are rejected.

Private keys are never written to disk by the tool, included in inspect output,
or copied into generated files.

## 9. Tests and verification

Tests use pytest and include:

- unit tests for pragma assignment parsing and tolerant valid formatting;
- known-answer and independent-primitive tests for RSA wrapping and AES-CBC
  payload handling;
- envelope round trips for all supported data methods, multiple recipients and
  multiple candidate private keys;
- deterministic structural assertions on generated pragmas, Base64 byte
  lengths, line lengths, and the absence of plaintext in protected output;
- Verilog and VHDL partial-block protection, whole-file protection, multiple
  regions, surrounding-text preservation, and newline preservation;
- rejection of unsupported versions/algorithms, malformed Base64, inconsistent
  byte counts, invalid IV/ciphertext lengths, invalid padding, unknown
  directives, empty inputs/blocks, nested/unbalanced markers, and double
  protection;
- keyring resolution, metadata validation, public-key format support, legacy
  key policy, key generation, and file permission checks where supported;
- key-block extraction with vendor-style Verilog/VHDL pragmas, raw PEM and DER
  base64 keys, metadata override rules, SHA-256 pinning, and malformed-block
  rejection;
- vendor discovery for each supported layout through explicit roots,
  environment variables, and fake `PATH` executables, including unrelated
  files, symlink/non-text/oversized rejection, duplicates, missing tool roots,
  and key-name filtering;
- mocked HTTPS import for TLS-only/redirect policy, size limit, timeouts, and
  conversion failures, plus real CLI discovery/registration against fixture
  tool trees;
- registry idempotency, owner/name conflict handling with and without `--force`,
  provenance and fingerprint records, generated keyring usability with
  `encrypt`, atomic failure behavior, and absence of private material;
- CLI success/failure behavior, default paths, overwrite protection,
  all-or-nothing writes, JSON inspection, and secret-free error messages;
- an OpenSSL interoperability test that decrypts a generated V1 envelope
  outside this project and an OpenSSL-produced envelope that this project
  decrypts. The test is skipped when the `openssl` executable is unavailable.

The final verification must run the complete pytest suite, lint, and the CLI
quickstart in a clean `uv` environment. The documentation must state that no
EDA tool was available for acceptance testing.
