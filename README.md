# VeilHDL

**IEEE 1735 V1 HDL confidentiality toolkit.**

`veilhdl` is a Python library and command-line tool for working with IEEE 1735
Version 1 HDL protection envelopes. It can protect Verilog, SystemVerilog, and
VHDL source, inspect envelope metadata, recover protected source with RSA private
keys, and discover or import vendor public keys into a provenance-recording
registry.

The project implements the common V1 digital-envelope interoperability profile.
It does not implement Version 2 or claim EDA-tool certification.

## Status and compatibility

Implemented:

- IEEE 1735 `version = 1` envelopes;
- RSAES-PKCS1-v1_5 wrapping of a random AES session key;
- AES-128-CBC, AES-192-CBC, and AES-256-CBC payload encryption with PKCS#7 padding;
- Base64 key and data blocks, 16-byte IV prepended to the CBC ciphertext;
- one or more recipient key blocks per envelope;
- multiple protected regions, or whole-file protection when no marker pair is present;
- Verilog/SystemVerilog and VHDL pragma syntax;
- decryption with one or more candidate RSA private keys;
- vendor public-key discovery from local AMD Vivado, Siemens Questa/ModelSim, and
  Intel Quartus Prime Pro installations;
- public-key import from `key_public_key` pragma blocks, HTTPS URLs, and raw RSA
  public-key files;
- a tool-managed registry with normalized PEM files, SHA-256 fingerprints, provenance,
  and a generated keyring.

Not implemented:

- IEEE 1735 Version 2 common blocks, tool blocks, rights expressions, or rights digests;
- DES, 3DES, RC2/RC4, CTR modes, or non-AES-CBC data methods;
- externalized envelopes or key recipes;
- encrypted/password-protected private-key files;
- binary HDL input or full HDL syntax validation;
- bundled vendor keys or automatic scraping of vendor portals;
- authenticated or "tamper-proof" V1 output.

## Install

Python 3.11 or newer is required. The only runtime dependency is `cryptography`.

```powershell
uv sync
```

Without `uv`:

```powershell
python -m pip install -e .
```

## Quick start

The repository includes [counter.v](examples/counter.v) and
[counter.vhd](examples/counter.vhd), plus a keyring template that expects a locally
generated demo public key.

```powershell
uv run veilhdl keygen --bits 2048 --out-dir examples --prefix demo
uv run veilhdl encrypt examples/counter.v --keyring examples/keyring.toml
uv run veilhdl inspect examples/counter.protected.v
uv run veilhdl decrypt examples/counter.protected.v --key examples/demo-private.pem
```

The decrypted file is written to `examples/counter.protected.decrypted.v` and should
contain the original clear text without the protection marker lines. The generated
private key is for local testing only; it is not a vendor key. Never distribute a
private key with an encrypted source file.

For VHDL:

```powershell
uv run veilhdl encrypt examples/counter.vhd --keyring examples/keyring.toml
uv run veilhdl decrypt examples/counter.protected.vhd --key examples/demo-private.pem
```

Use `--force` only when you intentionally want to replace an existing output file.
The CLI refuses to write over the input path even with `--force`.

## Vendor public keys

Public keys are not bundled with this project. They must come from an official vendor
source, and the user is responsible for confirming that the key is authentic and
intended for the installed tool version.

### Discover keys in a local installation

```powershell
uv run veilhdl keys fetch --vendor amd --tool-root "C:\Xilinx\Vivado\2024.2"
uv run veilhdl keys fetch --vendor siemens --tool-root "C:\questasim64_2024.1"
uv run veilhdl keys fetch --vendor intel --tool-root "C:\intelFPGA_pro\24.1\quartus"
```

Discovery looks for:

- AMD: `Vivado/<version>/data/pubkey`;
- Siemens: `<installation>/keyring`;
- Intel: `quartus/common/misc/public_keys`.

`--tool-root` can point to the public-key directory, the version/tool directory, or
the installation root. When omitted, the command uses the relevant environment
variables and the executable found on `PATH`. Use `--key-name` to select one key.
Only Quartus Prime Pro is expected to ship Intel IEEE 1735 support; the command does
not verify the installed edition or license.

The default registry directory is `vendor-keys`. A successful command creates:

```text
vendor-keys/
  registry.json
  keyring.toml
  keys/<owner>-<key-name>-<fingerprint-prefix>.pem
```

Registry updates use atomic file replacement, but concurrent `keys fetch`/`keys import`
processes targeting the same registry directory are not serialized. Run registration
commands sequentially for a shared registry directory.

The generated `keyring.toml` can be used directly:

```powershell
uv run veilhdl encrypt rtl/source.v --keyring vendor-keys/keyring.toml
```

### Import official key material

Synopsys and Cadence public keys are commonly embedded in vendor installations or
published inside official documentation rather than in a stable file-backed
download location. Copy the vendor's `key_public_key` block into a text file, or
pass an official HTTPS URL:

```powershell
uv run veilhdl keys import synopsys_key.txt --vendor synopsys --registry-dir vendor-keys
uv run veilhdl keys import https://vendor.example/official/key.txt --vendor cadence `
  --registry-dir vendor-keys --sha256 "<64-hex-sha256-fingerprint>"
```

Supported import inputs:

- one or more `key_public_key` pragma blocks with `key_keyowner`, `key_keyname`, and
  optional `key_method = "rsa"` metadata;
- raw PEM SubjectPublicKeyInfo, PEM RSA public key, PEM X.509 certificate with an RSA
  subject key, or Base64 DER SubjectPublicKeyInfo. Raw keys require `--owner` and
  `--key-name`.

`--sha256` pins the SHA-256 of the normalized DER SubjectPublicKeyInfo and requires
exactly one imported key. The CLI warns when an import has no fingerprint pin.
URLs must be HTTPS, including after redirects. Do not import a copied key from an
unofficial mirror if you cannot verify its fingerprint against an official source.

Useful registry commands:

```powershell
uv run veilhdl keys list --registry-dir vendor-keys
uv run veilhdl keys list --registry-dir vendor-keys --json
```

Registering the same owner/name and fingerprint again is idempotent. Replacing an
existing owner/name with a different fingerprint requires `--force`.

## Library usage

```python
from pathlib import Path

from veilhdl import Language, Recipient, crypto, protect, unprotect

public_key = crypto.load_public_key(Path("vendor-public.pem").read_bytes())
private_key = crypto.load_private_key(Path("vendor-private.pem").read_bytes())
recipient = Recipient("Example Vendor", "EXAMPLE-RSA-1", public_key)

source = """module top;
`pragma protect begin
wire hidden = 1'b1;
`pragma protect end
endmodule
"""

protected = protect(source, [recipient], language=Language.VERILOG)
recovered = unprotect(protected, [private_key])
assert recovered == "module top;\nwire hidden = 1'b1;\nendmodule\n"
```

`inspect_protected(source)` returns an immutable tuple of `EnvelopeInfo` records:
version, data method, agent, line range, recipient metadata, and byte counts. It does
not decrypt or claim integrity.

## Behavior details

- If a source file contains no marker pairs, the complete file is wrapped in one
  envelope. If marker pairs exist, each region is replaced by its own envelope and the
  surrounding text is preserved.
- Verilog markers are `` `pragma protect begin`` / `` `pragma protect end``; VHDL
  markers are `` `protect begin`` / `` `protect end``. Marker lines must contain only
  the directive, and each pair must be balanced, non-empty, and non-nested.
- Input that already contains a protected envelope is rejected rather than encrypted
  twice. A single leading UTF-8 BOM is hidden from directive matching while its source
  offset is preserved, so BOM-prefixed envelopes and marker lines are recognized.
  A BOM outside a protected region is preserved; one on a replaced marker line is
  removed with that marker.
- Duplicate semantic properties (`version`, `data_method`, key metadata, or pending
  `encoding`) are rejected. Per-key metadata may repeat only for separate key blocks.
  An unsupported value cannot be masked by repeating the property with a supported one.
- Key identities and quoted pragma metadata reject Unicode control, format, and
  line/paragraph-separator characters in addition to ASCII controls. Invalid metadata
  is not printed by `inspect` or other CLI commands.
- All envelopes in a document must decrypt successfully before `unprotect` returns.
- Unknown directives inside a protected envelope are rejected. Safe descriptive
  fields such as `author` and `comment` are tolerated.
- Private keys must be unencrypted PEM PKCS#8 or PKCS#1 RSA keys. Keys below 2048 bits
  are denied for encryption by default; `--allow-legacy-rsa` enables them with a
  warning for legacy interoperability.
- On POSIX systems, generated private keys and decrypted plaintext outputs are created
  with mode `0600`; protected outputs and public keys use `0644`. Windows permissions
  follow the platform's file-system behavior.

## Security

IEEE 1735 V1 provides confidentiality with RSAES-PKCS1-v1_5 and AES-CBC, but it does
not authenticate the encrypted data or rights. V1 has no equivalent of the V2 rights
digest. Padding and length checks detect some accidental corruption but are not an
integrity signature. Do not treat `inspect` success as proof that a file is
unmodified.

This implementation intentionally preserves the V1 algorithms for compatibility. It
does not add OAEP, HMAC, AEAD, or a custom envelope version. See [SECURITY.md](SECURITY.md)
for the threat model and operational guidance.

## Development

```powershell
uv sync
uv run pytest -q
uv run ruff check src tests
uv run ruff format --check src tests
```

OpenSSL interoperability tests use the `openssl` executable when available and are
skipped otherwise. They verify both directions of the RSA/AES wire format but are not
a substitute for testing with the actual target EDA tool and license.

## Validation status

This repository's automated suite covers the envelope format, cryptography, HDL marker
handling, keyring and registry behavior, CLI safety, and OpenSSL interoperability. No
VCS, Xcelium, Questa, Vivado, or Quartus executable was available in the development
environment, so these results are **not** EDA-tool acceptance or certification.
Validate a representative encrypted file with every target tool and version before
distributing IP.

## License

VeilHDL is released under the [MIT License](LICENSE).
