# VeilHDL IEEE 1735 V1 Toolkit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a usable Python library and CLI for IEEE 1735 V1 HDL protection, inspection, decryption, and vendor public-key discovery/import/registration.

**Architecture:** A small set of focused modules separates low-level pragma syntax (`pragmas.py`), HDL marker handling (`markers.py`), cryptographic primitives (`crypto.py`), V1 envelope encoding (`envelope.py`), public API (`api.py`), recipient keyrings (`keyring.py`), vendor key extraction and registry (`key_sources.py`, `vendor_registry.py`), and CLI/file-safety (`fileio.py`, `cli.py`). V1 is the only envelope version; V2 and hardened non-standard formats are out of scope.

**Tech Stack:** Python 3.11+, `cryptography` as the only runtime dependency, `uv`, pytest, ruff, standard-library `tomllib`, `argparse`, `urllib`, and OpenSSL 3.x for independent interoperability tests.

## Global Constraints

- Implement only the approved V1 profile: RSAES-PKCS1-v1_5 key wrapping, AES-128/192/256-CBC payload encryption, Base64, `version = 1`.
- No OAEP, HMAC, AES-GCM, V2 pragmas, DES/3DES, or non-standard V1 modifications.
- No vendor keys are committed. Vendor keys are discovered locally, imported from official material, normalized, fingerprinted, and registered with provenance.
- Never include private keys, session keys, or decrypted HDL in inspect output or error messages.
- Preserve text outside protected regions and decrypt every envelope or fail without writing output.
- All public API errors derive from `IEEE1735Error`; unknown directives inside a protected envelope are rejected.
- Runtime dependency is `cryptography>=43`; Python floor is 3.11; release under MIT with a LICENSE file and matching package metadata.
- Automated checks are not EDA-tool acceptance. State this limitation in documentation.

---

### Task 1: Bootstrap the package, errors, and models

**Files:**
- Create: `pyproject.toml`
- Create: `.gitignore`
- Create: `README.md`
- Create: `src/veilhdl/_version.py`
- Create: `src/veilhdl/errors.py`
- Create: `src/veilhdl/models.py`
- Create: `src/veilhdl/__init__.py`
- Create: `src/veilhdl/__main__.py`
- Test: `tests/test_models.py`

**Interfaces:**
- Consumes: none.
- Produces: `IEEE1735Error`, `MalformedEnvelopeError`, `UnsupportedFeatureError`, `PolicyError`, `DecryptionError`, `KeyringError`, `KeySourceError`, `RegistryError`; `Language(VERILOG, VHDL)`; `Recipient(key_owner, key_name, public_key)`; `validate_key_identity(owner, name) -> tuple[str, str]`; `__version__ = "0.1.0"`.

- [ ] **Step 1: Write the failing model tests**

```python
# tests/test_models.py
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from veilhdl import Language, Recipient, __version__
from veilhdl.errors import PolicyError
from veilhdl.models import validate_key_identity


def test_language_values_and_version():
    assert Language.VERILOG.value == "verilog"
    assert Language.VHDL.value == "vhdl"
    assert __version__ == "0.1.0"


def test_recipient_validates_identity_and_key_type():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    recipient = Recipient("Vendor", "VENDOR-RSA-1", key)
    assert recipient.key_name == "VENDOR-RSA-1"
    with pytest.raises(PolicyError):
        Recipient("", "name", key)
    with pytest.raises(PolicyError):
        Recipient("Vendor", 'bad"name', key)
    with pytest.raises(PolicyError):
        Recipient("Vendor", "name", object())
    assert validate_key_identity(" Cadence ", " KEY ") == (" Cadence ", " KEY ")
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv sync` then `uv run pytest tests/test_models.py -q`

Expected: package/import failure because `veilhdl` does not exist yet.

- [ ] **Step 3: Create project metadata and package skeleton**

`pyproject.toml`:

```toml
[build-system]
requires = ["hatchling>=1.26"]
build-backend = "hatchling.build"

[project]
name = "veilhdl"
version = "0.1.0"
description = "IEEE 1735 V1 HDL protection toolkit with vendor public-key registry"
readme = "README.md"
requires-python = ">=3.11"
dependencies = ["cryptography>=43"]

[project.scripts]
veilhdl = "veilhdl.cli:main"

[dependency-groups]
dev = ["pytest>=8.3", "ruff>=0.8"]

[tool.hatch.build.targets.wheel]
packages = ["src/veilhdl"]

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-ra"

[tool.ruff]
line-length = 110
target-version = "py311"

[tool.ruff.lint]
select = ["E", "F", "I", "UP", "B"]
```

`.gitignore`:

```gitignore
.venv/
__pycache__/
*.py[cod]
.pytest_cache/
.ruff_cache/
*.egg-info/
dist/
build/
*.protected.*
*.decrypted.*
```

`src/veilhdl/_version.py`:

```python
__version__ = "0.1.0"
```

Create a minimal `README.md` so the build backend can read it in this task:

```markdown
# VeilHDL

IEEE 1735 V1 HDL confidentiality toolkit with vendor public-key registration.
```

`src/veilhdl/errors.py`:

```python
class IEEE1735Error(Exception):
    """Base class for expected, user-facing IEEE 1735 toolkit failures."""


class MalformedEnvelopeError(IEEE1735Error):
    """Protected data or pragma syntax is structurally invalid."""


class UnsupportedFeatureError(IEEE1735Error):
    """A recognized construct is outside the supported V1 profile."""


class PolicyError(IEEE1735Error):
    """Input policy or recipient-key metadata violates safety rules."""


class DecryptionError(IEEE1735Error):
    """No supplied private key can validly decrypt an envelope."""


class KeyringError(IEEE1735Error):
    """A keyring or key file is invalid."""


class KeySourceError(IEEE1735Error):
    """A vendor key source could not be read or normalized."""


class RegistryError(IEEE1735Error):
    """The vendor-key registry is invalid or has a conflict."""
```

`src/veilhdl/models.py`: define `Language` as `enum.StrEnum`; define `validate_key_identity`. It must require `str`, non-empty after `.strip()`, no `"` or control characters (`ord(c) < 32` or `ord(c) == 127`), and return the original values without stripping. Define frozen `Recipient` with `key_owner`, `key_name`, and `public_key`; in `__post_init__`, call `validate_key_identity`, catch `ValueError` from validation? Do not catch: validation raises `PolicyError`; require `isinstance(public_key, rsa.RSAPublicKey)` or raise `PolicyError`. Catch cryptography type mismatch via this isinstance check.

`src/veilhdl/__init__.py` initially:

```python
from ._version import __version__
from .errors import (
    DecryptionError,
    IEEE1735Error,
    KeyringError,
    KeySourceError,
    MalformedEnvelopeError,
    PolicyError,
    RegistryError,
    UnsupportedFeatureError,
)
from .models import Language, Recipient

__all__ = [
    "__version__", "Language", "Recipient", "IEEE1735Error",
    "MalformedEnvelopeError", "UnsupportedFeatureError", "PolicyError",
    "DecryptionError", "KeyringError", "KeySourceError", "RegistryError",
]
```

`src/veilhdl/__main__.py` is a temporary stub that exits successfully until Task 8:

```python
raise SystemExit(0)
```

- [ ] **Step 4: Run the model tests**

Run: `uv run pytest tests/test_models.py -q`

Expected: all tests pass.

- [ ] **Step 5: Commit**

```powershell
git add pyproject.toml .gitignore src tests/test_models.py
git commit -m "chore: bootstrap IEEE 1735 package and models"
```

---

### Task 2: Implement cryptographic primitives and key loading

**Files:**
- Create: `src/veilhdl/crypto.py`
- Test: `tests/test_crypto.py`
- Test: `tests/conftest.py`

**Interfaces:**
- Consumes: errors from Task 1.
- Produces: `DATA_KEY_BYTES`, `AES_BLOCK_BYTES`, `validate_line_length`, `normalize_data_method`, `generate_rsa_keypair`, `load_public_key`, `load_private_key`, `public_key_pem`, `private_key_pem`, `public_key_fingerprint`, `encrypt_session_key`, `decrypt_session_key`, `encrypt_payload`, `decrypt_payload`.

- [ ] **Step 1: Write failing crypto tests**

```python
# tests/test_crypto.py (core assertions)
import base64
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

from veilhdl import crypto
from veilhdl.errors import KeyringError, UnsupportedFeatureError


@pytest.mark.parametrize("method,key_len", [
    ("aes128-cbc", 16), ("aes192-cbc", 24), ("aes256-cbc", 32),
])
def test_aes_payload_roundtrip_is_random(method, key_len):
    session_key, first = crypto.encrypt_payload(b"module m; endmodule\n", method)
    _, second = crypto.encrypt_payload(b"module m; endmodule\n", method)
    assert len(session_key) == key_len
    assert len(first) % 16 == 0 and first != second
    assert crypto.decrypt_payload(first, method, session_key) == b"module m; endmodule\n"
    with pytest.raises(ValueError):
        crypto.decrypt_payload(first[:-1] + bytes([first[-1] ^ 1]), method, session_key)


def test_rsa_wrap_and_normalized_key_loading(rsa_keys):
    private = rsa_keys[0]
    public = private.public_key()
    wrapped = crypto.encrypt_session_key(b"k" * 16, public)
    assert len(wrapped) == public.key_size // 8
    assert crypto.decrypt_session_key(wrapped, private, 16) == b"k" * 16
    assert crypto.decrypt_session_key(wrapped, rsa_keys[1], 16) is None
    pem = crypto.public_key_pem(public)
    der_b64 = base64.b64encode(public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    assert crypto.load_public_key(pem).public_numbers() == public.public_numbers()
    assert crypto.load_public_key(der_b64).public_numbers() == public.public_numbers()
    assert len(crypto.public_key_fingerprint(public)) == 64


def test_unsupported_methods_and_invalid_keys():
    with pytest.raises(UnsupportedFeatureError):
        crypto.normalize_data_method("des-cbc")
    with pytest.raises(ValueError):
        crypto.load_public_key(b"not a key")
    with pytest.raises(KeyringError):
        crypto.generate_rsa_keypair(1024)
    assert crypto.validate_line_length(76) == 76
    with pytest.raises(ValueError):
        crypto.validate_line_length(8)
```

Add a session fixture in `tests/conftest.py`:

```python
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa


@pytest.fixture(scope="session")
def rsa_keys():
    return [
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for _ in range(3)
    ]
```

- [ ] **Step 2: Run tests and confirm failure**

Run: `uv run pytest tests/test_crypto.py -q`

Expected: import error for `veilhdl.crypto`.

- [ ] **Step 3: Implement `crypto.py`**

Required exact signatures:

```python
DATA_KEY_BYTES = {"aes128-cbc": 16, "aes192-cbc": 24, "aes256-cbc": 32}
AES_BLOCK_BYTES = 16

def validate_line_length(value: int) -> int: ...
def normalize_data_method(method: str) -> str: ...
def generate_rsa_keypair(bits: int = 3072) -> rsa.RSAPrivateKey: ...
def load_public_key(data: bytes) -> rsa.RSAPublicKey: ...
def load_private_key(data: bytes) -> rsa.RSAPrivateKey: ...
def public_key_pem(key: rsa.RSAPublicKey) -> bytes: ...
def private_key_pem(key: rsa.RSAPrivateKey) -> bytes: ...
def public_key_fingerprint(key: rsa.RSAPublicKey) -> str: ...
def encrypt_session_key(session_key: bytes, public_key: rsa.RSAPublicKey) -> bytes: ...
def decrypt_session_key(wrapped: bytes, private_key: rsa.RSAPrivateKey, expected_len: int) -> bytes | None: ...
def encrypt_payload(plaintext: bytes, data_method: str) -> tuple[bytes, bytes]: ...
def decrypt_payload(payload: bytes, data_method: str, session_key: bytes) -> bytes: ...
```

Implementation requirements:

- Use `secrets.token_bytes` for AES keys/IVs.
- Validate method case-insensitively; return lowercase; unknown -> `UnsupportedFeatureError` listing supported methods.
- `generate_rsa_keypair` accepts only multiples of 256 from 2048 through 8192; raise `KeyringError`.
- Public-key loader accepts PEM SPKI, PEM PKCS#1, PEM X.509 certificate, or raw Base64 DER SPKI; it raises `ValueError` for malformed/non-RSA keys.
- Private-key loader accepts only unencrypted PEM PKCS#8/PKCS#1 RSA keys; raise `KeyringError` for malformed, encrypted, or non-RSA keys. Never echo key bytes in errors.
- `public_key_pem` is SubjectPublicKeyInfo PEM; `private_key_pem` is unencrypted PKCS#8 PEM with no encryption.
- Fingerprint is lowercase hex SHA-256 over DER SubjectPublicKeyInfo.
- RSA wrapping uses `asymmetric_padding.PKCS1v15()`; raw decrypt catches `ValueError` and returns `None` unless the recovered key has exactly `expected_len`.
- AES payload is `16-byte IV || ciphertext`; PKCS#7 block size 128; reject payloads shorter than 32 bytes or not block-aligned; bad padding raises `ValueError`.
- Use `Cipher(algorithms.AES(key), modes.CBC(iv))`, never ECB.

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_crypto.py -q`

Expected: all crypto tests pass.

- [ ] **Step 5: Commit**

```powershell
git add src/veilhdl/crypto.py tests/conftest.py tests/test_crypto.py
git commit -m "feat: add IEEE 1735 cryptographic primitives"
```

---

### Task 3: Parse pragma syntax and locate HDL protection markers

**Files:**
- Create: `src/veilhdl/pragmas.py`
- Create: `src/veilhdl/markers.py`
- Modify: `src/veilhdl/models.py`
- Test: `tests/test_pragmas.py`
- Test: `tests/test_markers.py`

**Interfaces:**
- Consumes: `Language`, `MalformedEnvelopeError`, `PolicyError`.
- Produces: `Line(start, end, content)`, `Directive(kind, properties)`, `PragmaSyntaxError`, `iter_lines`, `parse_protect_line`, `parse_assignment_list`; `load_regions(text) -> tuple[Region, ...]`, `Language.from_suffix(suffix)`.

- [ ] **Step 1: Write failing pragma and marker tests**

```python
# tests/test_pragmas.py
import pytest
from veilhdl.pragmas import PragmaSyntaxError, iter_lines, parse_protect_line


def test_line_offsets_and_pragma_forms():
    text = "module m;\n`pragma protect version = 1, data_method = \"aes128-cbc\"\r\n`protect begin\n"
    lines = iter_lines(text)
    assert lines[0].content == "module m;"
    directive = parse_protect_line(lines[1].content)
    assert directive.kind is None
    assert directive.values == {"version": 1, "data_method": "aes128-cbc"}
    assert parse_protect_line(lines[2].content).kind == "begin"
    assert parse_protect_line("// no pragma") is None


def test_pragma_encoding_tuple_and_quoted_escapes():
    directive = parse_protect_line(
        '`pragma protect key_block encoding = (enctype = "base64", line_length = 76, bytes = 256)'
    )
    assert directive.kind == "key_block"
    assert directive.values["encoding"]["bytes"] == 256
    assert parse_protect_line('`pragma protect key_keyowner = "A \\\\ B"').values["key_keyowner"] == "A \\ B"


@pytest.mark.parametrize("line", [
    "`pragma protect version = ",
    "`pragma protect encoding = (enctype = \"base64\"",
    "`pragma protect key_block, ",
    "`pragma protect version = 1, version = 2",
])
def test_bad_pragma_syntax(line):
    with pytest.raises(PragmaSyntaxError):
        parse_protect_line(line)
```

```python
# tests/test_markers.py
import pytest
from veilhdl import Language
from veilhdl.errors import MalformedEnvelopeError
from veilhdl.markers import load_regions


def test_partial_markers_and_vhdl_alias():
    source = "module m;\n`pragma protect begin\nwire x;\n`pragma protect end\nendmodule\n"
    regions = load_regions(source)
    assert len(regions) == 1
    assert source[regions[0].start:regions[0].end].startswith("`pragma protect begin")
    assert regions[0].content == "wire x;\n"
    vhdl = "library ieee;\n`protect begin\nsecret;\n`protect end\n"
    assert load_regions(vhdl)[0].content == "secret;\n"


def test_bad_markers_and_suffix_language():
    for source in (
        "`pragma protect begin\nwire x;\n",
        "`pragma protect end\n",
        "`pragma protect begin\n`pragma protect begin\n`pragma protect end\n",
    ):
        with pytest.raises(MalformedEnvelopeError):
            load_regions(source)
    assert Language.from_suffix(".sv") is Language.VERILOG
    assert Language.from_suffix(".VHDL") is Language.VHDL
    assert Language.from_suffix(".txt") is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_pragmas.py tests/test_markers.py -q`

Expected: import errors for the new modules.

- [ ] **Step 3: Implement `pragmas.py`**

Details:

- `iter_lines` slices `text` with `splitlines(keepends=True)`, stripping only a trailing `\n`, `\r\n`, or `\r` from `content`. `start`/`end` are character offsets into the original text.
- `Directive.kind` is one of `begin_protected`, `end_protected`, `key_block`, `data_block`, `key_public_key`, `begin`, `end`, or `None`. A `kind` directive may be followed by assignments (for example `key_block encoding = (...)`); a normal directive returns comma-separated assignments in `values`.
- `parse_protect_line` recognizes only a line that begins with optional whitespace then `` `pragma protect`` or `` `protect`` followed by whitespace/end, case-insensitively. It returns `None` for non-pragma lines and raises `PragmaSyntaxError` for malformed assignments.
- Assignments support quoted strings with `\\` and `\"` escapes, non-negative integers, and parenthesized comma-separated assignments recursively. Reject duplicate keys, trailing commas, non-base64 literal values, unmatched parentheses, newlines/control characters inside strings, and empty input.
- Recognize block kinds before parsing the rest as assignments. `begin`/`end` are lowercase and accept no assignments. Unknown bare words are syntax errors.
- `parse_assignment_list` is a public helper returning a `dict[str, object]`.

- [ ] **Step 4: Implement `markers.py`**

Details:

- Add `Language.from_suffix(suffix: str) -> Language | None` mapping `.v`, `.sv`, `.vh`, `.svh` to Verilog and `.vhd`, `.vhdl`, `.vhdp` to VHDL, case-insensitively.
- `Region(start, end, content)` is frozen. `load_regions` recognizes both canonical marker styles on otherwise-empty lines:
  - Verilog: optional whitespace + `` `pragma protect begin``/`` end`` + optional whitespace;
  - VHDL: optional whitespace + `` `protect begin``/`` end`` + optional whitespace.
- `start` is the beginning of the begin-marker line; `end` is the end of the end-marker line including its line ending. `content` is the exact text between the marker lines, including its newline.
- Nested begins, stray ends, unclosed begins, and empty regions raise `MalformedEnvelopeError` with a 1-based line number.

- [ ] **Step 5: Run tests**

Run: `uv run pytest tests/test_pragmas.py tests/test_markers.py -q`

Expected: all pass.

- [ ] **Step 6: Commit**

```powershell
git add src/veilhdl/pragmas.py src/veilhdl/markers.py tests/test_pragmas.py tests/test_markers.py
git commit -m "feat: parse pragmas and HDL protection markers"
```

---

### Task 4: Implement V1 envelope parsing, rendering, encryption, and decryption

**Files:**
- Create: `src/veilhdl/envelope.py`
- Modify: `src/veilhdl/models.py`
- Test: `tests/test_envelope.py`

**Interfaces:**
- Consumes: Tasks 1-3 and `keyblock` internals? No.
- Produces: `Envelope`, `KeyBlock`, `ParsedKey`? Internal frozen models; `parse_document(text) -> tuple[Envelope, ...]`, `encrypt_envelope(plaintext, recipients, *, language, data_method, line_length) -> str`, `decrypt_envelope(envelope, private_keys) -> str`, `describe_envelope(envelope, index) -> EnvelopeInfo`, `contains_key_public_key` is not needed here.

- [ ] **Step 1: Write failing envelope tests**

```python
# tests/test_envelope.py (key cases)
import base64
import pytest
from veilhdl import Language, Recipient, crypto
from veilhdl.envelope import decrypt_envelope, encrypt_envelope, parse_document
from veilhdl.errors import MalformedEnvelopeError, UnsupportedFeatureError


def test_envelope_roundtrip_multiple_recipients(rsa_keys):
    recipients = (
        Recipient("Vendor A", "A-RSA-1", rsa_keys[0].public_key()),
        Recipient("Vendor B", "B-RSA-1", rsa_keys[1].public_key()),
    )
    text = encrypt_envelope("module secret; endmodule\n", recipients, language=Language.VERILOG,
                            data_method="aes128-cbc", line_length=64)
    envelopes = parse_document(text)
    assert len(envelopes) == 1
    envelope = envelopes[0]
    assert envelope.version == 1 and len(envelope.key_blocks) == 2
    assert envelope.data_method == "aes128-cbc"
    assert decrypt_envelope(envelope, [rsa_keys[1]]) == "module secret; endmodule\n"
    assert decrypt_envelope(envelope, [rsa_keys[2], rsa_keys[1]]) == "module secret; endmodule\n"
    assert "module secret" not in text


def test_tolerant_parsing_options_blocks_and_byte_counts(rsa_keys):
    canonical = encrypt_envelope("secret;\n", (Recipient("V", "K", rsa_keys[0].public_key()),),
                                 language=Language.VHDL, data_method="aes192-cbc", line_length=76)
    combined = canonical.replace("version = 1", "version=1").replace(
        "`protect key_keyowner = \"V\"\n`protect key_keyname = \"K\"\n`protect key_method = \"rsa\"",
        "`protect key_keyowner=\"V\", key_keyname=\"K\", key_method=\"rsa\"",
    )
    # keep the payload/line-length fields valid after the textual rewrite
    assert decrypt_envelope(parse_document(combined)[0], [rsa_keys[0]]) == "secret;\n"


@pytest.mark.parametrize("mutate,error", [
    (lambda s: s.replace("version = 1", "version = 2"), UnsupportedFeatureError),
    (lambda s: s.replace("aes128-cbc", "des-cbc"), UnsupportedFeatureError),
    (lambda s: s.replace("key_method = \"rsa\"", "key_method = \"oaep\""), UnsupportedFeatureError),
    (lambda s: s.replace("key_method = \"rsa\"", "key_method = \"rsa\"\n`pragma protect license_expiration = 1"),
     UnsupportedFeatureError),
    (lambda s: s.replace("data_block\n", "data_block\n!!!!\n"), MalformedEnvelopeError),
])
def test_reject_unsupported_and_malformed_envelopes(rsa_keys, mutate, error):
    text = encrypt_envelope("secret;\n", (Recipient("V", "K", rsa_keys[0].public_key()),),
                            language=Language.VERILOG, data_method="aes128-cbc", line_length=76)
    with pytest.raises(error):
        parse_document(mutate(text))


def test_padding_and_tampering_are_rejected(rsa_keys):
    recipient = Recipient("V", "K", rsa_keys[0].public_key())
    text = encrypt_envelope("secret;\n", (recipient,), language=Language.VERILOG,
                            data_method="aes128-cbc", line_length=76)
    envelope = parse_document(text)[0]
    with pytest.raises(Exception):
        decrypt_envelope(envelope, [rsa_keys[2]])
```

Additional required assertions: wrong `bytes=` value raises; missing key/data block raises; Base64 with non-alphabet characters raises; wrong IV/ciphertext length raises; top-level `author`/`encrypt_agent_info` are tolerated; `key_public_key` inside an envelope is rejected; `end_protected` missing raises; V2 `begin_commonblock` raises `UnsupportedFeatureError`; all `bytes` fields equal decoded lengths; default line length output never exceeds the requested width.

- [ ] **Step 2: Run tests and confirm failure**

Run: `uv run pytest tests/test_envelope.py -q`

Expected: import error for `veilhdl.envelope`.

- [ ] **Step 3: Implement `envelope.py`**

Data models:

```python
@dataclass(frozen=True)
class KeyBlock:
    key_owner: str
    key_name: str
    key_method: str
    payload: bytes

@dataclass(frozen=True)
class Envelope:
    start: int
    end: int
    start_line: int
    end_line: int
    version: int
    data_method: str
    encrypt_agent: str | None
    key_blocks: tuple[KeyBlock, ...]
    data: bytes
```

Parsing:

- Scan lines from `iter_lines`; a `begin_protected` directive opens an envelope. Ignore non-envelope text. Calls to `parse_protect_line` that raise `PragmaSyntaxError` inside an envelope are converted to `MalformedEnvelopeError` with line number.
- Maintain pending properties and one active payload buffer (`key_block` or `data_block`). A new pragma line finalizes the active block before being processed. Non-pragma lines are payload only while a block is active; nonblank text between directives outside a block is malformed.
- Combine comma-separated assignments on a directive. Accept these safe descriptive properties: `author`, `author_info`, `comment`, `encrypt_agent`, `encrypt_agent_info`. Accept `version`, `data_method`, `key_keyowner`, `key_keyname`, `key_method`, and block-scoped `encoding`. Reject other property names as unsupported. Key blocks require owner, name, and RSA method. Data block requires `data_method`. A key block requires a data block and vice versa; exactly one data block per envelope; one or more keys; no duplicate data block. Reject trailing assignments on `begin_protected`/`end_protected`.
- Encoding may be absent (Base64 default) or a dict containing `enctype`, optional `line_length`, optional `bytes`. Require case-insensitive `base64`; optional fields must be integers and `bytes` must equal the decoded payload length. Reject unknown encoding fields. Strip ASCII whitespace from payload lines and decode with `base64.b64decode(..., validate=True)`; empty payload or bad Base64 is malformed.
- Key and data blocks may be closed by a following property line, another block, or `end_protected`; data after `data_block` is collected until the next pragma. Version, data method, key blocks, and data block are validated before returning. Only version `"1"` is supported; missing version or data method and malformed numeric values are malformed; `version = 2` or unsupported key/data methods are unsupported-feature errors.
- `start` is the first character of the begin line; `end` includes the end line's newline. Line numbers in the dataclass are 1-based.

Rendering and cryptography:

- `encrypt_envelope` validates line length, method, recipients, duplicate owner/name, and at least one recipient. Call `crypto.encrypt_payload` and wrap the same session key for every recipient. Canonical prefix is `` `pragma protect`` for Verilog and `` `protect`` for VHDL.
- Canonical field order: `begin_protected`, `version = 1`, `encrypt_agent = "veilhdl"`, `data_method`, then for each recipient `key_keyowner`, `key_keyname`, `key_method = "rsa"`, `encoding = (enctype = "base64", line_length = N, bytes = M)`, `key_block`, wrapped Base64, then data `encoding`, `data_block`, payload Base64, `end_protected`. Join LF. Escape a backslash as `\\` and double quote as `\"` in pragma strings, although recipient metadata forbids quotes.
- Base64 wraps at exactly the requested width where possible; `bytes` is decoded length.
- `decrypt_envelope` tries every supplied private key on every key block, deduplicates recovered session keys, decrypts the data block, and validates UTF-8. If no key block yields an expected-length session key, raise `DecryptionError` naming only recipient metadata. If recovered keys exist but none decrypt to valid padding/UTF-8, raise `DecryptionError`; if more than one distinct plaintext is produced, raise `DecryptionError` about ambiguity. Do not include secret bytes in messages.
- `describe_envelope` returns `EnvelopeInfo` from Task 1's models (add fields there: `index`, `start_line`, `end_line`, `version`, `data_method`, `encrypt_agent`, `key_blocks` as tuple of `KeyBlockInfo(key_owner, key_name, key_method, payload_bytes)`, `data_bytes`). Keep descriptions immutable.

- [ ] **Step 4: Run tests**

Run: `uv run pytest tests/test_envelope.py -q`

Expected: all pass.

- [ ] **Step 5: Commit**

```powershell
git add src/veilhdl/envelope.py src/veilhdl/models.py tests/test_envelope.py
git commit -m "feat: implement IEEE 1735 V1 envelopes"
```

---

### Task 5: Expose the high-level library API

**Files:**
- Create: `src/veilhdl/api.py`
- Modify: `src/veilhdl/__init__.py`
- Test: `tests/test_api.py`

**Interfaces:**
- Consumes: `envelope.encrypt_envelope`, `decrypt_envelope`, `parse_document`, `describe_envelope`; `markers.load_regions`; `crypto.validate_line_length`, `normalize_data_method`.
- Produces: `protect`, `unprotect`, `inspect_protected`.

- [ ] **Step 1: Write failing API tests**

```python
# tests/test_api.py (core cases)
import pytest
from veilhdl import Language, Recipient, inspect_protected, protect, unprotect
from veilhdl.errors import DecryptionError, MalformedEnvelopeError, PolicyError


def test_protect_and_unprotect_partial_verilog(rsa_keys):
    recipient = Recipient("Vendor", "KEY-1", rsa_keys[0].public_key())
    source = "module top;\n`pragma protect begin\nwire hidden;\n`pragma protect end\nendmodule\n"
    protected = protect(source, [recipient], language=Language.VERILOG)
    assert "module top;" in protected and "endmodule" in protected
    assert "wire hidden" not in protected
    assert unprotect(protected, [rsa_keys[0]]) == "module top;\nwire hidden;\nendmodule\n"
    info = inspect_protected(protected)
    assert len(info) == 1 and info[0].version == 1


def test_whole_file_and_vhdl_and_multiple_regions(rsa_keys):
    recipient = Recipient("Vendor", "KEY-1", rsa_keys[0].public_key())
    whole = "module top;\nwire hidden;\nendmodule\n"
    assert unprotect(protect(whole, [recipient], language=Language.VERILOG), [rsa_keys[0]]) == whole
    vhdl = "library ieee;\n`protect begin\nsignal x : bit;\n`protect end\n"
    protected = protect(vhdl, [recipient], language=Language.VHDL)
    assert unprotect(protected, [rsa_keys[0]]) == vhdl.replace(
        "`protect begin\n", "").replace("`protect end\n", "")
    multi = "a\n`pragma protect begin\nx\n`pragma protect end\nb\n`pragma protect begin\ny\n`pragma protect end\nc\n"
    result = unprotect(protect(multi, [recipient], language=Language.VERILOG), [rsa_keys[0]])
    assert result == "a\nx\nb\ny\nc\n"


def test_rejections_and_no_partial_decrypt(rsa_keys):
    recipient = Recipient("Vendor", "KEY-1", rsa_keys[0].public_key())
    for source in ("", "`pragma protect begin\n`pragma protect end\n"):
        with pytest.raises((PolicyError, MalformedEnvelopeError)):
            protect(source, [recipient], language=Language.VERILOG)
    with pytest.raises(PolicyError):
        protect("module m; endmodule\n", [], language=Language.VERILOG)
    with pytest.raises(DecryptionError):
        unprotect("module m; endmodule\n", [rsa_keys[0]])
    protected = protect("secret;\n", [recipient], language=Language.VERILOG)
    with pytest.raises(PolicyError):
        protect(protected, [recipient], language=Language.VERILOG)
```

Add tests for data methods, line-length rejection, wrong private key, multi-key wrong-then-right ordering, invalid private-key objects, whitespace-only blocks, line-ending preservation, and inspect metadata.

- [ ] **Step 2: Run tests and confirm failure**

Run: `uv run pytest tests/test_api.py -q`

Expected: import error for public functions.

- [ ] **Step 3: Implement `api.py` and export functions**

```python
def protect(
    source: str,
    recipients: Sequence[Recipient],
    *,
    language: Language,
    data_method: str = "aes128-cbc",
    line_length: int = 76,
    allow_legacy_rsa: bool = False,
) -> str: ...

def unprotect(source: str, private_keys: Sequence[rsa.RSAPrivateKey]) -> str: ...

def inspect_protected(source: str) -> tuple[EnvelopeInfo, ...]: ...
```

Rules:

- Coerce `language = Language(language)` and raise `PolicyError` on invalid value. Require non-empty `source`.
- Validate recipients before encryption: non-empty; all `Recipient`; unique `(key_owner, key_name)`; RSA key; enforce minimum 2048 bits unless `allow_legacy_rsa`; if a smaller key is permitted, issue `warnings.warn(..., UserWarning)` naming only owner/name and bits.
- Call `parse_document(source)` before encrypting; if it finds any envelope, raise `PolicyError` about already-protected input. Any malformed/unsupported existing envelope should surface rather than being double-encrypted.
- Load marker regions; if present, replace each region's exact span with `encrypt_envelope(region.content, ...)`; otherwise wrap the whole source. Use each region's own random key/IV. Concatenate outside text unchanged.
- `inspect_protected` returns tuple ordered by document position.
- `unprotect` validates supplied private-key objects, requires at least one, parses all envelopes and fails if none exist, decrypts all envelopes first, then replaces spans from left to right with decrypted content. If any envelope fails, raise before returning. Warn for private keys below 2048 bits.

Update `__init__.py` to export `protect`, `unprotect`, `inspect_protected` and add them to `__all__`.

- [ ] **Step 4: Run API and envelope tests**

Run: `uv run pytest tests/test_api.py tests/test_envelope.py -q`

Expected: all pass.

- [ ] **Step 5: Commit**

```powershell
git add src/veilhdl/api.py src/veilhdl/__init__.py tests/test_api.py
git commit -m "feat: add public IEEE 1735 protect/unprotect API"
```

---

### Task 6: Implement recipient keyrings and vendor key-source handling

**Files:**
- Create: `src/veilhdl/keyring.py`
- Create: `src/veilhdl/key_sources.py`
- Test: `tests/test_keyring.py`
- Test: `tests/test_key_sources.py`

**Interfaces:**
- Consumes: Task 1 models/errors, Task 2 crypto.
- Produces: `load_keyring(path) -> tuple[Recipient, ...]`; `ExtractedKey(key_owner, key_name, public_key, fingerprint)`, `KeyCandidate(key, vendor, source_kind, source)`, `resolve_imported_keys(text, owner, key_name) -> tuple[ExtractedKey, ...]`, `download_https(url, *, opener=None) -> tuple[bytes, str]`, `validate_fingerprint_pin(keys, expected) -> None`, `read_local_source(path) -> str`, `read_source(source, *, opener=None) -> tuple[str, str, str]` returning `(text, source_kind, source_value)`.

> Implementation note: use `MAX_SOURCE_BYTES = 2 * 1024 * 1024`.

- [ ] **Step 1: Write failing keyring and source tests**

```python
# tests/test_keyring.py
import pytest
from veilhdl.crypto import public_key_pem
from veilhdl.errors import KeyringError
from veilhdl.keyring import load_keyring


def test_keyring_relative_path_and_recipient(rsa_keys, tmp_path):
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "v.pem").write_bytes(public_key_pem(rsa_keys[0].public_key()))
    (tmp_path / "keyring.toml").write_text(
        '[[recipient]]\nkey_owner = "Vendor"\nkey_name = "KEY-1"\npublic_key = "keys/v.pem"\n',
        encoding="utf-8",
    )
    recipients = load_keyring(tmp_path / "keyring.toml")
    assert recipients[0].key_owner == "Vendor"
    with pytest.raises(KeyringError):
        load_keyring(tmp_path / "missing.toml")
```

Also test: no recipients, wrong/missing/extra field, duplicate owner/name, missing key file, non-RSA key, and malformed TOML all raise `KeyringError`.

```python
# tests/test_key_sources.py (core cases)
import base64
import pytest
from cryptography.hazmat.primitives import serialization
from veilhdl.crypto import public_key_fingerprint
from veilhdl.errors import KeySourceError
from veilhdl.key_sources import resolve_imported_keys, extract_public_key_blocks


def _vendor_pubkey_block(public_key):
    der = public_key.public_bytes(serialization.Encoding.DER,
                                 serialization.PublicFormat.SubjectPublicKeyInfo)
    b64 = base64.b64encode(der).decode()
    return (
        '`pragma protect key_keyowner = "Example Vendor"\n'
        '`pragma protect key_keyname = "EXAMPLE-RSA-1"\n'
        '`pragma protect key_method = "rsa"\n'
        '`pragma protect key_public_key\n'
        + b64 + '\n'
        '`pragma protect end_toolblock\n'
    )


def test_extract_vendor_block_and_resolve_raw(rsa_keys):
    public = rsa_keys[0].public_key()
    keys = resolve_imported_keys(_vendor_pubkey_block(public), None, None)
    assert len(keys) == 1 and keys[0].key_owner == "Example Vendor"
    assert keys[0].fingerprint == public_key_fingerprint(public)
    raw = public.public_bytes(serialization.Encoding.PEM,
                              serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with pytest.raises(KeySourceError):
        resolve_imported_keys(raw, None, None)
    raw_keys = resolve_imported_keys(raw, "Vendor", "KEY-1")
    assert raw_keys[0].key_name == "KEY-1"
```

Add tests for malformed block syntax, missing metadata, non-RSA method, metadata override rejection, multiple blocks, X.509 certificate, Base64 DER raw keys, size limit, and fake-opener HTTPS checks.

- [ ] **Step 2: Run tests and confirm failure**

Run: `uv run pytest tests/test_keyring.py tests/test_key_sources.py -q`

Expected: import errors for new modules.

- [ ] **Step 3: Implement `keyring.py`**

- Parse TOML with `tomllib`; catch parse and filesystem errors as `KeyringError`.
- Require top-level only `recipient`, which must be a non-empty list of tables with exactly `key_owner`, `key_name`, and string `public_key`.
- Resolve relative key paths against the keyring directory. Reject duplicate `(key_owner, key_name)` pairs. Load using `crypto.load_public_key`; convert any failure to `KeyringError` with the key path and recipient but no key material.
- Do not enforce the 2048-bit policy in the keyring loader; encryption policy remains in `protect`.

- [ ] **Step 4: Implement `key_sources.py`**

Details:

- `extract_public_key_blocks(text)` scans lines with `iter_lines`/`parse_protect_line`, collecting payload after `key_public_key` and finalizing at the next pragma. It works for both Verilog `` `pragma protect`` and VHDL `` `protect`` styles and ignores `key_public_key` occurrences inside `begin_protected ... end_protected`. Property assignments may be split or comma-combined. Safe metadata: `key_keyowner`, `key_keyname`, `key_method`, optional `key_public_key` encoding tuple. Missing owner/name, non-RSA method, malformed syntax, invalid Base64, invalid key, or non-RSA key raise `KeySourceError`.
- Payload is decoded as Base64 DER SPKI through `crypto.load_public_key`; fingerprint uses `crypto.public_key_fingerprint`. Deduplicate extracted blocks by fingerprint inside one call only when metadata is identical; conflicting metadata for the same fingerprint raises `KeySourceError`.
- `resolve_imported_keys(text, owner, key_name)`: if blocks exist, reject non-None owner or key_name and return blocks. Otherwise require both overrides, parse the entire text via `crypto.load_public_key` (strip whitespace except PEM), validate identity, and return one key. If both blocks and raw interpretation fail, raise `KeySourceError` saying no public key blocks or raw RSA public key were recognized.
- `read_local_source(path)`: regular file, at most 2 MiB, UTF-8 decode strict, reject NUL characters, return text.
- `read_source(source, opener=...)`: URL sources start with `https://` or `http://`; call `download_https` (which rejects non-HTTPS); local sources use `read_local_source`. Return `(text, "url"|"file", final_url|absolute_path_string)`.
- `download_https(url, *, opener=None)`: reject non-HTTPS before opening; create a `urllib.request.Request` with a normal User-Agent; call the opener as `opener(request, timeout=20)` (default `urllib.request.urlopen`); after redirects require the final scheme to be `https`; read at most `MAX_SOURCE_BYTES + 1` bytes; reject over-limit, empty, non-UTF-8, or NUL content. Return `(bytes, final_url)`. Wrap network/HTTP errors in `KeySourceError` without leaking response bodies. `validate_fingerprint_pin(keys, expected)` requires exactly one key and a case-insensitive 64-hex-character fingerprint, compares with `hmac.compare_digest`, and raises `KeySourceError` on a length mismatch or value mismatch. The CLI calls this helper.
- Constants and functions must be deterministic for tests; opener is the only injectable network seam.

- [ ] **Step 5: Run tests**

Run: `uv run pytest tests/test_keyring.py tests/test_key_sources.py -q`

Expected: all pass.

- [ ] **Step 6: Commit**

```powershell
git add src/veilhdl/keyring.py src/veilhdl/key_sources.py tests/test_keyring.py tests/test_key_sources.py
git commit -m "feat: add keyring loading and vendor key-source parsing"
```

---

### Task 7: Implement vendor discovery and the provenance-recording registry

**Files:**
- Create: `src/veilhdl/vendor_registry.py`
- Test: `tests/test_vendor_registry.py`

**Interfaces:**
- Consumes: `key_sources.ExtractedKey`, `KeyCandidate`, `resolve_imported_keys`, `crypto`, `models`.
- Produces: `FETCHABLE_VENDORS = ("amd", "siemens", "intel")`, `IMPORT_VENDORS = (..., "synopsys", "cadence", "other")`, `RegistryEntry`, `discover_vendor_keys(vendor, tool_root=None, key_name=None, *, env=None, which=shutil.which) -> tuple[KeyCandidate, ...]`, `register_keys(registry_dir, candidates, *, force=False, now=None) -> tuple[RegistryEntry, ...]`, `list_registered_keys(registry_dir) -> tuple[RegistryEntry, ...]`.

- [ ] **Step 1: Write failing discovery/registry tests**

```python
# tests/test_vendor_registry.py (core cases)
import base64
from cryptography.hazmat.primitives import serialization
from veilhdl import Recipient, Language, protect
from veilhdl.crypto import public_key_fingerprint
from veilhdl.keyring import load_keyring
from veilhdl.key_sources import KeyCandidate, ExtractedKey
from veilhdl.vendor_registry import discover_vendor_keys, register_keys, list_registered_keys


def _write_vendor_key(path, public_key, owner="Xilinx", name="xilinxt_2023_11", prefix="`pragma protect"):
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    data = "\n".join([
        f'{prefix} key_keyowner = "{owner}"',
        f'{prefix} key_keyname = "{name}"',
        f'{prefix} key_method = "rsa"',
        f"{prefix} key_public_key",
        base64.b64encode(der).decode(),
        f"{prefix} end_toolblock",
        "",
    ])
    path.write_text(data, encoding="utf-8")


def test_vendor_discovery_layouts_and_registry_roundtrip(rsa_keys, tmp_path):
    amd = tmp_path / "amd" / "Vivado" / "2024.2" / "data" / "pubkey"
    amd.mkdir(parents=True)
    _write_vendor_key(amd / "xilinxt_2023_11_active.v", rsa_keys[0].public_key())
    (amd / "README.txt").write_text("not a key\n", encoding="utf-8")
    discovered = discover_vendor_keys("amd", tmp_path / "amd")
    assert len(discovered) == 1 and discovered[0].key.key_name == "xilinxt_2023_11"
    registry = tmp_path / "registry"
    entries = register_keys(registry, discovered)
    assert len(entries) == 1
    assert (registry / "registry.json").is_file()
    keyring = registry / "keyring.toml"
    recipients = load_keyring(keyring)
    protected = protect("module m; endmodule\n", recipients, language=Language.VERILOG)
    assert protected.startswith("`pragma protect begin_protected")
    assert register_keys(registry, discovered)[0].fingerprint == entries[0].fingerprint
    assert len(list_registered_keys(registry)) == 1
```

Add tests for Siemens `keyring` and Intel `public_keys` layouts, environment auto-detection with monkeypatched env/which, key-name filtering, malformed vendor block failure, wrong metadata conflict, `--force` replacement, missing registry dir listing, and generated keyring path resolution.

- [ ] **Step 2: Run tests and confirm failure**

Run: `uv run pytest tests/test_vendor_registry.py -q`

Expected: import error for `veilhdl.vendor_registry`.

- [ ] **Step 3: Implement discovery**

- Vendors and relative dirs:
  - AMD: env `XILINX_VIVADO`; executable `vivado`; accept explicit root variants pointing at a pubkey dir, `version/data/pubkey`, `Vivado/version/data/pubkey`, `version/Vivado/data/pubkey`; implement bounded globs for one-level version layouts.
  - Siemens: env `QUESTA_HOME`, `MODELSIM`, `MODEL_TECH`; executable `vsim`; accept a keyring dir, root containing `keyring`, or a parent install layout containing `*/keyring`; include the parent of `MODEL_TECH` when it points into `win64`/`bin`.
  - Intel: env `QUARTUS_ROOTDIR`, `QUARTUS_ROOTDIR_OVERRIDE`; executable `quartus_sh`; accept a public-keys dir, `common/misc/public_keys`, `quartus/common/misc/public_keys`, or the same below an install root.
- Explicit `--tool-root` must be checked before env/PATH discovery. If provided and no usable directory exists, raise `KeySourceError` naming the vendor and expected layouts; do not silently fall back.
- Return candidate files sorted by path. Reject symlink, non-file, larger than 2 MiB, non-UTF-8, or NUL text. Files with no recognizable key blocks are skipped. Files with `key_public_key` but malformed metadata/syntax or invalid key fail with path context and no payload bytes. Deduplicate by fingerprint; conflicting metadata for the same fingerprint is a `KeySourceError`.
- Apply exact `key_name` filter when supplied; if none matches, raise `KeySourceError`. Build `KeyCandidate(key, vendor, "tool", str(path))`.
- `which` must be called for the vendor's executable only; guard against `None`. Never recurse beyond the documented glob depth. All discovery functions accept injected `env`; use `os.environ` if omitted.

- [ ] **Step 4: Implement registration and listing**

Registry schema:

```json
{
  "schema_version": 1,
  "keys": [
    {
      "key_owner": "Xilinx",
      "key_name": "xilinxt_2023_11",
      "fingerprint_sha256": "...",
      "rsa_bits": 2048,
      "file": "keys/...pem",
      "source_kind": "tool",
      "vendor": "amd",
      "source": "C:/.../xilinxt_2023_11_active.v",
      "imported_at": "2026-12-30T10:00:00Z"
    }
  ]
}
```

- `register_keys` validates nonempty candidates and unique owner/name identities within the batch. Load existing registry if present (validate schema and entries; missing/corrupt -> `RegistryError`). Same owner/name + same fingerprint is idempotent; different fingerprint requires `force=True`, otherwise fail before writing. With force, replace that owner/name entry. Append new identities.
- Normalize keys into `keys/<safe-owner>-<safe-name>-<fingerprint[:12]>.pem`. Safe names keep ASCII letters/digits/`-_.`, replace other runs with `-`, strip leading/trailing `-`/`.`, limit component length to 40, default `key`. Never use untrusted paths directly.
- Write key PEMs, `registry.json`, and generated `keyring.toml` atomically with temp siblings. Key files are written before index files. Preserve pre-existing registry content on failure and remove newly written files; best-effort rollback is required. `imported_at` uses UTC seconds and `Z` suffix, injectable `now` for tests.
- Generated TOML uses only `[[recipient]]` with `key_owner`, `key_name`, and `public_key = "keys/<basename>"`; valid TOML basic strings; relative paths.
- Listing loads and validates the registry; nonexistent directory/file returns an empty tuple. Reject entries whose `file` escapes the registry root or points to a missing/non-RSA key when registering/loading for encryption. `register_keys` returns entries for the candidates just registered/replaced, in order.

- [ ] **Step 5: Run tests**

Run: `uv run pytest tests/test_vendor_registry.py -q`

Expected: all pass.

- [ ] **Step 6: Commit**

```powershell
git add src/veilhdl/vendor_registry.py tests/test_vendor_registry.py
git commit -m "feat: discover and register vendor public keys"
```

---

### Task 8: Implement safe file output and the command-line interface

**Files:**
- Create: `src/veilhdl/fileio.py`
- Create: `src/veilhdl/cli.py`
- Modify: `src/veilhdl/__main__.py`
- Test: `tests/test_cli.py`

**Interfaces:**
- Consumes: all prior tasks.
- Produces: `write_files_atomic(files: Mapping[Path, tuple[bytes, int]], force: bool) -> None`; `build_parser() -> ArgumentParser`; `main(argv=None) -> int`.

- [ ] **Step 1: Write failing CLI tests**

```python
# tests/test_cli.py (representative flows)
from pathlib import Path
from veilhdl.cli import main


def test_cli_keygen_encrypt_decrypt_inspect(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["keygen", "--prefix", "demo"]) == 0
    assert (tmp_path / "demo-private.pem").is_file()
    (tmp_path / "keyring.toml").write_text(
        '[[recipient]]\nkey_owner = "Demo"\nkey_name = "DEMO-RSA-1"\npublic_key = "demo-public.pem"\n',
        encoding="utf-8",
    )
    (tmp_path / "counter.v").write_text("module top; endmodule\n", encoding="utf-8")
    assert main(["encrypt", "counter.v", "--keyring", "keyring.toml"]) == 0
    assert (tmp_path / "counter.protected.v").is_file()
    assert main(["inspect", "counter.protected.v", "--json"]) == 0
    assert '"version": 1' in capsys.readouterr().out
    assert main(["decrypt", "counter.protected.v", "--key", "demo-private.pem"]) == 0
    assert (tmp_path / "counter.protected.decrypted.v").read_text(encoding="utf-8") == "module top; endmodule\n"


def test_cli_refuses_overwrite_and_failed_decrypt(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "input.v").write_text("module m; endmodule\n", encoding="utf-8")
    assert main(["keygen", "--prefix", "a"]) == 0
    assert main(["keygen", "--prefix", "b"]) == 0
    (tmp_path / "k.toml").write_text(
        '[[recipient]]\nkey_owner="A"\nkey_name="A"\npublic_key="a-public.pem"\n', encoding="utf-8"
    )
    assert main(["encrypt", "input.v", "--keyring", "k.toml"]) == 0
    target = tmp_path / "counter.protected.v"
    target.write_text("keep", encoding="utf-8")
    assert main(["encrypt", "input.v", "--keyring", "k.toml"]) == 2
    assert target.read_text(encoding="utf-8") == "keep"
    (tmp_path / "out.v").write_text("keep2", encoding="utf-8")
    assert main(["decrypt", "input.v", "--key", "a-private.pem", "--output", "out.v", "--force"]) == 2
    assert (tmp_path / "out.v").read_text(encoding="utf-8") == "keep2"
```

Add CLI tests for default output names, `--language` on unknown suffix, `--output` equal to input, `--force` overwrite success, malformed input, wrong key, missing key file, Unicode source, `inspect` on unprotected text, `--line-length` bounds, legacy-key flag/warning, and `keys fetch/import/list` against fixture tool dirs. For URL import, monkeypatch `veilhdl.cli.download_https` to return fixture key bytes and the final URL; this exercises CLI orchestration without live network access.

- [ ] **Step 2: Run tests and confirm failure**

Run: `uv run pytest tests/test_cli.py -q`

Expected: import error for `veilhdl.cli`.

- [ ] **Step 3: Implement `fileio.py`**

- Validate all destinations first; duplicate destination paths are an error. If any destination exists and `force` is false, fail before writing anything.
- Create temporary sibling files with `tempfile.mkstemp(dir=destination.parent)`, write bytes, flush/fsync, set requested mode (`0o600` private, `0o644` public), then replace all destinations. On failure, remove temps and roll back already-replaced destinations using saved prior bytes (or remove newly created ones). Do not create missing parent directories implicitly.
- Catch filesystem failures in the CLI as user-facing errors. Do not print decrypted content on failure.

- [ ] **Step 4: Implement `cli.py`**

Subcommands and flags exactly as the spec in §3.1. Required behavior:

- Use a custom `ArgumentParser` that turns parse errors into a typed usage error so `main` returns 2 rather than raising `SystemExit`; `--help` may still exit normally. Add top-level `--version`.
- `keygen`: choices 2048/3072/4096; validate prefix as `[A-Za-z0-9._-]+` and not `.`/`..`; ensure `--out-dir`; write private (0o600) and public (0o644) atomically; refuse overwrite unless `--force`.
- `encrypt`: required input and `--keyring`; output default stem with `.protected`; infer language from suffix unless `--language`; validate line length 16-4096; normalize/validate method; load recipients with `load_keyring`; call `protect`; fail before writing if output resolves to input even with `--force`.
- `decrypt`: required input and repeatable `--key`; output default stem with `.decrypted`; load each private key via `crypto.load_private_key` with context; call `unprotect`; same overwrite/input checks.
- `inspect`: print JSON `{"envelopes": [asdict(info), ...]}` for `--json`; otherwise human-readable envelope index, version, method, agent, line range, data byte count, and recipient metadata. Never print a "verified" claim. Empty result prints a clear no-envelopes message and exits 0 for inspect; decrypt on no envelopes returns 2.
- `keys fetch`: vendor choices amd/siemens/intel; optional tool-root, key-name, registry-dir (default `vendor-keys`), force, json. Call discovery then registration; print registered entries.
- `keys import`: positional SOURCE, required vendor choices all six, optional owner/key-name/sha256/registry-dir/force/json. Use `read_source`; resolve keys; reject owner/name overrides when blocks exist; apply fingerprint pin only when exactly one key; warn on stderr when no pin; register and print.
- `keys list`: registry-dir and json; empty message, otherwise metadata table/JSON.
- Catch `IEEE1735Error`, `OSError`, and `UnicodeError` at the command boundary, print `error: ...` to stderr, return 2. Do not catch unexpected programming errors. Do not include secrets.
- Human keys output must include owner/name, bits, fingerprint, source kind/vendor/source path. JSON output uses the registry entries.

- [ ] **Step 5: Implement entry points**

`src/veilhdl/__main__.py`:

```python
import sys

from .cli import main


if __name__ == "__main__":
    sys.exit(main())
```

The project script points at `veilhdl.cli:main`.

- [ ] **Step 6: Run CLI tests**

Run: `uv run pytest tests/test_cli.py -q`

Expected: all pass.

- [ ] **Step 7: Commit**

```powershell
git add src/veilhdl/fileio.py src/veilhdl/cli.py src/veilhdl/__main__.py tests/test_cli.py
git commit -m "feat: add safe CLI for protection and vendor key registration"
```

---

### Task 9: Add OpenSSL interoperability tests, documentation, examples, and final verification

**Files:**
- Create: `tests/test_openssl_interop.py`
- Modify: `README.md`
- Create: `SECURITY.md`
- Create: `examples/counter.v`
- Create: `examples/counter.vhd`
- Create: `examples/keyring.toml`
- Possibly modify: implementation files found by final tests/lint.

**Interfaces:**
- Consumes: public API/CLI; no new runtime API.
- Produces: externally validated crypto format and complete user documentation.

- [ ] **Step 1: Add OpenSSL interoperability tests**

Use `pytest.mark.skipif(shutil.which("openssl") is None, ...)`. Test both directions with a fresh temp directory:

1. `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out priv.pem`; `openssl pkey -in priv.pem -pubout -out pub.pem`.
2. Create a keyring pointing at `pub.pem`, call `protect` on an HDL block or use CLI, parse the envelope, and decode the key and data payloads.
3. `openssl pkeyutl -decrypt -inkey priv.pem -in wrapped.bin -out session.bin -pkeyopt rsa_padding_mode:pkcs1`; split data into IV and ciphertext; `openssl enc -d -aes-128-cbc -K <hex> -iv <hex> -in cipher.bin -out plain.bin`; compare `plain.bin` to the original HDL bytes.
4. In the reverse direction, use OpenSSL `pkeyutl -encrypt -pubin -inkey pub.pem -pkeyopt rsa_padding_mode:pkcs1` and `openssl enc -aes-128-cbc` with random key/IV, build a canonical envelope in the test, and compare `unprotect` output to the original plaintext.

Keep subprocess calls platform-neutral (use hex key/IV arguments and files), assert return codes, and capture stderr for useful failure messages. Do not use vendor private keys.

- [ ] **Step 2: Run OpenSSL tests**

Run: `uv run pytest tests/test_openssl_interop.py -q`

Expected: pass when OpenSSL is available; explicitly skipped otherwise.

- [ ] **Step 3: Write documentation and examples**

README sections:

- what the project does and the supported/unsupported V1 profile;
- install with `uv sync`, quickstart using `keygen`, keyring TOML, encrypt/decrypt/inspect;
- vendor key workflow: `keys fetch` for AMD/Siemens/Intel local installs and `keys import` for official files/URLs, with `--sha256` pinning advice; note Synopsys/Cadence may require manual extraction from official materials and no keys are bundled;
- library usage for `protect`, `unprotect`, `inspect_protected`;
- compatibility and validation status: no EDA tool acceptance was run here; OpenSSL interop is not EDA certification;
- security limitations: V1 unauthenticated AES-CBC, RSAES-PKCS1-v1.5, no rights MAC, legacy keys disabled by default, public-key authenticity is the user's responsibility;
- development commands.

SECURITY.md: concise threat model and limitations, private-key handling, vendor provenance/fingerprint caveat, and MIT license note.

Examples: a small Verilog counter, a small VHDL entity/architecture with protection markers, and a keyring TOML pointing to `demo-public.pem` (generated locally, not committed).

- [ ] **Step 4: Run formatting/lint fixes**

Run: `uv run ruff check .` and `uv run ruff format --check .`. Fix every reported issue by editing the source, then rerun. Do not disable rules globally to hide issues.

- [ ] **Step 5: Run the full test suite and CLI smoke test**

Run: `uv run pytest -q`, then in a temporary directory run the README quickstart (or test equivalent): keygen, keyring, encrypt, inspect, decrypt, and check recovered content.

Expected: full suite passes; CLI exit 0 for valid flows; output files correct.

- [ ] **Step 6: Commit**

```powershell
git add README.md SECURITY.md examples tests/test_openssl_interop.py
git commit -m "docs: document IEEE 1735 V1 toolkit and verify OpenSSL interop"
```

- [ ] **Step 7: Final independent review**

Inspect `git diff main~N..HEAD`/`git status`, confirm no private keys or fetched vendor keys are committed, rerun tests/lint if any fixes were made, and summarize supported behavior plus validation limits in the final response.
