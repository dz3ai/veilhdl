from __future__ import annotations

import base64
import binascii
import hmac
import urllib.request
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from . import crypto
from ._version import __version__
from .errors import KeySourceError, PolicyError
from .models import validate_key_identity
from .pragmas import PragmaSyntaxError, iter_lines, parse_protect_line

MAX_SOURCE_BYTES = 2 * 1024 * 1024
_KEY_PROPERTIES = {"key_keyowner", "key_keyname", "key_method", "encoding"}
_ENCODING_FIELDS = {"enctype", "line_length", "bytes"}


@dataclass(frozen=True)
class ExtractedKey:
    key_owner: str
    key_name: str
    public_key: RSAPublicKey
    fingerprint: str


@dataclass(frozen=True)
class KeyCandidate:
    key: ExtractedKey
    vendor: str
    source_kind: str
    source: str


def _decode_source_text(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise KeySourceError("key source must be bytes")
    if not data:
        raise KeySourceError("key source is empty")
    if len(data) > MAX_SOURCE_BYTES:
        raise KeySourceError(f"key source exceeds the {MAX_SOURCE_BYTES}-byte limit")
    if b"\x00" in data:
        raise KeySourceError("key source contains NUL bytes")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise KeySourceError("key source is not valid UTF-8 text") from exc


def _decode_key_payload(
    payload_lines: list[str],
    encoding: Any,
    line_number: int,
) -> bytes:
    compact = "".join("".join(payload_lines).split())
    if not compact:
        raise KeySourceError(f"key_public_key payload is empty near line {line_number}")
    try:
        raw = compact.encode("ascii")
        decoded = base64.b64decode(raw, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise KeySourceError(f"key_public_key payload is invalid Base64 near line {line_number}") from exc

    if encoding is None:
        return decoded
    if not isinstance(encoding, dict):
        raise KeySourceError(f"key_public_key encoding is not a tuple near line {line_number}")
    if set(encoding) - _ENCODING_FIELDS:
        raise KeySourceError(f"key_public_key encoding has unsupported fields near line {line_number}")
    enctype = encoding.get("enctype")
    if not isinstance(enctype, str):
        raise KeySourceError(f"key_public_key encoding is missing enctype near line {line_number}")
    if enctype.lower() != "base64":
        raise KeySourceError(f"key_public_key encoding {enctype!r} is not supported")
    if "line_length" in encoding:
        width = encoding["line_length"]
        if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
            raise KeySourceError(f"key_public_key line_length is invalid near line {line_number}")
    if "bytes" in encoding:
        declared = encoding["bytes"]
        if isinstance(declared, bool) or not isinstance(declared, int) or declared != len(decoded):
            raise KeySourceError(
                f"key_public_key byte count does not match its payload near line {line_number}"
            )
    return decoded


def _finish_key_block(
    properties: dict[str, Any],
    payload_lines: list[str],
    encoding: Any,
    line_number: int,
) -> ExtractedKey:
    owner = properties.pop("key_keyowner", None)
    name = properties.pop("key_keyname", None)
    method = properties.pop("key_method", "rsa")
    if not isinstance(owner, str) or not isinstance(name, str):
        raise KeySourceError(
            f"key_public_key block is missing key_keyowner or key_keyname near line {line_number}"
        )
    try:
        validate_key_identity(owner, name)
    except PolicyError as exc:
        raise KeySourceError(
            f"key_public_key block has invalid key metadata near line {line_number}: {exc}"
        ) from exc
    if not isinstance(method, str) or method.lower() != "rsa":
        raise KeySourceError(f"key_public_key block has unsupported key_method {method!r}")

    compact = "".join("".join(payload_lines).split())
    _decode_key_payload(payload_lines, encoding, line_number)
    try:
        public_key = crypto.load_public_key(compact.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise KeySourceError(
            f"key_public_key block does not contain a valid RSA public key near line {line_number}"
        ) from exc
    return ExtractedKey(
        key_owner=owner,
        key_name=name,
        public_key=public_key,
        fingerprint=crypto.public_key_fingerprint(public_key),
    )


def _ingest_key_properties(
    properties: dict[str, Any],
    values: dict[str, Any],
    line_number: int,
) -> None:
    for name, value in values.items():
        if name not in _KEY_PROPERTIES:
            continue
        if name in properties:
            raise KeySourceError(f"duplicate {name} before key_public_key near line {line_number}")
        if name in {"key_keyowner", "key_keyname"}:
            if not isinstance(value, str) or not value.strip():
                raise KeySourceError(f"invalid {name} near line {line_number}")
            try:
                validate_key_identity(value, "placeholder")
            except PolicyError as exc:
                raise KeySourceError(f"invalid {name} near line {line_number}: {exc}") from exc
            properties[name] = value
        elif name == "key_method":
            if not isinstance(value, str) or value.lower() != "rsa":
                raise KeySourceError(f"unsupported key_method {value!r} near line {line_number}")
            properties[name] = "rsa"
        elif name == "encoding":
            if not isinstance(value, dict):
                raise KeySourceError(f"key_public_key encoding must be a tuple near line {line_number}")
            properties[name] = value


def extract_public_key_blocks(text: str) -> tuple[ExtractedKey, ...]:
    if not isinstance(text, str):
        raise TypeError("key source must be text")
    extracted: list[ExtractedKey] = []
    properties: dict[str, Any] = {}
    collecting: list[str] | None = None
    collecting_encoding: Any = None
    in_protected = False

    def finish(line_number: int) -> None:
        nonlocal collecting, collecting_encoding
        if collecting is None:
            return
        extracted.append(_finish_key_block(properties, collecting, collecting_encoding, line_number))
        collecting = None
        collecting_encoding = None

    for line_number, line in enumerate(iter_lines(text), start=1):
        try:
            directive = parse_protect_line(line.content)
        except PragmaSyntaxError as exc:
            if in_protected:
                continue
            if line.content.lstrip().lower().startswith(("`pragma protect", "`protect")):
                raise KeySourceError(
                    f"malformed protect pragma in key source at line {line_number}: {exc}"
                ) from exc
            continue

        if directive is None:
            if collecting is not None:
                collecting.append(line.content)
            continue

        if collecting is not None:
            finish(line_number)

        kind = directive.kind
        if kind == "begin_protected":
            in_protected = True
            properties.clear()
            continue
        if kind == "end_protected":
            in_protected = False
            properties.clear()
            continue
        if in_protected:
            continue
        if kind == "key_public_key":
            _ingest_key_properties(properties, directive.values, line_number)
            collecting = []
            collecting_encoding = properties.pop("encoding", None)
            continue
        if kind is not None:
            continue
        _ingest_key_properties(properties, directive.values, line_number)

    finish(len(iter_lines(text)))

    unique: dict[str, ExtractedKey] = {}
    for key in extracted:
        existing = unique.get(key.fingerprint)
        if existing is None:
            unique[key.fingerprint] = key
        elif (existing.key_owner, existing.key_name) != (key.key_owner, key.key_name):
            raise KeySourceError("conflicting metadata for the same public key fingerprint")
    return tuple(unique.values())


def resolve_imported_keys(
    text: str,
    owner: str | None,
    key_name: str | None,
) -> tuple[ExtractedKey, ...]:
    blocks = extract_public_key_blocks(text)
    if blocks:
        if owner is not None or key_name is not None:
            raise KeySourceError("--owner and --key-name cannot be used when key blocks carry metadata")
        return blocks

    if owner is None or key_name is None:
        raise KeySourceError("a raw public key import requires both --owner and --key-name")
    try:
        validate_key_identity(owner, key_name)
    except PolicyError as exc:
        raise KeySourceError(f"invalid public-key metadata: {exc}") from exc
    try:
        public_key = crypto.load_public_key(text.encode("utf-8"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise KeySourceError("no public key blocks or raw RSA public key were recognized") from exc
    return (
        ExtractedKey(
            key_owner=owner,
            key_name=key_name,
            public_key=public_key,
            fingerprint=crypto.public_key_fingerprint(public_key),
        ),
    )


def read_local_source(path: str | Path) -> str:
    source_path = Path(path)
    try:
        if not source_path.is_file():
            raise KeySourceError(f"key source is not a regular file: {source_path}")
        if source_path.stat().st_size > MAX_SOURCE_BYTES:
            raise KeySourceError(f"key source exceeds the {MAX_SOURCE_BYTES}-byte limit")
        data = source_path.read_bytes()
    except OSError as exc:
        raise KeySourceError(f"cannot read key source {source_path}: {exc}") from exc
    return _decode_source_text(data)


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise KeySourceError("key source redirect left HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_https(
    url: str,
    *,
    opener: Callable[..., Any] | None = None,
) -> tuple[bytes, str]:
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise KeySourceError("only HTTPS URLs with a host are accepted for key import")

    request = urllib.request.Request(
        url,
        headers={"User-Agent": f"ieee1735/{__version__}"},
    )
    open_url = opener if opener is not None else urllib.request.build_opener(_HttpsOnlyRedirectHandler()).open
    response = None
    try:
        response = open_url(request, timeout=20)
        final_url = response.geturl()
        final = urlsplit(final_url)
        if final.scheme.lower() != "https" or not final.netloc:
            raise KeySourceError("key source redirect left HTTPS")
        data = response.read(MAX_SOURCE_BYTES + 1)
        if not isinstance(data, bytes):
            raise KeySourceError("key source response is not bytes")
        _decode_source_text(data)
        return data, final_url
    except KeySourceError:
        raise
    except (OSError, ValueError) as exc:
        raise KeySourceError("HTTPS retrieval of the key source failed") from exc
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            with suppress(OSError):
                close()


def read_source(
    source: str,
    *,
    opener: Callable[..., Any] | None = None,
) -> tuple[str, str, str]:
    if not isinstance(source, str) or not source.strip():
        raise KeySourceError("key source must not be empty")
    lowered = source.lower()
    if lowered.startswith(("https://", "http://")):
        data, final_url = download_https(source, opener=opener)
        return _decode_source_text(data), "url", final_url
    text = read_local_source(source)
    return text, "file", str(Path(source).resolve())


def validate_fingerprint_pin(keys: Sequence[ExtractedKey], expected: str) -> None:
    if not isinstance(expected, str):
        raise KeySourceError("--sha256 must be 64 hexadecimal characters")
    normalized = expected.strip().lower()
    if len(normalized) != 64 or any(char not in "0123456789abcdef" for char in normalized):
        raise KeySourceError("--sha256 must be 64 hexadecimal characters")
    keys = tuple(keys)
    if len(keys) != 1:
        raise KeySourceError("--sha256 fingerprint pinning requires exactly one imported key")
    if not hmac.compare_digest(normalized, keys[0].fingerprint):
        raise KeySourceError("public key fingerprint does not match --sha256")
