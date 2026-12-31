from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from . import crypto
from .errors import (
    DecryptionError,
    MalformedEnvelopeError,
    PolicyError,
    UnsupportedFeatureError,
)
from .models import EnvelopeInfo, KeyBlockInfo, Language, Recipient, validate_key_identity
from .pragmas import PragmaSyntaxError, iter_lines, parse_protect_line

_SAFE_FIELDS = {"author", "author_info", "comment", "encrypt_agent_info"}
_ENCODING_FIELDS = {"enctype", "line_length", "bytes"}
_BEGIN_LIKE_RE = re.compile(
    r"^[ \t]*(?:`pragma[ \t]+protect|`protect)[ \t]+begin_protected(?=$|[,\s])",
    re.IGNORECASE,
)
_ENCRYPT_AGENT = "ieee1735"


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


def _pragma_prefix(language: Language) -> str:
    if language is Language.VERILOG:
        return "`pragma protect"
    return "`protect"


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _wrap_base64(data: bytes, width: int) -> list[str]:
    encoded = base64.b64encode(data).decode("ascii")
    return [encoded[index : index + width] for index in range(0, len(encoded), width)]


def encrypt_envelope(
    plaintext: str,
    recipients: Sequence[Recipient],
    *,
    language: Language,
    data_method: str,
    line_length: int,
) -> str:
    if not isinstance(plaintext, str):
        raise TypeError("plaintext must be text")
    try:
        language = Language(language)
    except ValueError as exc:
        raise PolicyError(f"unsupported HDL language: {language!r}") from exc
    line_length = crypto.validate_line_length(line_length)
    method = crypto.normalize_data_method(data_method)
    recipients = tuple(recipients)
    if not recipients:
        raise PolicyError("at least one recipient is required")

    seen: set[tuple[str, str]] = set()
    for recipient in recipients:
        if not isinstance(recipient, Recipient):
            raise PolicyError("recipients must be Recipient instances")
        identity = (recipient.key_owner, recipient.key_name)
        if identity in seen:
            raise PolicyError("duplicate recipient key owner and key name")
        seen.add(identity)

    session_key, data_payload = crypto.encrypt_payload(plaintext.encode("utf-8"), method)
    wrapped_keys: list[bytes] = []
    for recipient in recipients:
        try:
            wrapped_keys.append(crypto.encrypt_session_key(session_key, recipient.public_key))
        except ValueError as exc:
            raise PolicyError("recipient RSA key is too small for the session key") from exc

    prefix = _pragma_prefix(language)
    lines = [
        f"{prefix} begin_protected",
        f"{prefix} version = 1",
        f'{prefix} encrypt_agent = "{_ENCRYPT_AGENT}"',
        f'{prefix} data_method = "{method}"',
    ]
    for recipient, wrapped_key in zip(recipients, wrapped_keys, strict=True):
        lines.extend(
            [
                f"{prefix} key_keyowner = {_quote(recipient.key_owner)}",
                f"{prefix} key_keyname = {_quote(recipient.key_name)}",
                f'{prefix} key_method = "rsa"',
                f'{prefix} encoding = (enctype = "base64", line_length = {line_length}, '
                f"bytes = {len(wrapped_key)})",
                f"{prefix} key_block",
                *_wrap_base64(wrapped_key, line_length),
            ]
        )
    lines.extend(
        [
            f'{prefix} encoding = (enctype = "base64", line_length = {line_length}, '
            f"bytes = {len(data_payload)})",
            f"{prefix} data_block",
            *_wrap_base64(data_payload, line_length),
            f"{prefix} end_protected",
        ]
    )
    return "\n".join(lines) + "\n"


def _ingest(properties: dict[str, Any], values: dict[str, Any], line_number: int) -> None:
    for key, value in values.items():
        if key in _SAFE_FIELDS:
            continue
        if key == "encoding":
            if not isinstance(value, dict):
                raise MalformedEnvelopeError(f"encoding must be a parenthesized tuple at line {line_number}")
            if "encoding" in properties:
                raise MalformedEnvelopeError(f"duplicate encoding before block at line {line_number}")
            properties[key] = value
        elif key == "version":
            if isinstance(value, bool) or not isinstance(value, int):
                raise MalformedEnvelopeError(f"invalid version at line {line_number}")
            if value != 1:
                raise UnsupportedFeatureError(f"only IEEE 1735 version 1 is supported, got {value}")
            if "version" in properties:
                raise MalformedEnvelopeError(f"duplicate version at line {line_number}")
            properties[key] = value
        elif key == "data_method":
            if not isinstance(value, str):
                raise MalformedEnvelopeError(f"invalid data_method at line {line_number}")
            normalized_method = crypto.normalize_data_method(value)
            if "data_method" in properties:
                raise MalformedEnvelopeError(f"duplicate data_method at line {line_number}")
            properties[key] = normalized_method
        elif key == "key_method":
            if not isinstance(value, str):
                raise MalformedEnvelopeError(f"invalid key_method at line {line_number}")
            if value.lower() != "rsa":
                raise UnsupportedFeatureError(f"unsupported key_method {value!r} at line {line_number}")
            if "key_method" in properties:
                raise MalformedEnvelopeError(f"duplicate key_method at line {line_number}")
            properties[key] = "rsa"
        elif key in {"key_keyowner", "key_keyname"}:
            if not isinstance(value, str) or not value.strip():
                raise MalformedEnvelopeError(f"invalid {key} at line {line_number}")
            if key in properties:
                raise MalformedEnvelopeError(f"duplicate {key} at line {line_number}")
            properties[key] = value
        elif key == "encrypt_agent":
            if not isinstance(value, str):
                raise MalformedEnvelopeError(f"invalid encrypt_agent at line {line_number}")
            if "encrypt_agent" in properties:
                raise MalformedEnvelopeError(f"duplicate encrypt_agent at line {line_number}")
            properties[key] = value
        else:
            raise UnsupportedFeatureError(
                f"unsupported pragma {key!r} inside protected envelope at line {line_number}"
            )


def _decode_payload(
    payload_lines: list[str],
    encoding: Any,
    line_number: int,
    label: str,
) -> bytes:
    compact = "".join("".join(payload_lines).split())
    if not compact:
        raise MalformedEnvelopeError(f"{label} is empty near line {line_number}")
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MalformedEnvelopeError(f"{label} contains invalid Base64 near line {line_number}") from exc

    if encoding is None:
        return decoded
    if not isinstance(encoding, dict):
        raise MalformedEnvelopeError(f"{label} encoding is not a tuple near line {line_number}")
    extra = set(encoding) - _ENCODING_FIELDS
    if extra:
        raise MalformedEnvelopeError(f"{label} encoding has unsupported fields near line {line_number}")
    enctype = encoding.get("enctype")
    if not isinstance(enctype, str):
        raise MalformedEnvelopeError(f"{label} encoding is missing enctype near line {line_number}")
    if enctype.lower() != "base64":
        raise UnsupportedFeatureError(f"{label} encoding {enctype!r} is not supported")
    if "line_length" in encoding:
        width = encoding["line_length"]
        if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
            raise MalformedEnvelopeError(f"{label} line_length is invalid near line {line_number}")
    if "bytes" in encoding:
        declared = encoding["bytes"]
        if isinstance(declared, bool) or not isinstance(declared, int) or declared != len(decoded):
            raise MalformedEnvelopeError(
                f"{label} byte count does not match its payload near line {line_number}"
            )
    return decoded


def _required_text(properties: dict[str, Any], name: str, line_number: int) -> str:
    value = properties.pop(name, None)
    if not isinstance(value, str) or not value.strip():
        raise MalformedEnvelopeError(f"missing or invalid {name} near line {line_number}")
    return value


def _finish_active(
    active_kind: str | None,
    active_lines: list[str],
    active_encoding: Any,
    active_key_meta: tuple[str, str, str] | None,
    data_payload: bytes | None,
    key_blocks: list[KeyBlock],
    at_line: int,
) -> tuple[str | None, list[str], Any, tuple[str, str, str] | None, bytes | None]:
    if active_kind is None:
        return active_kind, active_lines, active_encoding, active_key_meta, data_payload
    if active_kind == "key":
        assert active_key_meta is not None
        payload = _decode_payload(active_lines, active_encoding, at_line, "key block")
        owner, name, method = active_key_meta
        key_blocks.append(KeyBlock(owner, name, method, payload))
    else:
        data_payload = _decode_payload(active_lines, active_encoding, at_line, "data block")
    return None, [], None, None, data_payload


def parse_document(source: str) -> tuple[Envelope, ...]:
    if not isinstance(source, str):
        raise TypeError("source must be text")
    lines = iter_lines(source)
    envelopes: list[Envelope] = []
    index = 0
    line_count = len(lines)

    while index < line_count:
        line = lines[index]
        try:
            directive = parse_protect_line(line.content)
        except PragmaSyntaxError as exc:
            if _BEGIN_LIKE_RE.match(line.content):
                raise MalformedEnvelopeError(f"malformed begin_protected at line {index + 1}: {exc}") from exc
            index += 1
            continue
        if directive is None or directive.kind != "begin_protected":
            index += 1
            continue

        start_index = index
        start_line = index + 1
        properties: dict[str, Any] = {}
        key_blocks: list[KeyBlock] = []
        data_payload: bytes | None = None
        data_method: str | None = None
        end_index: int | None = None
        active_kind: str | None = None
        active_lines: list[str] = []
        active_encoding: Any = None
        active_key_meta: tuple[str, str, str] | None = None

        index += 1
        while index < line_count:
            current = lines[index]
            line_number = index + 1
            try:
                directive = parse_protect_line(current.content)
            except PragmaSyntaxError as exc:
                raise MalformedEnvelopeError(
                    f"malformed pragma inside protected envelope at line {line_number}: {exc}"
                ) from exc

            if directive is None:
                if active_kind is None:
                    if current.content.strip():
                        raise MalformedEnvelopeError(
                            f"unexpected text inside protected envelope at line {line_number}"
                        )
                else:
                    active_lines.append(current.content)
                index += 1
                continue

            active_kind, active_lines, active_encoding, active_key_meta, data_payload = _finish_active(
                active_kind,
                active_lines,
                active_encoding,
                active_key_meta,
                data_payload,
                key_blocks,
                line_number,
            )
            kind = directive.kind
            if kind == "begin_protected":
                raise MalformedEnvelopeError(f"nested begin_protected at line {line_number}")
            if kind == "end_protected":
                end_index = index
                break
            if kind == "key_block":
                if data_payload is not None:
                    raise MalformedEnvelopeError(f"key block appears after data block at line {line_number}")
                _ingest(properties, directive.values, line_number)
                owner = _required_text(properties, "key_keyowner", line_number)
                name = _required_text(properties, "key_keyname", line_number)
                try:
                    validate_key_identity(owner, name)
                except PolicyError as exc:
                    raise MalformedEnvelopeError(
                        f"invalid key identity inside protected envelope at line {line_number}: {exc}"
                    ) from exc
                method_value = _required_text(properties, "key_method", line_number)
                if method_value.lower() != "rsa":
                    raise UnsupportedFeatureError(
                        f"unsupported key_method {method_value!r} at line {line_number}"
                    )
                active_kind = "key"
                active_key_meta = (owner, name, "rsa")
                active_encoding = properties.pop("encoding", None)
                index += 1
                continue
            if kind == "data_block":
                if data_payload is not None:
                    raise MalformedEnvelopeError(f"multiple data blocks in envelope at line {line_number}")
                _ingest(properties, directive.values, line_number)
                method_value = properties.get("data_method")
                if not isinstance(method_value, str):
                    raise MalformedEnvelopeError(f"missing or invalid data_method at line {line_number}")
                data_method = crypto.normalize_data_method(method_value)
                active_kind = "data"
                active_encoding = properties.pop("encoding", None)
                index += 1
                continue
            if kind == "key_public_key":
                raise UnsupportedFeatureError(
                    "inline key_public_key inside a protected envelope is not supported "
                    f"at line {line_number}"
                )
            if kind is not None:
                raise UnsupportedFeatureError(
                    f"unsupported pragma {kind!r} inside protected envelope at line {line_number}"
                )
            _ingest(properties, directive.values, line_number)
            index += 1

        if end_index is None:
            raise MalformedEnvelopeError(f"unterminated protected envelope starting at line {start_line}")

        version = properties.get("version")
        if isinstance(version, bool) or not isinstance(version, int):
            raise MalformedEnvelopeError(f"missing or invalid version in envelope at line {start_line}")
        if version != 1:
            raise UnsupportedFeatureError(f"only IEEE 1735 version 1 is supported, got {version}")
        if data_method is None:
            raise MalformedEnvelopeError(f"missing data_method in envelope at line {start_line}")
        if not key_blocks:
            raise MalformedEnvelopeError(f"protected envelope has no key block at line {start_line}")
        if data_payload is None:
            raise MalformedEnvelopeError(f"protected envelope has no data block at line {start_line}")
        if (
            len(data_payload) < crypto.AES_BLOCK_BYTES * 2
            or (len(data_payload) - crypto.AES_BLOCK_BYTES) % crypto.AES_BLOCK_BYTES != 0
        ):
            raise MalformedEnvelopeError(f"data block length is invalid at line {start_line}")
        encrypt_agent = properties.get("encrypt_agent")
        if encrypt_agent is not None and not isinstance(encrypt_agent, str):
            raise MalformedEnvelopeError(f"encrypt_agent must be text at line {start_line}")

        envelopes.append(
            Envelope(
                start=lines[start_index].start,
                end=lines[end_index].end,
                start_line=start_line,
                end_line=end_index + 1,
                version=version,
                data_method=data_method,
                encrypt_agent=encrypt_agent,
                key_blocks=tuple(key_blocks),
                data=data_payload,
            )
        )
        index = end_index + 1

    return tuple(envelopes)


def decrypt_envelope(envelope: Envelope, private_keys: Sequence[RSAPrivateKey]) -> str:
    keys = tuple(private_keys)
    if not keys:
        raise DecryptionError("at least one RSA private key is required")
    for key in keys:
        if not isinstance(key, RSAPrivateKey):
            raise TypeError("private keys must be RSA private key objects")

    method = crypto.normalize_data_method(envelope.data_method)
    expected_key_len = crypto.DATA_KEY_BYTES[method]
    candidates: list[bytes] = []
    seen: set[bytes] = set()
    for key_block in envelope.key_blocks:
        for private_key in keys:
            session_key = crypto.decrypt_session_key(key_block.payload, private_key, expected_key_len)
            if session_key is not None and session_key not in seen:
                seen.add(session_key)
                candidates.append(session_key)

    recipients = ", ".join(f"{block.key_owner}/{block.key_name}" for block in envelope.key_blocks)
    if not candidates:
        raise DecryptionError(f"no supplied private key can decrypt an envelope addressed to: {recipients}")

    plaintexts: set[str] = set()
    for session_key in candidates:
        try:
            raw = crypto.decrypt_payload(envelope.data, method, session_key)
            plaintexts.add(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    if not plaintexts:
        raise DecryptionError(
            f"a session key was recovered for {recipients}, but the data block failed validation"
        )
    if len(plaintexts) > 1:
        raise DecryptionError("decryption is ambiguous: multiple private keys produced different plaintexts")
    return next(iter(plaintexts))


def describe_envelope(envelope: Envelope, index: int) -> EnvelopeInfo:
    return EnvelopeInfo(
        index=index,
        start_line=envelope.start_line,
        end_line=envelope.end_line,
        version=envelope.version,
        data_method=envelope.data_method,
        encrypt_agent=envelope.encrypt_agent,
        key_blocks=tuple(
            KeyBlockInfo(
                key_owner=block.key_owner,
                key_name=block.key_name,
                key_method=block.key_method,
                payload_bytes=len(block.payload),
            )
            for block in envelope.key_blocks
        ),
        data_bytes=len(envelope.data),
    )
