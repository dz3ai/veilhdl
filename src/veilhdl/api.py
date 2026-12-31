from __future__ import annotations

import warnings
from collections.abc import Sequence

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from . import crypto
from .envelope import decrypt_envelope, describe_envelope, encrypt_envelope, parse_document
from .errors import DecryptionError, PolicyError
from .markers import load_regions
from .models import EnvelopeInfo, Language, Recipient

_MIN_RSA_BITS = 2048


def _validate_recipients(recipients: Sequence[Recipient], allow_legacy_rsa: bool) -> tuple[Recipient, ...]:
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

    legacy = [recipient for recipient in recipients if recipient.public_key.key_size < _MIN_RSA_BITS]
    if legacy:
        identities = ", ".join(
            f"{recipient.key_owner}/{recipient.key_name} ({recipient.public_key.key_size} bits)"
            for recipient in legacy
        )
        if not allow_legacy_rsa:
            raise PolicyError(
                f"legacy RSA recipient key below {_MIN_RSA_BITS} bits: {identities}; "
                "use allow_legacy_rsa=True only for legacy interoperability"
            )
        warnings.warn(
            f"using legacy RSA recipient key below {_MIN_RSA_BITS} bits: {identities}",
            UserWarning,
            stacklevel=3,
        )
    return recipients


def protect(
    source: str,
    recipients: Sequence[Recipient],
    *,
    language: Language,
    data_method: str = "aes128-cbc",
    line_length: int = 76,
    allow_legacy_rsa: bool = False,
) -> str:
    if not isinstance(source, str):
        raise PolicyError("source must be text")
    if source == "":
        raise PolicyError("source must not be empty")
    try:
        language = Language(language)
    except ValueError as exc:
        raise PolicyError(f"unsupported HDL language: {language!r}") from exc
    method = crypto.normalize_data_method(data_method)
    width = crypto.validate_line_length(line_length)
    recipients = _validate_recipients(recipients, allow_legacy_rsa)

    if parse_document(source):
        raise PolicyError("source already contains IEEE 1735 protected envelopes")

    regions = load_regions(source)
    if not regions:
        return encrypt_envelope(
            source,
            recipients,
            language=language,
            data_method=method,
            line_length=width,
        )

    parts: list[str] = []
    last = 0
    for region in regions:
        parts.append(source[last : region.start])
        parts.append(
            encrypt_envelope(
                region.content,
                recipients,
                language=language,
                data_method=method,
                line_length=width,
            )
        )
        last = region.end
    parts.append(source[last:])
    return "".join(parts)


def unprotect(source: str, private_keys: Sequence[RSAPrivateKey]) -> str:
    if not isinstance(source, str):
        raise TypeError("source must be text")
    keys = tuple(private_keys)
    if not keys:
        raise PolicyError("at least one RSA private key is required")
    for key in keys:
        if not isinstance(key, RSAPrivateKey):
            raise PolicyError("private keys must be RSA private key objects")
    legacy = [key for key in keys if key.key_size < _MIN_RSA_BITS]
    if legacy:
        sizes = ", ".join(str(key.key_size) for key in legacy)
        warnings.warn(
            f"using legacy RSA private key below {_MIN_RSA_BITS} bits in candidate set ({sizes} bits)",
            UserWarning,
            stacklevel=2,
        )

    envelopes = parse_document(source)
    if not envelopes:
        raise DecryptionError("no IEEE 1735 V1 protected envelopes found")
    plaintexts = [decrypt_envelope(envelope, keys) for envelope in envelopes]

    parts: list[str] = []
    last = 0
    for envelope, plaintext in zip(envelopes, plaintexts, strict=True):
        parts.append(source[last : envelope.start])
        parts.append(plaintext)
        last = envelope.end
    parts.append(source[last:])
    return "".join(parts)


def inspect_protected(source: str) -> tuple[EnvelopeInfo, ...]:
    if not isinstance(source, str):
        raise TypeError("source must be text")
    return tuple(describe_envelope(envelope, index) for index, envelope in enumerate(parse_document(source)))
