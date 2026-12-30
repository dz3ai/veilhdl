from __future__ import annotations

import tomllib
from pathlib import Path

from . import crypto
from .errors import KeyringError, PolicyError
from .models import Recipient, validate_key_identity


def load_keyring(path: str | Path) -> tuple[Recipient, ...]:
    keyring_path = Path(path)
    try:
        data = tomllib.loads(keyring_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise KeyringError(f"cannot read keyring {keyring_path}: {exc}") from exc

    if not isinstance(data, dict) or set(data) != {"recipient"}:
        raise KeyringError(f"keyring {keyring_path} must contain only [[recipient]] entries")
    entries = data["recipient"]
    if not isinstance(entries, list) or not entries:
        raise KeyringError(f"keyring {keyring_path} must contain at least one [[recipient]] entry")

    required = {"key_owner", "key_name", "public_key"}
    recipients: list[Recipient] = []
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict) or set(entry) != required:
            raise KeyringError(
                f"keyring {keyring_path} recipient {index} must contain exactly "
                "key_owner, key_name, and public_key"
            )
        owner = entry["key_owner"]
        name = entry["key_name"]
        public_key_path = entry["public_key"]
        if not isinstance(owner, str) or not isinstance(name, str) or not isinstance(public_key_path, str):
            raise KeyringError(f"keyring {keyring_path} recipient {index} fields must be strings")
        try:
            validate_key_identity(owner, name)
        except PolicyError as exc:
            raise KeyringError(f"keyring {keyring_path} recipient {index}: {exc}") from exc
        identity = (owner, name)
        if identity in seen:
            raise KeyringError(
                f"keyring {keyring_path} has duplicate recipient {owner!r}/{name!r}"
            )
        seen.add(identity)

        key_path = Path(public_key_path)
        if not key_path.is_absolute():
            key_path = keyring_path.parent / key_path
        try:
            key_data = key_path.read_bytes()
        except OSError as exc:
            raise KeyringError(
                f"cannot read public key for {owner!r}/{name!r} at {key_path}: {exc}"
            ) from exc
        try:
            public_key = crypto.load_public_key(key_data)
        except ValueError as exc:
            raise KeyringError(
                f"invalid RSA public key for {owner!r}/{name!r} at {key_path}"
            ) from exc
        recipients.append(Recipient(owner, name, public_key))

    return tuple(recipients)
