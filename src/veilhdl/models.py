from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from .errors import PolicyError
from .safety import has_unsafe_control_or_separator


class Language(StrEnum):
    VERILOG = "verilog"
    VHDL = "vhdl"

    @classmethod
    def from_suffix(cls, suffix: str) -> Language | None:
        normalized = suffix.lower()
        if normalized in {".v", ".sv", ".vh", ".svh"}:
            return cls.VERILOG
        if normalized in {".vhd", ".vhdl", ".vhdp"}:
            return cls.VHDL
        return None


def validate_key_identity(owner: str, name: str) -> tuple[str, str]:
    for label, value in (("key owner", owner), ("key name", name)):
        if not isinstance(value, str):
            raise PolicyError(f"{label} must be a string")
        if not value.strip():
            raise PolicyError(f"{label} must not be empty")
        if '"' in value or has_unsafe_control_or_separator(value):
            raise PolicyError(
                f"{label} must not contain double quotes, control characters, or Unicode separators"
            )
    return owner, name


@dataclass(frozen=True)
class Recipient:
    key_owner: str
    key_name: str
    public_key: RSAPublicKey

    def __post_init__(self) -> None:
        validate_key_identity(self.key_owner, self.key_name)
        if not isinstance(self.public_key, RSAPublicKey):
            raise PolicyError("recipient public key must be an RSA public key")


@dataclass(frozen=True)
class KeyBlockInfo:
    key_owner: str
    key_name: str
    key_method: str
    payload_bytes: int


@dataclass(frozen=True)
class EnvelopeInfo:
    index: int
    start_line: int
    end_line: int
    version: int
    data_method: str
    encrypt_agent: str | None
    key_blocks: tuple[KeyBlockInfo, ...]
    data_bytes: int
