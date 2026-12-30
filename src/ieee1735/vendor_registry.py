from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping, Sequence

from . import crypto
from .errors import KeySourceError, PolicyError, RegistryError
from .key_sources import (
    MAX_SOURCE_BYTES,
    ExtractedKey,
    KeyCandidate,
    extract_public_key_blocks,
)
from .models import validate_key_identity

FETCHABLE_VENDORS = ("amd", "siemens", "intel")
IMPORT_VENDORS = ("amd", "siemens", "intel", "synopsys", "cadence", "other")
_SOURCE_KINDS = {"tool", "file", "url"}
_REGISTRY_FIELDS = {
    "key_owner",
    "key_name",
    "fingerprint_sha256",
    "rsa_bits",
    "file",
    "source_kind",
    "vendor",
    "source",
    "imported_at",
}
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class RegistryEntry:
    key_owner: str
    key_name: str
    fingerprint: str
    rsa_bits: int
    file: str
    source_kind: str
    vendor: str
    source: str
    imported_at: str


def _absolute(path: str | Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _dedupe_paths(paths: Sequence[Path]) -> list[Path]:
    result: list[Path] = []
    seen: set[str] = set()
    for path in paths:
        absolute = _absolute(path)
        key = os.path.normcase(str(absolute))
        if key not in seen:
            seen.add(key)
            result.append(absolute)
    return result


def _vendor_candidate_paths(vendor: str, root: Path) -> list[Path]:
    root = _absolute(root)
    candidates: list[Path] = []
    if vendor == "amd":
        candidates.extend(
            [
                root,
                root / "data" / "pubkey",
                root / "Vivado" / "data" / "pubkey",
            ]
        )
        patterns = ("Vivado/*/data/pubkey", "*/Vivado/data/pubkey", "*/data/pubkey")
    elif vendor == "siemens":
        candidates.extend([root, root / "keyring"])
        patterns = ("*/keyring",)
    elif vendor == "intel":
        candidates.extend(
            [
                root,
                root / "common" / "misc" / "public_keys",
                root / "quartus" / "common" / "misc" / "public_keys",
            ]
        )
        patterns = ("*/common/misc/public_keys", "*/quartus/common/misc/public_keys")
    else:
        return []
    for pattern in patterns:
        with suppress(OSError):
            candidates.extend(root.glob(pattern))
    return _dedupe_paths(candidates)


def _env_path(env: Mapping[str, str], name: str) -> Path | None:
    value = env.get(name)
    return Path(value) if value else None


def _auto_roots(
    vendor: str,
    env: Mapping[str, str],
    which: Callable[[str], str | None],
) -> list[Path]:
    roots: list[Path] = []
    if vendor == "amd":
        value = _env_path(env, "XILINX_VIVADO")
        if value:
            roots.append(value)
        executable = which("vivado")
        if executable:
            executable_path = _absolute(executable)
            roots.append(executable_path.parent.parent)
    elif vendor == "siemens":
        for name in ("QUESTA_HOME", "MODELSIM", "MODEL_TECH"):
            value = _env_path(env, name)
            if value:
                roots.extend([value, value.parent])
        executable = which("vsim")
        if executable:
            executable_path = _absolute(executable)
            roots.append(executable_path.parent.parent)
    elif vendor == "intel":
        for name in ("QUARTUS_ROOTDIR", "QUARTUS_ROOTDIR_OVERRIDE"):
            value = _env_path(env, name)
            if value:
                roots.extend([value, value.parent])
        executable = which("quartus_sh")
        if executable:
            executable_path = _absolute(executable)
            roots.extend(
                [
                    executable_path.parent.parent,
                    executable_path.parent.parent.parent,
                ]
            )
    return _dedupe_paths(roots)


def _pubkey_directories(
    vendor: str,
    tool_root: str | Path | None,
    *,
    env: Mapping[str, str] | None,
    which: Callable[[str], str | None],
) -> list[Path]:
    if tool_root is not None:
        roots = [_absolute(tool_root)]
    else:
        roots = _auto_roots(vendor, os.environ if env is None else env, which)

    candidates: list[Path] = []
    for root in roots:
        candidates.extend(_vendor_candidate_paths(vendor, root))
    return [path for path in _dedupe_paths(candidates) if path.is_dir()]


def discover_vendor_keys(
    vendor: str,
    tool_root: str | Path | None = None,
    key_name: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> tuple[KeyCandidate, ...]:
    if vendor not in FETCHABLE_VENDORS:
        raise KeySourceError(f"vendor {vendor!r} cannot be discovered from a tool installation")
    directories = _pubkey_directories(vendor, tool_root, env=env, which=which)
    if not directories:
        raise KeySourceError(
            f"no {vendor} public-key directory found; pass --tool-root with the tool or installation path"
        )

    by_fingerprint: dict[str, KeyCandidate] = {}
    identity_to_fingerprint: dict[tuple[str, str], str] = {}
    for directory in directories:
        try:
            paths = sorted(directory.iterdir(), key=lambda path: (path.name.casefold(), path.name))
        except OSError:
            continue
        for path in paths:
            if path.is_symlink() or not path.is_file():
                continue
            try:
                stat = path.stat()
                if stat.st_size == 0 or stat.st_size > MAX_SOURCE_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in data:
                continue
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                continue
            try:
                keys = extract_public_key_blocks(text)
            except KeySourceError as exc:
                raise KeySourceError(f"failed to parse vendor key file {path}: {exc}") from exc
            for key in keys:
                if key_name is not None and key.key_name != key_name:
                    continue
                identity = (key.key_owner, key.key_name)
                existing_fingerprint = identity_to_fingerprint.get(identity)
                if existing_fingerprint is not None and existing_fingerprint != key.fingerprint:
                    raise KeySourceError(
                        f"multiple public keys use vendor key name {key.key_name!r} "
                        f"for owner {key.key_owner!r}"
                    )
                existing = by_fingerprint.get(key.fingerprint)
                if existing is not None:
                    if (existing.key.key_owner, existing.key.key_name) != identity:
                        raise KeySourceError("conflicting key metadata for the same public key fingerprint")
                    continue
                identity_to_fingerprint[identity] = key.fingerprint
                by_fingerprint[key.fingerprint] = KeyCandidate(key, vendor, "tool", str(path))

    if not by_fingerprint:
        if key_name is not None:
            raise KeySourceError(f"no {vendor} public key named {key_name!r} was found")
        raise KeySourceError(f"no usable key_public_key blocks found under the {vendor} key directories")
    return tuple(by_fingerprint.values())


def _slug(value: str, fallback: str) -> str:
    cleaned = _SLUG_RE.sub("-", value).strip("-._")
    cleaned = cleaned[:40].rstrip("-._")
    return cleaned or fallback


def _key_file_rel(key: ExtractedKey) -> str:
    owner = _slug(key.key_owner, "owner")
    name = _slug(key.key_name, "key")
    return f"keys/{owner}-{name}-{key.fingerprint[:12]}.pem"


def _format_time(now: datetime | None) -> str:
    value = now if now is not None else datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _entry_json(entry: RegistryEntry) -> dict[str, object]:
    return {
        "key_owner": entry.key_owner,
        "key_name": entry.key_name,
        "fingerprint_sha256": entry.fingerprint,
        "rsa_bits": entry.rsa_bits,
        "file": entry.file,
        "source_kind": entry.source_kind,
        "vendor": entry.vendor,
        "source": entry.source,
        "imported_at": entry.imported_at,
    }


def _render_registry(entries: Sequence[RegistryEntry]) -> bytes:
    payload = {
        "schema_version": 1,
        "keys": [_entry_json(entry) for entry in entries],
    }
    return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _render_keyring(entries: Sequence[RegistryEntry]) -> bytes:
    blocks: list[str] = []
    for entry in entries:
        blocks.append(
            "\n".join(
                [
                    "[[recipient]]",
                    f"key_owner = {json.dumps(entry.key_owner, ensure_ascii=False)}",
                    f"key_name = {json.dumps(entry.key_name, ensure_ascii=False)}",
                    f"public_key = {json.dumps(entry.file, ensure_ascii=False)}",
                ]
            )
        )
    return ("\n\n".join(blocks) + "\n").encode("utf-8")


def _atomic_write_file(path: Path, data: bytes, mode: int = 0o644) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_path, mode)
        os.replace(temporary_path, path)
    except Exception:
        with suppress(OSError):
            temporary_path.unlink()
        raise


def _read_optional(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RegistryError(f"cannot read registry file {path}: {exc}") from exc


def _load_registry_entries(registry_dir: str | Path) -> tuple[RegistryEntry, ...]:
    root = Path(registry_dir)
    registry_path = root / "registry.json"
    if not registry_path.exists():
        return ()
    try:
        raw = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryError(f"cannot read vendor registry {registry_path}: {exc}") from exc
    if not isinstance(raw, dict) or set(raw) != {"schema_version", "keys"}:
        raise RegistryError(f"vendor registry {registry_path} has an invalid top-level shape")
    if isinstance(raw["schema_version"], bool) or raw["schema_version"] != 1:
        raise RegistryError(f"vendor registry {registry_path} has an unsupported schema version")
    raw_entries = raw["keys"]
    if not isinstance(raw_entries, list):
        raise RegistryError(f"vendor registry {registry_path} keys must be a list")

    root_resolved = root.resolve()
    keys_root = (root_resolved / "keys").resolve()
    entries: list[RegistryEntry] = []
    seen: set[tuple[str, str]] = set()
    for index, raw_entry in enumerate(raw_entries, start=1):
        prefix = f"vendor registry {registry_path} entry {index}"
        if not isinstance(raw_entry, dict) or set(raw_entry) != _REGISTRY_FIELDS:
            raise RegistryError(f"{prefix} has an invalid shape")
        if not all(isinstance(raw_entry[field], str) for field in _REGISTRY_FIELDS - {"rsa_bits"}):
            raise RegistryError(f"{prefix} string fields are invalid")
        owner = raw_entry["key_owner"]
        name = raw_entry["key_name"]
        try:
            validate_key_identity(owner, name)
        except PolicyError as exc:
            raise RegistryError(f"{prefix} has invalid key identity: {exc}") from exc
        identity = (owner, name)
        if identity in seen:
            raise RegistryError(f"{prefix} duplicates recipient {owner!r}/{name!r}")
        seen.add(identity)
        fingerprint = raw_entry["fingerprint_sha256"]
        if not _FINGERPRINT_RE.fullmatch(fingerprint):
            raise RegistryError(f"{prefix} has an invalid SHA-256 fingerprint")
        bits = raw_entry["rsa_bits"]
        if isinstance(bits, bool) or not isinstance(bits, int) or bits <= 0:
            raise RegistryError(f"{prefix} has invalid RSA bits")
        file_value = raw_entry["file"]
        relative = Path(file_value)
        if relative.is_absolute():
            raise RegistryError(f"{prefix} key file must be relative")
        resolved = (root / relative).resolve()
        if not resolved.is_relative_to(keys_root) or resolved == keys_root:
            raise RegistryError(f"{prefix} key file escapes the registry keys directory")
        if raw_entry["source_kind"] not in _SOURCE_KINDS:
            raise RegistryError(f"{prefix} has an invalid source kind")
        if raw_entry["vendor"] not in IMPORT_VENDORS:
            raise RegistryError(f"{prefix} has an invalid vendor")
        if not raw_entry["source"].strip() or not raw_entry["imported_at"].strip():
            raise RegistryError(f"{prefix} has empty provenance fields")
        try:
            public_key = crypto.load_public_key(resolved.read_bytes())
        except (OSError, ValueError) as exc:
            raise RegistryError(f"{prefix} key file is missing or invalid: {resolved}") from exc
        actual_fingerprint = crypto.public_key_fingerprint(public_key)
        if actual_fingerprint != fingerprint:
            raise RegistryError(f"{prefix} key file does not match the recorded fingerprint")
        if public_key.key_size != bits:
            raise RegistryError(f"{prefix} RSA bit size does not match the recorded key")
        entries.append(
            RegistryEntry(
                key_owner=owner,
                key_name=name,
                fingerprint=fingerprint,
                rsa_bits=bits,
                file=relative.as_posix(),
                source_kind=raw_entry["source_kind"],
                vendor=raw_entry["vendor"],
                source=raw_entry["source"],
                imported_at=raw_entry["imported_at"],
            )
        )
    return tuple(entries)


def list_registered_keys(registry_dir: str | Path) -> tuple[RegistryEntry, ...]:
    return _load_registry_entries(registry_dir)


def _validated_candidate(candidate: KeyCandidate) -> None:
    if not isinstance(candidate, KeyCandidate) or not isinstance(candidate.key, ExtractedKey):
        raise RegistryError("registration candidates must be KeyCandidate instances")
    key = candidate.key
    try:
        validate_key_identity(key.key_owner, key.key_name)
    except PolicyError as exc:
        raise RegistryError(f"invalid candidate key identity: {exc}") from exc
    if not isinstance(candidate.vendor, str) or candidate.vendor not in IMPORT_VENDORS:
        raise RegistryError(f"invalid candidate vendor {candidate.vendor!r}")
    if candidate.source_kind not in _SOURCE_KINDS:
        raise RegistryError(f"invalid candidate source kind {candidate.source_kind!r}")
    if not isinstance(candidate.source, str) or not candidate.source.strip():
        raise RegistryError("candidate source must not be empty")
    try:
        actual = crypto.public_key_fingerprint(key.public_key)
    except ValueError as exc:
        raise RegistryError("candidate public key is not RSA") from exc
    if actual != key.fingerprint:
        raise RegistryError("candidate fingerprint does not match its public key")


def register_keys(
    registry_dir: str | Path,
    candidates: Sequence[KeyCandidate],
    *,
    force: bool = False,
    now: datetime | None = None,
) -> tuple[RegistryEntry, ...]:
    candidates = tuple(candidates)
    if not candidates:
        raise RegistryError("at least one candidate public key is required")

    batch: dict[tuple[str, str], KeyCandidate] = {}
    for candidate in candidates:
        _validated_candidate(candidate)
        identity = (candidate.key.key_owner, candidate.key.key_name)
        existing_candidate = batch.get(identity)
        if existing_candidate is not None:
            if existing_candidate.key.fingerprint != candidate.key.fingerprint:
                raise RegistryError(
                    f"conflicting public keys for {identity[0]!r}/{identity[1]!r} in one registration"
                )
            continue
        batch[identity] = candidate

    root = Path(registry_dir)
    existing_entries = _load_registry_entries(root)
    existing_by_identity = {
        (entry.key_owner, entry.key_name): entry for entry in existing_entries
    }
    result_by_identity: dict[tuple[str, str], RegistryEntry] = {}
    write_plan: dict[tuple[str, str], tuple[RegistryEntry, ExtractedKey]] = {}
    timestamp = _format_time(now)

    for identity, candidate in batch.items():
        old = existing_by_identity.get(identity)
        if old is not None:
            if old.fingerprint == candidate.key.fingerprint:
                result_by_identity[identity] = old
                continue
            if not force:
                raise RegistryError(
                    f"registry already contains {identity[0]!r}/{identity[1]!r} "
                    "with a different fingerprint; use --force to replace it"
                )
        entry = RegistryEntry(
            key_owner=identity[0],
            key_name=identity[1],
            fingerprint=candidate.key.fingerprint,
            rsa_bits=candidate.key.public_key.key_size,
            file=_key_file_rel(candidate.key),
            source_kind=candidate.source_kind,
            vendor=candidate.vendor,
            source=candidate.source,
            imported_at=timestamp,
        )
        result_by_identity[identity] = entry
        write_plan[identity] = (entry, candidate.key)

    final_entries: list[RegistryEntry] = []
    for existing in existing_entries:
        identity = (existing.key_owner, existing.key_name)
        if identity in batch:
            replacement = result_by_identity[identity]
            final_entries.append(replacement)
        else:
            final_entries.append(existing)
    for identity in batch:
        if identity not in existing_by_identity:
            final_entries.append(result_by_identity[identity])

    registry_path = root / "registry.json"
    keyring_path = root / "keyring.toml"
    old_registry = _read_optional(registry_path)
    old_keyring = _read_optional(keyring_path)
    written_key_files: dict[Path, bytes | None] = {}
    index_write_started = False
    directory_was_created = not root.exists()

    try:
        root.mkdir(parents=True, exist_ok=True)
        (root / "keys").mkdir(exist_ok=True)
        for entry, key in write_plan.values():
            target = root / entry.file
            pem = crypto.public_key_pem(key.public_key)
            existing_bytes = _read_optional(target)
            if existing_bytes is not None and existing_bytes == pem:
                continue
            if existing_bytes is not None and not force:
                raise RegistryError(f"registry key file already exists with different content: {target}")
            written_key_files[target] = existing_bytes
            _atomic_write_file(target, pem)

        registry_bytes = _render_registry(final_entries)
        keyring_bytes = _render_keyring(final_entries)
        index_write_started = True
        _atomic_write_file(registry_path, registry_bytes)
        _atomic_write_file(keyring_path, keyring_bytes)
    except Exception as exc:
        if index_write_started:
            for path, prior in ((registry_path, old_registry), (keyring_path, old_keyring)):
                try:
                    if prior is None:
                        path.unlink(missing_ok=True)
                    else:
                        _atomic_write_file(path, prior)
                except OSError:
                    pass
        for path, prior in written_key_files.items():
            try:
                if prior is None:
                    path.unlink(missing_ok=True)
                else:
                    _atomic_write_file(path, prior)
            except OSError:
                pass
        if directory_was_created:
            with suppress(OSError):
                (root / "keys").rmdir()
            with suppress(OSError):
                root.rmdir()
        if isinstance(exc, RegistryError):
            raise
        raise RegistryError(f"failed to write vendor registry under {root}: {exc}") from exc

    final_files = {entry.file for entry in final_entries}
    for identity, old in existing_by_identity.items():
        if identity in write_plan and old.file not in final_files:
            with suppress(OSError):
                (root / old.file).unlink()

    return tuple(result_by_identity[identity] for identity in batch)
