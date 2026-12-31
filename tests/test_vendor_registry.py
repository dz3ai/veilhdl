import base64
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from ieee1735 import Language, protect, unprotect, vendor_registry
from ieee1735.crypto import public_key_fingerprint, public_key_pem
from ieee1735.errors import DecryptionError, KeySourceError, RegistryError
from ieee1735.key_sources import MAX_SOURCE_BYTES, KeyCandidate, resolve_imported_keys
from ieee1735.keyring import load_keyring
from ieee1735.vendor_registry import (
    discover_vendor_keys,
    list_registered_keys,
    register_keys,
)

T1 = datetime(2026, 12, 30, 10, 0, tzinfo=UTC)
T2 = datetime(2026, 12, 30, 11, 0, tzinfo=UTC)


def _der(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _write_vendor_key(
    path,
    public_key,
    *,
    owner="Xilinx",
    name="xilinxt_2023_11",
    prefix="`pragma protect",
    method="rsa",
):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = "\n".join(
        [
            f'{prefix} key_keyowner = "{owner}"',
            f'{prefix} key_keyname = "{name}"',
            f'{prefix} key_method = "{method}"',
            f"{prefix} key_public_key",
            base64.b64encode(_der(public_key)).decode("ascii"),
            f"{prefix} end_toolblock",
            "",
        ]
    )
    path.write_bytes(data.encode("utf-8"))


def _candidate(
    rsa_key, *, owner="Vendor", name="KEY-1", vendor="other", source_kind="file", source="key.pem"
):
    pem = public_key_pem(rsa_key.public_key()).decode("ascii")
    key = resolve_imported_keys(pem, owner, name)[0]
    return KeyCandidate(key, vendor, source_kind, source)


def test_amd_discovery_registry_and_generated_keyring(rsa_keys, tmp_path):
    amd = tmp_path / "amd" / "Vivado" / "2024.2" / "data" / "pubkey"
    _write_vendor_key(amd / "xilinxt_2023_11_active.v", rsa_keys[0].public_key())
    (amd / "README.txt").write_bytes(b"not a key\n")

    discovered = discover_vendor_keys("amd", tmp_path / "amd")
    assert len(discovered) == 1
    assert discovered[0].key.key_owner == "Xilinx"
    assert discovered[0].key.key_name == "xilinxt_2023_11"
    assert discovered[0].vendor == "amd"
    assert discovered[0].source_kind == "tool"
    assert discovered[0].source.endswith("xilinxt_2023_11_active.v")

    registry = tmp_path / "registry"
    entries = register_keys(registry, discovered, now=T1)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.fingerprint == public_key_fingerprint(rsa_keys[0].public_key())
    assert entry.rsa_bits == 2048
    assert entry.imported_at == "2026-12-30T10:00:00Z"
    assert entry.source_kind == "tool" and entry.vendor == "amd"
    assert (registry / "registry.json").is_file()
    assert (registry / "keyring.toml").is_file()
    assert (registry / entry.file).is_file()
    assert entry.file.startswith("keys/") and entry.file.endswith(".pem")

    saved = json.loads((registry / "registry.json").read_text(encoding="utf-8"))
    assert saved["schema_version"] == 1
    assert saved["keys"][0]["fingerprint_sha256"] == entry.fingerprint
    assert saved["keys"][0]["key_name"] == "xilinxt_2023_11"

    recipients = load_keyring(registry / "keyring.toml")
    protected = protect("module m; endmodule\n", recipients, language=Language.VERILOG)
    assert unprotect(protected, [rsa_keys[0]]) == "module m; endmodule\n"

    again = register_keys(registry, discovered, now=T2)
    assert again[0].fingerprint == entry.fingerprint
    assert again[0].imported_at == entry.imported_at
    assert len(list_registered_keys(registry)) == 1


@pytest.mark.parametrize(
    ("vendor", "relative", "owner", "name", "prefix"),
    [
        ("siemens", "keyring", "Siemens", "MGC-VERIF-SIM-RSA-2", "`protect"),
        (
            "intel",
            "quartus/common/misc/public_keys",
            "Intel Corporation",
            "Intel-FPGA-Quartus-RSA-1",
            "`pragma protect",
        ),
    ],
)
def test_siemens_and_intel_layouts(rsa_keys, tmp_path, vendor, relative, owner, name, prefix):
    root = tmp_path / vendor
    key_dir = root / Path(relative)
    _write_vendor_key(
        key_dir / "vendor_key.txt",
        rsa_keys[0].public_key(),
        owner=owner,
        name=name,
        prefix=prefix,
    )
    discovered = discover_vendor_keys(vendor, root)
    assert len(discovered) == 1
    assert discovered[0].key.key_owner == owner
    assert discovered[0].key.key_name == name
    assert discovered[0].vendor == vendor


def test_auto_detection_from_environment_and_path(rsa_keys, tmp_path):
    version = tmp_path / "xilinx" / "Vivado" / "2024.2"
    _write_vendor_key(version / "data" / "pubkey" / "key.v", rsa_keys[0].public_key())
    discovered = discover_vendor_keys(
        "amd",
        env={"XILINX_VIVADO": str(version)},
        which=lambda name: None,
    )
    assert discovered[0].key.key_name == "xilinxt_2023_11"

    questa = tmp_path / "questa" / "questasim64_2024.1"
    _write_vendor_key(
        questa / "keyring" / "key.txt",
        rsa_keys[1].public_key(),
        owner="Siemens",
        name="MGC-VERIF-SIM-RSA-2",
        prefix="`protect",
    )
    vsim = questa / "win64" / "vsim"
    vsim.parent.mkdir(parents=True)
    vsim.write_bytes(b"")
    discovered = discover_vendor_keys(
        "siemens",
        env={},
        which=lambda name: str(vsim) if name == "vsim" else None,
    )
    assert discovered[0].key.key_name == "MGC-VERIF-SIM-RSA-2"

    quartus = tmp_path / "intel" / "quartus"
    _write_vendor_key(
        quartus / "common" / "misc" / "public_keys" / "intel.v",
        rsa_keys[2].public_key(),
        owner="Intel Corporation",
        name="Intel-FPGA-Quartus-RSA-1",
    )
    discovered = discover_vendor_keys(
        "intel",
        env={"QUARTUS_ROOTDIR": str(quartus)},
        which=lambda name: None,
    )
    assert discovered[0].key.key_name == "Intel-FPGA-Quartus-RSA-1"


def test_explicit_tool_root_does_not_fall_back_to_environment(rsa_keys, tmp_path):
    version = tmp_path / "xilinx" / "Vivado" / "2024.2"
    _write_vendor_key(version / "data" / "pubkey" / "key.v", rsa_keys[0].public_key())
    with pytest.raises(KeySourceError):
        discover_vendor_keys(
            "amd",
            tmp_path / "does-not-exist",
            env={"XILINX_VIVADO": str(version)},
            which=lambda name: None,
        )
    with pytest.raises(KeySourceError):
        discover_vendor_keys("cadence", tmp_path, env={}, which=lambda name: None)


def test_key_name_filter_deduplication_and_identity_conflict(rsa_keys, tmp_path):
    pubkey = tmp_path / "amd" / "data" / "pubkey"
    _write_vendor_key(pubkey / "a.v", rsa_keys[0].public_key(), name="KEY-A")
    _write_vendor_key(pubkey / "b.v", rsa_keys[1].public_key(), name="KEY-B")
    _write_vendor_key(pubkey / "c.v", rsa_keys[0].public_key(), name="KEY-A")

    discovered = discover_vendor_keys("amd", tmp_path / "amd")
    assert [candidate.key.key_name for candidate in discovered] == ["KEY-A", "KEY-B"]
    only_b = discover_vendor_keys("amd", tmp_path / "amd", key_name="KEY-B")
    assert len(only_b) == 1 and only_b[0].key.key_name == "KEY-B"
    with pytest.raises(KeySourceError):
        discover_vendor_keys("amd", tmp_path / "amd", key_name="MISSING")

    _write_vendor_key(pubkey / "d.v", rsa_keys[2].public_key(), name="KEY-A")
    with pytest.raises(KeySourceError, match="KEY-A"):
        discover_vendor_keys("amd", tmp_path / "amd")


def test_discovery_skips_junk_but_fails_malformed_vendor_block(rsa_keys, tmp_path):
    pubkey = tmp_path / "amd" / "data" / "pubkey"
    _write_vendor_key(pubkey / "good.v", rsa_keys[0].public_key())
    (pubkey / "binary.bin").write_bytes(b"\xff\xfe\x00\x01")
    (pubkey / "oversize.txt").write_bytes(b"a" * (MAX_SOURCE_BYTES + 1))
    (pubkey / "raw.pem").write_bytes(public_key_pem(rsa_keys[1].public_key()))
    discovered = discover_vendor_keys("amd", tmp_path / "amd")
    assert [candidate.key.key_name for candidate in discovered] == ["xilinxt_2023_11"]

    (pubkey / "bad.v").write_bytes(
        b'`pragma protect key_keyowner = "Xilinx"\n'
        b'`pragma protect key_method = "rsa"\n'
        b"`pragma protect key_public_key\nAAAA\n"
    )
    with pytest.raises(KeySourceError, match="bad.v"):
        discover_vendor_keys("amd", tmp_path / "amd")


def test_discovery_skips_symlinked_key_files(rsa_keys, tmp_path):
    pubkey = tmp_path / "amd" / "data" / "pubkey"
    target = tmp_path / "real.v"
    _write_vendor_key(target, rsa_keys[0].public_key())
    pubkey.mkdir(parents=True)
    link = pubkey / "linked.v"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlink creation is unavailable on this platform")
    with pytest.raises(KeySourceError):
        discover_vendor_keys("amd", tmp_path / "amd")


def test_registry_force_replacement_and_conflict(rsa_keys, tmp_path):
    registry = tmp_path / "registry"
    first = _candidate(rsa_keys[0], name="KEY-1", source="first.pem")
    second = _candidate(rsa_keys[1], name="KEY-1", source="second.pem")
    entries = register_keys(registry, [first], now=T1)
    old_file = registry / entries[0].file
    assert old_file.is_file()
    old_registry = (registry / "registry.json").read_bytes()
    old_keyring = (registry / "keyring.toml").read_bytes()

    with pytest.raises(RegistryError, match="different fingerprint"):
        register_keys(registry, [second], now=T2)
    assert (registry / "registry.json").read_bytes() == old_registry
    assert (registry / "keyring.toml").read_bytes() == old_keyring
    assert old_file.is_file()
    assert len(list_registered_keys(registry)) == 1

    replaced = register_keys(registry, [second], force=True, now=T2)
    assert len(replaced) == 1
    assert replaced[0].fingerprint == second.key.fingerprint
    assert replaced[0].imported_at == "2026-12-30T11:00:00Z"
    assert replaced[0].source == "second.pem"
    assert len(list_registered_keys(registry)) == 1
    assert not old_file.exists()
    assert (registry / replaced[0].file).is_file()

    recipients = load_keyring(registry / "keyring.toml")
    protected = protect("secret;\n", recipients, language=Language.VERILOG)
    assert unprotect(protected, [rsa_keys[1]]) == "secret;\n"
    with pytest.raises(DecryptionError):
        unprotect(protected, [rsa_keys[0]])


def test_registry_batch_conflict_does_not_create_files(rsa_keys, tmp_path):
    registry = tmp_path / "registry"
    first = _candidate(rsa_keys[0], name="KEY-1")
    second = _candidate(rsa_keys[1], name="KEY-1")
    with pytest.raises(RegistryError):
        register_keys(registry, [first, second], now=T1)
    assert not registry.exists()
    with pytest.raises(RegistryError):
        register_keys(registry, [], now=T1)
    with pytest.raises(RegistryError):
        register_keys(registry, [_candidate(rsa_keys[0], vendor="unknown")], now=T1)


def test_registry_validation_and_missing(rsa_keys, tmp_path):
    registry = tmp_path / "registry"
    assert list_registered_keys(registry) == ()
    registry.mkdir()
    assert list_registered_keys(registry) == ()

    entry = register_keys(registry, [_candidate(rsa_keys[0])], now=T1)[0]
    key_file = registry / entry.file
    original_registry = (registry / "registry.json").read_text(encoding="utf-8")
    original_key = key_file.read_bytes()
    try:
        key_file.unlink()
        with pytest.raises(RegistryError):
            list_registered_keys(registry)
        key_file.write_bytes(public_key_pem(rsa_keys[1].public_key()))
        with pytest.raises(RegistryError):
            list_registered_keys(registry)
        key_file.write_bytes(original_key)
        (registry / "registry.json").write_text(
            original_registry.replace(entry.file, "../outside.pem"),
            encoding="utf-8",
        )
        with pytest.raises(RegistryError):
            list_registered_keys(registry)
        (registry / "registry.json").write_text(
            original_registry.replace('"schema_version": 1', '"schema_version": 2'),
            encoding="utf-8",
        )
        with pytest.raises(RegistryError):
            list_registered_keys(registry)
        (registry / "registry.json").write_text("{not json", encoding="utf-8")
        with pytest.raises(RegistryError):
            list_registered_keys(registry)
    finally:
        key_file.write_bytes(original_key)
        (registry / "registry.json").write_text(original_registry, encoding="utf-8")

    assert list_registered_keys(registry)[0].key_name == "KEY-1"


def test_registry_lists_multiple_and_preserves_order(rsa_keys, tmp_path):
    registry = tmp_path / "registry"
    first = _candidate(rsa_keys[0], name="KEY-A")
    second = _candidate(rsa_keys[1], name="KEY-B")
    register_keys(registry, [first], now=T1)
    register_keys(registry, [second], now=T2)
    entries = list_registered_keys(registry)
    assert [entry.key_name for entry in entries] == ["KEY-A", "KEY-B"]
    recipients = load_keyring(registry / "keyring.toml")
    assert [recipient.key_name for recipient in recipients] == ["KEY-A", "KEY-B"]


@pytest.mark.parametrize("failing_name", ["registry.json", "keyring.toml"])
def test_registry_index_write_failure_rolls_back(rsa_keys, tmp_path, monkeypatch, failing_name):
    registry = tmp_path / "registry"
    register_keys(registry, [_candidate(rsa_keys[0], name="KEY-A")], now=T1)
    old_registry = (registry / "registry.json").read_bytes()
    old_keyring = (registry / "keyring.toml").read_bytes()
    old_entries = list_registered_keys(registry)
    old_files = {path.relative_to(registry).as_posix() for path in registry.rglob("*") if path.is_file()}
    real_replace = vendor_registry.os.replace
    failed = {"done": False}

    def flaky_replace(source, destination):
        destination_path = Path(destination)
        if (
            not failed["done"]
            and destination_path.name == failing_name
            and destination_path.parent.resolve() == registry.resolve()
        ):
            failed["done"] = True
            raise OSError("simulated index write failure")
        return real_replace(source, destination)

    monkeypatch.setattr(vendor_registry.os, "replace", flaky_replace)
    with pytest.raises(RegistryError):
        register_keys(registry, [_candidate(rsa_keys[1], name="KEY-B")], now=T2)

    assert (registry / "registry.json").read_bytes() == old_registry
    assert (registry / "keyring.toml").read_bytes() == old_keyring
    assert list_registered_keys(registry) == old_entries
    current_files = {path.relative_to(registry).as_posix() for path in registry.rglob("*") if path.is_file()}
    assert current_files == old_files


def test_registry_second_key_write_failure_rolls_back(rsa_keys, tmp_path, monkeypatch):
    registry = tmp_path / "registry"
    register_keys(registry, [_candidate(rsa_keys[0], name="KEY-A")], now=T1)
    old_registry = (registry / "registry.json").read_bytes()
    old_keyring = (registry / "keyring.toml").read_bytes()
    old_files = {path.relative_to(registry).as_posix() for path in registry.rglob("*") if path.is_file()}
    real_write = vendor_registry._atomic_write_file
    key_file_calls = 0

    def flaky_write(path, data, mode=0o644):
        nonlocal key_file_calls
        if path.parent.name == "keys":
            key_file_calls += 1
            if key_file_calls == 2:
                raise OSError("simulated second key write failure")
        return real_write(path, data, mode)

    monkeypatch.setattr(vendor_registry, "_atomic_write_file", flaky_write)
    with pytest.raises(RegistryError):
        register_keys(
            registry,
            [
                _candidate(rsa_keys[1], name="KEY-B"),
                _candidate(rsa_keys[2], name="KEY-C"),
            ],
            now=T2,
        )

    assert (registry / "registry.json").read_bytes() == old_registry
    assert (registry / "keyring.toml").read_bytes() == old_keyring
    assert [entry.key_name for entry in list_registered_keys(registry)] == ["KEY-A"]
    current_files = {path.relative_to(registry).as_posix() for path in registry.rglob("*") if path.is_file()}
    assert current_files == old_files
