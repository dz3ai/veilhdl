import base64
import json
import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ieee1735.cli import main
from ieee1735.crypto import private_key_pem, public_key_fingerprint, public_key_pem


def _write_keypair(directory, prefix, private_key):
    (directory / f"{prefix}-private.pem").write_bytes(private_key_pem(private_key))
    (directory / f"{prefix}-public.pem").write_bytes(public_key_pem(private_key.public_key()))


def _write_keyring(directory, owner, name, public_file):
    (directory / "keyring.toml").write_bytes(
        (
            "[[recipient]]\n"
            f"key_owner = {json.dumps(owner)}\n"
            f"key_name = {json.dumps(name)}\n"
            f"public_key = {json.dumps(public_file)}\n"
        ).encode()
    )


def _vendor_block(public_key, *, owner="Xilinx", name="xilinxt_2023_11", prefix="`pragma protect"):
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "\n".join(
        [
            f'{prefix} key_keyowner = "{owner}"',
            f'{prefix} key_keyname = "{name}"',
            f'{prefix} key_method = "rsa"',
            f"{prefix} key_public_key",
            base64.b64encode(der).decode("ascii"),
            f"{prefix} end_toolblock",
            "",
        ]
    )


def test_cli_keygen_encrypt_inspect_decrypt(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["keygen", "--bits", "2048", "--prefix", "demo"]) == 0
    assert (tmp_path / "demo-private.pem").is_file()
    assert (tmp_path / "demo-public.pem").is_file()
    _write_keyring(tmp_path, "Demo", "DEMO-RSA-1", "demo-public.pem")
    (tmp_path / "counter.v").write_bytes(b"module top; endmodule\n")
    capsys.readouterr()

    assert main(["encrypt", "counter.v", "--keyring", "keyring.toml"]) == 0
    assert (tmp_path / "counter.protected.v").is_file()
    assert "module top" not in (tmp_path / "counter.protected.v").read_text(encoding="utf-8")
    capsys.readouterr()
    assert main(["inspect", "counter.protected.v", "--json"]) == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["envelopes"][0]["version"] == 1
    assert inspected["envelopes"][0]["key_blocks"][0]["key_owner"] == "Demo"
    assert "module top" not in inspected["envelopes"][0].__repr__()
    assert main(["decrypt", "counter.protected.v", "--key", "demo-private.pem"]) == 0
    assert (tmp_path / "counter.protected.decrypted.v").read_bytes() == b"module top; endmodule\n"


def test_cli_inspect_human_output_and_unprotected_input(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "plain.v").write_bytes(b"module plain; endmodule\n")
    assert main(["inspect", "plain.v"]) == 0
    assert "No IEEE 1735 V1 protected envelopes found" in capsys.readouterr().out
    assert main(["inspect", "plain.v", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"envelopes": []}

    _write_keypair(tmp_path, "a", rsa.generate_private_key(public_exponent=65537, key_size=2048))
    _write_keyring(tmp_path, "A", "A", "a-public.pem")
    assert main(["encrypt", "plain.v", "--keyring", "keyring.toml"]) == 0
    capsys.readouterr()
    assert main(["inspect", "plain.protected.v"]) == 0
    output = capsys.readouterr().out
    assert "Envelope 1" in output and "aes128-cbc" in output and "A / A" in output
    assert "verified" not in output.lower()


def test_cli_overwrite_protection_force_and_no_partial_failure(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _write_keypair(tmp_path, "a", rsa.generate_private_key(65537, 2048))
    _write_keypair(tmp_path, "b", rsa.generate_private_key(65537, 2048))
    _write_keyring(tmp_path, "A", "A", "a-public.pem")
    (tmp_path / "input.v").write_bytes(b"module m; endmodule\n")
    assert main(["encrypt", "input.v", "--keyring", "keyring.toml"]) == 0
    output = tmp_path / "input.protected.v"
    output.write_bytes(b"keep")
    capsys.readouterr()

    assert main(["encrypt", "input.v", "--keyring", "keyring.toml"]) == 2
    assert output.read_bytes() == b"keep"
    assert "exists" in capsys.readouterr().err
    assert main(["encrypt", "input.v", "--keyring", "keyring.toml", "--force"]) == 0
    assert output.read_bytes() != b"keep"

    (tmp_path / "bad.v").write_bytes(b"`pragma protect begin_protected\n")
    decrypted = tmp_path / "bad.decrypted.v"
    decrypted.write_bytes(b"keep2")
    capsys.readouterr()
    assert main(["decrypt", "bad.v", "--key", "a-private.pem", "--output", "bad.decrypted.v", "--force"]) == 2
    assert decrypted.read_bytes() == b"keep2"

    original = (tmp_path / "input.v").read_bytes()
    assert main(["encrypt", "input.v", "--keyring", "keyring.toml", "--output", "input.v", "--force"]) == 2
    assert (tmp_path / "input.v").read_bytes() == original


def test_cli_keygen_refuses_overwrite_and_bad_prefix(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    existing = tmp_path / "demo-private.pem"
    existing.write_bytes(b"keep")
    assert main(["keygen", "--bits", "2048", "--prefix", "demo"]) == 2
    assert existing.read_bytes() == b"keep"
    assert not (tmp_path / "demo-public.pem").exists()
    assert main(["keygen", "--bits", "2048", "--prefix", "bad/name"]) == 2
    assert main(["keygen", "--bits", "1024"]) == 2


def test_cli_language_detection_and_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _write_keypair(tmp_path, "a", rsa.generate_private_key(65537, 2048))
    _write_keyring(tmp_path, "A", "A", "a-public.pem")
    (tmp_path / "notes.txt").write_bytes(b"library ieee;\n`protect begin\nsignal x : bit;\n`protect end\n")
    assert main(["encrypt", "notes.txt", "--keyring", "keyring.toml"]) == 2
    assert "language" in capsys.readouterr().err.lower()
    assert not (tmp_path / "notes.protected.txt").exists()
    assert main(["encrypt", "notes.txt", "--keyring", "keyring.toml", "--language", "vhdl"]) == 0
    assert main(["decrypt", "notes.protected.txt", "--key", "a-private.pem"]) == 0
    assert (tmp_path / "notes.protected.decrypted.txt").read_bytes() == (b"library ieee;\nsignal x : bit;\n")

    assert (
        main(
            ["encrypt", "notes.txt", "--keyring", "keyring.toml", "--language", "vhdl", "--line-length", "8"]
        )
        == 2
    )
    assert (
        main(
            [
                "encrypt",
                "notes.txt",
                "--keyring",
                "keyring.toml",
                "--language",
                "vhdl",
                "--data-method",
                "des-cbc",
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "encrypt",
                "notes.txt",
                "--keyring",
                "keyring.toml",
                "--language",
                "vhdl",
                "--output",
                "notes.txt",
                "--force",
            ]
        )
        == 2
    )
    assert (tmp_path / "notes.txt").read_bytes().startswith(b"library")
    assert main(["not-a-command"]) == 2
    assert main(["encrypt"]) == 2
    assert "error" in capsys.readouterr().err.lower()


def test_cli_decrypt_wrong_key_missing_key_and_unicode(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _write_keypair(tmp_path, "a", rsa.generate_private_key(65537, 2048))
    _write_keypair(tmp_path, "b", rsa.generate_private_key(65537, 2048))
    _write_keyring(tmp_path, "A", "A", "a-public.pem")
    (tmp_path / "secret.v").write_bytes(b"// \xe7\xa7\x98\xe5\xaf\x86\nmodule m; endmodule\n")
    assert main(["encrypt", "secret.v", "--keyring", "keyring.toml"]) == 0
    capsys.readouterr()
    assert main(["decrypt", "secret.protected.v", "--key", "b-private.pem"]) == 2
    assert "no supplied private key" in capsys.readouterr().err.lower()
    assert main(["decrypt", "secret.protected.v", "--key", "missing.pem"]) == 2
    assert main(["decrypt", "secret.protected.v", "--key", "a-private.pem"]) == 0
    assert (tmp_path / "secret.protected.decrypted.v").read_bytes() == (
        b"// \xe7\xa7\x98\xe5\xaf\x86\nmodule m; endmodule\n"
    )
    assert main(["inspect", "missing.v"]) == 2
    bad = tmp_path / "bad-utf8.v"
    bad.write_bytes(b"\xff\xfe")
    assert main(["inspect", str(bad)]) == 2


def test_cli_legacy_key_requires_flag_and_warns(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    legacy = rsa.generate_private_key(65537, 1024)
    _write_keypair(tmp_path, "old", legacy)
    _write_keyring(tmp_path, "Legacy", "OLD-1", "old-public.pem")
    (tmp_path / "secret.v").write_bytes(b"secret;\n")
    capsys.readouterr()

    assert main(["encrypt", "secret.v", "--keyring", "keyring.toml"]) == 2
    assert not (tmp_path / "secret.protected.v").exists()
    assert main(["encrypt", "secret.v", "--keyring", "keyring.toml", "--allow-legacy-rsa"]) == 0
    assert "legacy RSA" in capsys.readouterr().err
    assert main(["decrypt", "secret.protected.v", "--key", "old-private.pem"]) == 0
    assert "legacy RSA" in capsys.readouterr().err
    assert (tmp_path / "secret.protected.decrypted.v").read_bytes() == b"secret;\n"


def _setup_registry(tmp_path, monkeypatch, rsa_keys):
    monkeypatch.chdir(tmp_path)
    pubkey_dir = tmp_path / "amd" / "Vivado" / "2024.2" / "data" / "pubkey"
    pubkey_dir.mkdir(parents=True)
    (pubkey_dir / "xilinxt_key.v").write_bytes(_vendor_block(rsa_keys[0].public_key()).encode("utf-8"))
    _write_keypair(tmp_path, "xilinx", rsa_keys[0])


def test_cli_keys_fetch_registers_and_encrypts(tmp_path, monkeypatch, capsys, rsa_keys):
    _setup_registry(tmp_path, monkeypatch, rsa_keys)
    capsys.readouterr()
    assert (
        main(
            [
                "keys",
                "fetch",
                "--vendor",
                "amd",
                "--tool-root",
                str(tmp_path / "amd"),
                "--registry-dir",
                "vendor-keys",
                "--json",
            ]
        )
        == 0
    )
    fetched = json.loads(capsys.readouterr().out)
    assert fetched["keys"][0]["key_owner"] == "Xilinx"
    assert fetched["keys"][0]["key_name"] == "xilinxt_2023_11"
    assert fetched["keys"][0]["source_kind"] == "tool"
    (tmp_path / "counter.v").write_bytes(b"module top; endmodule\n")
    assert main(["encrypt", "counter.v", "--keyring", "vendor-keys/keyring.toml"]) == 0
    assert main(["decrypt", "counter.protected.v", "--key", "xilinx-private.pem"]) == 0
    assert (tmp_path / "counter.protected.decrypted.v").read_bytes() == b"module top; endmodule\n"

    capsys.readouterr()
    assert main(["keys", "list", "--registry-dir", "vendor-keys", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["keys"][0]["fingerprint_sha256"] == public_key_fingerprint(rsa_keys[0].public_key())
    assert main(["keys", "fetch", "--vendor", "amd", "--tool-root", str(tmp_path / "missing")]) == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits are not meaningful on Windows")
def test_cli_decrypted_output_is_private(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write_keypair(tmp_path, "a", rsa.generate_private_key(65537, 2048))
    _write_keyring(tmp_path, "A", "A", "a-public.pem")
    (tmp_path / "secret.v").write_bytes(b"module secret; endmodule\n")
    assert main(["encrypt", "secret.v", "--keyring", "keyring.toml"]) == 0
    assert main(["decrypt", "secret.protected.v", "--key", "a-private.pem"]) == 0
    assert ((tmp_path / "secret.protected.decrypted.v").stat().st_mode & 0o777) == 0o600


def test_installed_console_script_quickstart(tmp_path):
    executable = shutil.which("ieee1735")
    assert executable is not None

    def run(*arguments):
        completed = subprocess.run(
            [executable, *map(str, arguments)],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert completed.returncode == 0, completed.stderr
        return completed

    assert "ieee1735" in run("--version").stdout
    run("keygen", "--bits", "2048", "--prefix", "demo")
    _write_keyring(tmp_path, "Demo", "DEMO-RSA-1", "demo-public.pem")
    source = b"module top;\n`pragma protect begin\nwire hidden;\n`pragma protect end\nendmodule\n"
    (tmp_path / "top.v").write_bytes(source)
    run("encrypt", "top.v", "--keyring", "keyring.toml")
    inspected = json.loads(run("inspect", "top.protected.v", "--json").stdout)
    assert inspected["envelopes"][0]["key_blocks"][0]["key_owner"] == "Demo"
    run("decrypt", "top.protected.v", "--key", "demo-private.pem")
    assert (tmp_path / "top.protected.decrypted.v").read_bytes() == (
        b"module top;\nwire hidden;\nendmodule\n"
    )


def test_cli_keys_import_file_and_url_with_pin(tmp_path, monkeypatch, capsys, rsa_keys):
    monkeypatch.chdir(tmp_path)
    _write_keypair(tmp_path, "syn", rsa_keys[0])
    key_file = tmp_path / "vendor_docs.txt"
    key_file.write_bytes(
        _vendor_block(rsa_keys[0].public_key(), owner="Synopsys", name="SNPS-VCS-RSA-2").encode("utf-8")
    )
    capsys.readouterr()
    assert (
        main(
            [
                "keys",
                "import",
                "vendor_docs.txt",
                "--vendor",
                "synopsys",
                "--registry-dir",
                "registry",
                "--sha256",
                public_key_fingerprint(rsa_keys[0].public_key()),
            ]
        )
        == 0
    )
    assert "Synopsys" in capsys.readouterr().out
    assert main(["keys", "import", "vendor_docs.txt", "--vendor", "synopsys", "--owner", "X"]) == 2
    assert (
        main(
            [
                "keys",
                "import",
                "vendor_docs.txt",
                "--vendor",
                "synopsys",
                "--registry-dir",
                "bad-pin",
                "--sha256",
                "0" * 64,
            ]
        )
        == 2
    )
    assert not (tmp_path / "bad-pin").exists()

    raw = tmp_path / "raw.pem"
    raw.write_bytes(public_key_pem(rsa_keys[1].public_key()))
    assert main(["keys", "import", "raw.pem", "--vendor", "cadence", "--registry-dir", "raw-registry"]) == 2
    assert not (tmp_path / "raw-registry").exists()
    assert (
        main(
            [
                "keys",
                "import",
                "raw.pem",
                "--vendor",
                "cadence",
                "--owner",
                "Cadence Design Systems.",
                "--key-name",
                "CDS_RSA_KEY_VER_1",
                "--registry-dir",
                "raw-registry",
            ]
        )
        == 0
    )
    from ieee1735.keyring import load_keyring

    assert load_keyring(tmp_path / "raw-registry" / "keyring.toml")[0].key_name == "CDS_RSA_KEY_VER_1"

    remote_block = _vendor_block(rsa_keys[2].public_key(), owner="Remote Vendor", name="REMOTE-RSA-1")
    monkeypatch.setattr(
        "ieee1735.cli.read_source",
        lambda source: (remote_block, "url", "https://vendor.example/key.pem"),
    )
    assert (
        main(
            [
                "keys",
                "import",
                "https://vendor.example/key",
                "--vendor",
                "other",
                "--registry-dir",
                "url-registry",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    assert "no --sha256" in captured.err
    assert main(["keys", "list", "--registry-dir", "url-registry", "--json"]) == 0
    remote = json.loads(capsys.readouterr().out)["keys"][0]
    assert remote["source_kind"] == "url"
    assert remote["source"] == "https://vendor.example/key.pem"


def test_cli_keys_list_empty_and_fetch_conflict(tmp_path, monkeypatch, capsys, rsa_keys):
    _setup_registry(tmp_path, monkeypatch, rsa_keys)
    capsys.readouterr()
    assert main(["keys", "list", "--registry-dir", "missing"]) == 0
    assert "No vendor keys" in capsys.readouterr().out
    assert main(["keys", "list", "--registry-dir", "missing", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"keys": []}

    first = tmp_path / "amd2" / "data" / "pubkey"
    first.mkdir(parents=True)
    (first / "key.v").write_bytes(_vendor_block(rsa_keys[0].public_key()).encode("utf-8"))
    assert (
        main(
            [
                "keys",
                "fetch",
                "--vendor",
                "amd",
                "--tool-root",
                str(tmp_path / "amd2"),
                "--registry-dir",
                "registry",
            ]
        )
        == 0
    )
    capsys.readouterr()
    (first / "key.v").write_bytes(_vendor_block(rsa_keys[1].public_key()).encode("utf-8"))
    assert (
        main(
            [
                "keys",
                "fetch",
                "--vendor",
                "amd",
                "--tool-root",
                str(tmp_path / "amd2"),
                "--registry-dir",
                "registry",
            ]
        )
        == 2
    )
    assert (
        main(
            [
                "keys",
                "fetch",
                "--vendor",
                "amd",
                "--tool-root",
                str(tmp_path / "amd2"),
                "--registry-dir",
                "registry",
                "--force",
            ]
        )
        == 0
    )
