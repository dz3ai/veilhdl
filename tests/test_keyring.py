import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ieee1735.crypto import public_key_pem
from ieee1735.errors import KeyringError
from ieee1735.keyring import load_keyring


def _write_keyring(directory, public_key="keys/vendor.pem", **overrides):
    fields = {
        "key_owner": "Vendor",
        "key_name": "KEY-1",
        "public_key": public_key,
    }
    fields.update(overrides)
    lines = ["[[recipient]]"]
    for key, value in fields.items():
        if value is not None:
            lines.append(f"{key} = {json.dumps(value)}")
    path = directory / "keyring.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_keyring_relative_path_and_recipient(rsa_keys, tmp_path):
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "vendor.pem").write_bytes(public_key_pem(rsa_keys[0].public_key()))
    path = _write_keyring(tmp_path)

    recipients = load_keyring(path)
    assert isinstance(recipients, tuple)
    assert recipients[0].key_owner == "Vendor"
    assert recipients[0].key_name == "KEY-1"
    assert recipients[0].public_key.public_numbers() == rsa_keys[0].public_key().public_numbers()


def test_keyring_supports_base64_der_and_absolute_paths(rsa_keys, tmp_path):
    public = rsa_keys[0].public_key()
    der = public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_path = tmp_path / "base64-key.txt"
    key_path.write_text(base64.b64encode(der).decode("ascii"), encoding="ascii")
    path = _write_keyring(tmp_path, public_key=str(key_path))
    assert load_keyring(path)[0].key_name == "KEY-1"


def test_keyring_missing_or_bad_toml(tmp_path):
    with pytest.raises(KeyringError):
        load_keyring(tmp_path / "missing.toml")
    (tmp_path / "keyring.toml").write_text("not = [toml", encoding="utf-8")
    with pytest.raises(KeyringError):
        load_keyring(tmp_path / "keyring.toml")


@pytest.mark.parametrize(
    "content",
    [
        "",
        "unexpected = 1\n",
        "unexpected = 1\n[[recipient]]\nkey_owner='A'\nkey_name='B'\npublic_key='k.pem'\n",
        "recipient = []\n",
        "recipient = 'not a list'\n",
        "[recipient]\nkey_owner='A'\nkey_name='B'\npublic_key='k.pem'\n",
        "[[recipient]]\nkey_owner='A'\nkey_name='B'\n",
        "[[recipient]]\nkey_owner='A'\nkey_name='B'\npublic_key='k.pem'\nextra='x'\n",
        "[[recipient]]\nkey_owner=''\nkey_name='B'\npublic_key='k.pem'\n",
        "[[recipient]]\nkey_owner='A'\nkey_name='B\"C'\npublic_key='k.pem'\n",
        "[[recipient]]\nkey_owner='A'\nkey_name='B'\npublic_key=12\n",
        "[[recipient]]\nkey_owner='A'\nkey_name='B'\npublic_key='k.pem'\n"
        "[[recipient]]\nkey_owner='A'\nkey_name='B'\npublic_key='k.pem'\n",
    ],
)
def test_invalid_keyring_schema(content, tmp_path):
    (tmp_path / "keyring.toml").write_text(content, encoding="utf-8")
    with pytest.raises(KeyringError):
        load_keyring(tmp_path / "keyring.toml")


def test_keyring_key_file_failures(rsa_keys, tmp_path):
    path = _write_keyring(tmp_path)
    with pytest.raises(KeyringError):
        load_keyring(path)

    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "vendor.pem").write_text("not a key", encoding="ascii")
    with pytest.raises(KeyringError):
        load_keyring(path)

    ec_key = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    (tmp_path / "keys" / "vendor.pem").write_bytes(ec_key)
    with pytest.raises(KeyringError):
        load_keyring(path)
