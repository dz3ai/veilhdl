import base64
from datetime import datetime, timedelta, timezone
from hashlib import sha256

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ieee1735 import crypto
from ieee1735.errors import KeyringError, UnsupportedFeatureError


@pytest.mark.parametrize(
    ("method", "key_len"),
    [("aes128-cbc", 16), ("aes192-cbc", 24), ("aes256-cbc", 32)],
)
def test_aes_payload_roundtrip_and_randomness(method, key_len):
    plaintext = b"module m; endmodule\n"
    session_key, first = crypto.encrypt_payload(plaintext, method)
    _, second = crypto.encrypt_payload(plaintext, method)

    assert len(session_key) == key_len
    assert len(first) % 16 == 0
    assert len(first) >= 32
    assert first != second
    assert crypto.decrypt_payload(first, method, session_key) == plaintext


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x00" * 16,
        b"\x00" * 31,
        b"\x00" * 33,
    ],
)
def test_aes_rejects_invalid_payload_lengths(payload):
    with pytest.raises(ValueError):
        crypto.decrypt_payload(payload, "aes128-cbc", b"k" * 16)


def test_aes_rejects_tampered_ciphertext(rsa_keys):
    session_key, payload = crypto.encrypt_payload(b"secret;\n", "aes128-cbc")
    tampered = payload[:-1] + bytes([payload[-1] ^ 1])
    with pytest.raises(ValueError):
        crypto.decrypt_payload(tampered, "aes128-cbc", session_key)


def test_rsa_wrap_and_candidate_decryption(rsa_keys):
    private = rsa_keys[0]
    public = private.public_key()
    session_key = b"k" * 16
    wrapped = crypto.encrypt_session_key(session_key, public)

    assert len(wrapped) == public.key_size // 8
    assert crypto.decrypt_session_key(wrapped, private, 16) == session_key
    assert crypto.decrypt_session_key(wrapped, rsa_keys[1], 16) is None
    assert crypto.decrypt_session_key(wrapped, private, 32) is None


def test_public_key_loading_formats_and_fingerprint(rsa_keys):
    public = rsa_keys[0].public_key()
    spki = public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pkcs1 = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.PKCS1,
    )
    raw_b64 = base64.b64encode(spki)

    for encoded in (pem, pkcs1, raw_b64):
        loaded = crypto.load_public_key(encoded)
        assert loaded.public_numbers() == public.public_numbers()

    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")]))
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .sign(rsa_keys[1], hashes.SHA256())
    )
    assert crypto.load_public_key(cert.public_bytes(serialization.Encoding.PEM)).public_numbers() == (
        public.public_numbers()
    )
    assert crypto.public_key_fingerprint(public) == sha256(spki).hexdigest()


def test_private_key_roundtrip_and_invalid_inputs(rsa_keys):
    private = rsa_keys[0]
    pem = crypto.private_key_pem(private)
    assert b"ENCRYPTED" not in pem
    assert crypto.load_private_key(pem).private_numbers() == private.private_numbers()

    encrypted = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"password"),
    )
    for invalid in (b"not a key", encrypted):
        with pytest.raises(KeyringError):
            crypto.load_private_key(invalid)
    for invalid in (b"not a key", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"):
        with pytest.raises(ValueError):
            crypto.load_public_key(invalid)


def test_ec_public_key_is_rejected():
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(ValueError):
        crypto.load_public_key(pem)


def test_generation_policy_and_method_validation():
    with pytest.raises(UnsupportedFeatureError):
        crypto.normalize_data_method("des-cbc")
    with pytest.raises(UnsupportedFeatureError):
        crypto.normalize_data_method("aes128-cbc ")
    assert crypto.normalize_data_method("AES256-CBC") == "aes256-cbc"
    with pytest.raises(KeyringError):
        crypto.generate_rsa_keypair(1024)
    with pytest.raises(KeyringError):
        crypto.generate_rsa_keypair(8448)
    assert crypto.validate_line_length(76) == 76
    for invalid in (8, 15, 4097):
        with pytest.raises(ValueError):
            crypto.validate_line_length(invalid)
