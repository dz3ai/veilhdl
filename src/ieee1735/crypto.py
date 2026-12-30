from __future__ import annotations

import base64
import binascii
import secrets
from hashlib import sha256

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asymmetric_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .errors import KeyringError, UnsupportedFeatureError

DATA_KEY_BYTES = {"aes128-cbc": 16, "aes192-cbc": 24, "aes256-cbc": 32}
AES_BLOCK_BYTES = 16


def validate_line_length(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 16 <= value <= 4096:
        raise ValueError("line length must be an integer from 16 through 4096")
    return value


def normalize_data_method(method: str) -> str:
    if not isinstance(method, str):
        raise UnsupportedFeatureError("data method must be a string")
    normalized = method.lower()
    if normalized not in DATA_KEY_BYTES:
        supported = ", ".join(DATA_KEY_BYTES)
        raise UnsupportedFeatureError(
            f"unsupported data method {method!r}; IEEE 1735 V1 profile supports {supported}"
        )
    return normalized


def generate_rsa_keypair(bits: int = 3072) -> rsa.RSAPrivateKey:
    if isinstance(bits, bool) or not isinstance(bits, int) or bits % 256 != 0 or not 2048 <= bits <= 8192:
        raise KeyringError("RSA key size must be a multiple of 256 from 2048 through 8192 bits")
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _require_rsa_public(key: object) -> rsa.RSAPublicKey:
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("key is not an RSA public key")
    return key


def _require_rsa_private(key: object) -> rsa.RSAPrivateKey:
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("key is not an RSA private key")
    return key


def load_public_key(data: bytes) -> rsa.RSAPublicKey:
    if not isinstance(data, bytes) or not data.strip():
        raise ValueError("public-key data is empty")
    stripped = data.strip()
    try:
        if b"-----BEGIN CERTIFICATE-----" in stripped:
            key = x509.load_pem_x509_certificate(stripped).public_key()
        elif b"-----BEGIN" in stripped:
            key = serialization.load_pem_public_key(stripped)
        else:
            compact = b"".join(stripped.split())
            der = base64.b64decode(compact, validate=True)
            key = serialization.load_der_public_key(der)
    except (ValueError, TypeError, binascii.Error, UnsupportedAlgorithm) as exc:
        raise ValueError("unrecognized RSA public key") from exc
    return _require_rsa_public(key)


def load_private_key(data: bytes) -> rsa.RSAPrivateKey:
    if not isinstance(data, bytes) or not data.strip():
        raise KeyringError("private-key file is empty")
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyringError("private key must be an unencrypted PEM RSA key") from exc
    try:
        return _require_rsa_private(key)
    except ValueError as exc:
        raise KeyringError("private key must be an RSA key") from exc


def public_key_pem(key: rsa.RSAPublicKey) -> bytes:
    public = _require_rsa_public(key)
    return public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def private_key_pem(key: rsa.RSAPrivateKey) -> bytes:
    private = _require_rsa_private(key)
    return private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def public_key_fingerprint(key: rsa.RSAPublicKey) -> str:
    public = _require_rsa_public(key)
    der = public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256(der).hexdigest()


def encrypt_session_key(session_key: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    if not isinstance(session_key, bytes) or not session_key:
        raise ValueError("session key must be non-empty bytes")
    public = _require_rsa_public(public_key)
    try:
        return public.encrypt(session_key, asymmetric_padding.PKCS1v15())
    except ValueError as exc:
        raise ValueError("RSA public key is too small for the session key") from exc


def decrypt_session_key(
    wrapped: bytes,
    private_key: rsa.RSAPrivateKey,
    expected_len: int,
) -> bytes | None:
    private = _require_rsa_private(private_key)
    if not isinstance(wrapped, bytes) or expected_len <= 0:
        return None
    try:
        session_key = private.decrypt(wrapped, asymmetric_padding.PKCS1v15())
    except ValueError:
        return None
    return session_key if len(session_key) == expected_len else None


def encrypt_payload(plaintext: bytes, data_method: str) -> tuple[bytes, bytes]:
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    method = normalize_data_method(data_method)
    session_key = secrets.token_bytes(DATA_KEY_BYTES[method])
    iv = secrets.token_bytes(AES_BLOCK_BYTES)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(session_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return session_key, iv + ciphertext


def decrypt_payload(payload: bytes, data_method: str, session_key: bytes) -> bytes:
    if not isinstance(payload, bytes) or not isinstance(session_key, bytes):
        raise TypeError("payload and session key must be bytes")
    method = normalize_data_method(data_method)
    if len(session_key) != DATA_KEY_BYTES[method]:
        raise ValueError("session key length does not match data method")
    if len(payload) < AES_BLOCK_BYTES * 2 or (len(payload) - AES_BLOCK_BYTES) % AES_BLOCK_BYTES != 0:
        raise ValueError("encrypted payload length is invalid")

    iv, ciphertext = payload[:AES_BLOCK_BYTES], payload[AES_BLOCK_BYTES:]
    decryptor = Cipher(algorithms.AES(session_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise ValueError("encrypted payload has invalid padding") from exc
