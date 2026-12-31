import base64
import os
import shutil
import subprocess

import pytest

from ieee1735 import crypto
from ieee1735.api import protect, unprotect
from ieee1735.envelope import parse_document
from ieee1735.models import Language, Recipient

pytestmark = pytest.mark.skipif(
    shutil.which("openssl") is None,
    reason="openssl executable is unavailable",
)


def _run(args, cwd):
    completed = subprocess.run(
        args,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"command failed with {completed.returncode}: {' '.join(args)}\n"
            f"stdout: {completed.stdout}\nstderr: {completed.stderr}"
        )
    return completed


def _b64_lines(data: bytes) -> str:
    encoded = base64.b64encode(data).decode("ascii")
    return "\n".join(encoded[index : index + 76] for index in range(0, len(encoded), 76))


def test_openssl_can_decrypt_project_envelope_and_project_decrypts_openssl_ciphertext(tmp_path):
    private_pem = tmp_path / "private.pem"
    public_pem = tmp_path / "public.pem"
    _run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(private_pem),
        ],
        tmp_path,
    )
    _run(
        [
            "openssl",
            "pkey",
            "-in",
            str(private_pem),
            "-pubout",
            "-out",
            str(public_pem),
        ],
        tmp_path,
    )
    private_key = crypto.load_private_key(private_pem.read_bytes())
    public_key = crypto.load_public_key(public_pem.read_bytes())
    recipient = Recipient("Interop Vendor", "OPENSSL-RSA-1", public_key)

    plaintext = "module interop;\nwire secret = 1'b1;\nendmodule\n"
    protected = protect(plaintext, [recipient], language=Language.VERILOG)
    envelope = parse_document(protected)[0]
    assert len(envelope.key_blocks) == 1
    assert len(envelope.key_blocks[0].payload) == 256
    assert envelope.data_method == "aes128-cbc"
    assert len(envelope.data) >= 32 and len(envelope.data) % 16 == 0

    wrapped = tmp_path / "wrapped.bin"
    session = tmp_path / "session.bin"
    ciphertext = tmp_path / "cipher.bin"
    decrypted = tmp_path / "plain.bin"
    wrapped.write_bytes(envelope.key_blocks[0].payload)
    ciphertext.write_bytes(envelope.data[16:])
    _run(
        [
            "openssl",
            "pkeyutl",
            "-decrypt",
            "-inkey",
            str(private_pem),
            "-in",
            str(wrapped),
            "-out",
            str(session),
            "-pkeyopt",
            "rsa_padding_mode:pkcs1",
        ],
        tmp_path,
    )
    session_key = session.read_bytes()
    assert len(session_key) == 16
    _run(
        [
            "openssl",
            "enc",
            "-d",
            "-aes-128-cbc",
            "-K",
            session_key.hex(),
            "-iv",
            envelope.data[:16].hex(),
            "-in",
            str(ciphertext),
            "-out",
            str(decrypted),
        ],
        tmp_path,
    )
    assert decrypted.read_bytes() == plaintext.encode("utf-8")

    openssl_session = tmp_path / "openssl-session.bin"
    openssl_wrapped = tmp_path / "openssl-wrapped.bin"
    openssl_cipher = tmp_path / "openssl-cipher.bin"
    openssl_plain = tmp_path / "openssl-plain.bin"
    openssl_session.write_bytes(os.urandom(16))
    iv = os.urandom(16)
    openssl_plain.write_bytes(plaintext.encode("utf-8"))
    _run(
        [
            "openssl",
            "pkeyutl",
            "-encrypt",
            "-pubin",
            "-inkey",
            str(public_pem),
            "-in",
            str(openssl_session),
            "-out",
            str(openssl_wrapped),
            "-pkeyopt",
            "rsa_padding_mode:pkcs1",
        ],
        tmp_path,
    )
    _run(
        [
            "openssl",
            "enc",
            "-aes-128-cbc",
            "-K",
            openssl_session.read_bytes().hex(),
            "-iv",
            iv.hex(),
            "-in",
            str(openssl_plain),
            "-out",
            str(openssl_cipher),
        ],
        tmp_path,
    )
    openssl_wrapped_data = openssl_wrapped.read_bytes()
    openssl_data = iv + openssl_cipher.read_bytes()
    document = "\n".join(
        [
            "`pragma protect begin_protected",
            "`pragma protect version = 1",
            '`pragma protect encrypt_agent = "OpenSSL 3 interoperability fixture"',
            '`pragma protect data_method = "aes128-cbc"',
            '`pragma protect key_keyowner = "Interop Vendor"',
            '`pragma protect key_keyname = "OPENSSL-RSA-1"',
            '`pragma protect key_method = "rsa"',
            '`pragma protect encoding = (enctype = "base64", line_length = 76, bytes = '
            f"{len(openssl_wrapped_data)})",
            "`pragma protect key_block",
            _b64_lines(openssl_wrapped_data),
            f'`pragma protect encoding = (enctype = "base64", line_length = 76, bytes = {len(openssl_data)})',
            "`pragma protect data_block",
            _b64_lines(openssl_data),
            "`pragma protect end_protected",
            "",
        ]
    )
    assert unprotect(document, [private_key]) == plaintext
