import base64
from email.message import Message
from hashlib import sha256
from urllib.request import Request

import pytest
from cryptography.hazmat.primitives import serialization

from ieee1735.errors import KeySourceError
from ieee1735.key_sources import (
    MAX_SOURCE_BYTES,
    _HttpsOnlyRedirectHandler,
    download_https,
    extract_public_key_blocks,
    read_local_source,
    read_source,
    resolve_imported_keys,
    validate_fingerprint_pin,
)


def _der(public_key):
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _vendor_block(
    public_key, *, owner="Example Vendor", name="EXAMPLE-RSA-1", method="rsa", prefix="`pragma protect"
):
    encoded = base64.b64encode(_der(public_key)).decode("ascii")
    return "\n".join(
        [
            f'{prefix} key_keyowner = "{owner}"',
            f'{prefix} key_keyname = "{name}"',
            f'{prefix} key_method = "{method}"',
            f"{prefix} key_public_key",
            encoded,
            f"{prefix} end_toolblock",
            "",
        ]
    )


def test_extract_vendor_blocks_with_combined_properties_and_vhdl_style(rsa_keys):
    public = rsa_keys[0].public_key()
    first = _vendor_block(public)
    text = (
        "some official prose\n"
        '`pragma protect key_keyowner="Example Vendor", key_keyname="EXAMPLE-RSA-1"\n'
        '`pragma protect key_method = "RSA"\n'
        '`pragma protect encoding = (enctype = "base64", line_length = 76, bytes = 294)\n'
        "`pragma protect key_public_key\n"
        + base64.b64encode(_der(public)).decode("ascii")
        + "\n`pragma protect end_toolblock\n"
    )
    # 2048-bit RSA SPKI DER is 294 bytes.
    assert len(_der(public)) == 294
    for source in (first, text):
        keys = extract_public_key_blocks(source)
        assert len(keys) == 1
        assert keys[0].key_owner == "Example Vendor"
        assert keys[0].key_name == "EXAMPLE-RSA-1"
        assert keys[0].fingerprint == sha256(_der(public)).hexdigest()
        assert keys[0].public_key.public_numbers() == public.public_numbers()

    vhdl = _vendor_block(public, prefix="`protect")
    assert extract_public_key_blocks(vhdl)[0].key_name == "EXAMPLE-RSA-1"

    trailing = (
        '`pragma protect key_keyowner="Xilinx", key_keyname="xilinxt_2023_11", '
        'key_method="rsa", key_public_key\n'
        + base64.b64encode(_der(public)).decode("ascii")
        + "\n`pragma protect end_toolblock\n"
    )
    trailing_key = extract_public_key_blocks(trailing)[0]
    assert trailing_key.key_owner == "Xilinx"
    assert trailing_key.key_name == "xilinxt_2023_11"


def test_extract_multiple_blocks_and_ignore_inside_protected_envelopes(rsa_keys):
    text = _vendor_block(rsa_keys[0].public_key(), name="KEY-1") + _vendor_block(
        rsa_keys[1].public_key(), owner="Other", name="KEY-2"
    )
    keys = extract_public_key_blocks(text)
    assert [key.key_name for key in keys] == ["KEY-1", "KEY-2"]

    inside = (
        "`pragma protect begin_protected\n"
        + _vendor_block(rsa_keys[0].public_key())
        + "`pragma protect end_protected\n"
    )
    assert extract_public_key_blocks(inside) == ()


def test_same_fingerprint_requires_consistent_metadata(rsa_keys):
    text = _vendor_block(rsa_keys[0].public_key(), name="KEY-1") + _vendor_block(
        rsa_keys[0].public_key(), name="KEY-1"
    )
    assert len(extract_public_key_blocks(text)) == 1

    conflicting = _vendor_block(rsa_keys[0].public_key(), name="KEY-1") + _vendor_block(
        rsa_keys[0].public_key(), name="KEY-2"
    )
    with pytest.raises(KeySourceError, match="conflicting"):
        extract_public_key_blocks(conflicting)


def test_duplicate_and_masked_key_source_metadata_are_rejected(rsa_keys):
    encoded = base64.b64encode(_der(rsa_keys[0].public_key())).decode("ascii")
    payload = "`pragma protect key_public_key\n" + encoded + "\n"
    cases = [
        '`pragma protect key_keyowner="V"\n'
        '`pragma protect key_keyowner="W"\n'
        '`pragma protect key_keyname="K"\n'
        '`pragma protect key_method="rsa"\n' + payload,
        '`pragma protect key_keyowner="V"\n'
        '`pragma protect key_keyname="K"\n'
        '`pragma protect key_method="oaep"\n'
        '`pragma protect key_method="rsa"\n' + payload,
        '`pragma protect key_keyowner="V"\n'
        '`pragma protect key_keyname="K"\n'
        '`pragma protect key_method="rsa"\n'
        '`pragma protect encoding = (enctype = "base64")\n'
        '`pragma protect encoding = (enctype = "base64")\n' + payload,
    ]
    for source in cases:
        with pytest.raises(KeySourceError):
            extract_public_key_blocks(source)


@pytest.mark.parametrize(
    "source",
    [
        '`pragma protect key_keyname="K"\n'
        "`pragma protect key_public_key\n"
        "AAAA\n"
        "`pragma protect end_toolblock\n",
        '`pragma protect key_keyowner="V"\n'
        "`pragma protect key_public_key\n"
        "AAAA\n"
        "`pragma protect end_toolblock\n",
        '`pragma protect key_keyowner="V"\n`pragma protect key_keyname="K"\n'
        '`pragma protect key_method="oaep"\n'
        "`pragma protect key_public_key\n"
        "AAAA\n"
        "`pragma protect end_toolblock\n",
        '`pragma protect key_keyowner="V"\n`pragma protect key_keyname="K"\n'
        '`pragma protect key_method="rsa"\n'
        "`pragma protect key_public_key\n"
        "!!!!\n"
        "`pragma protect end_toolblock\n",
        '`pragma protect key_keyowner="V"\n`pragma protect key_keyname="K"\n'
        '`pragma protect key_method="rsa"\n`pragma protect key_public_key\n',
        '`pragma protect encoding = (enctype = "base64", bytes = 1)\n'
        '`pragma protect key_keyowner="V"\n`pragma protect key_keyname="K"\n'
        '`pragma protect key_method="rsa"\n`pragma protect key_public_key\nAAAA\n',
    ],
)
def test_malformed_public_key_blocks_are_rejected(source):
    with pytest.raises(KeySourceError):
        extract_public_key_blocks(source)


def test_raw_key_import_requires_identity_and_rejects_overrides_with_blocks(rsa_keys):
    public = rsa_keys[0].public_key()
    pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    raw = pem.decode("ascii")
    with pytest.raises(KeySourceError):
        resolve_imported_keys(raw, None, None)
    with pytest.raises(KeySourceError):
        resolve_imported_keys(raw, "Vendor", None)
    keys = resolve_imported_keys(raw, "Vendor", "KEY-1")
    assert len(keys) == 1
    assert keys[0].key_name == "KEY-1"
    assert keys[0].fingerprint == sha256(_der(public)).hexdigest()

    block = _vendor_block(public)
    with pytest.raises(KeySourceError):
        resolve_imported_keys(block, "Vendor", "KEY-1")
    with pytest.raises(KeySourceError):
        resolve_imported_keys("prose with no key\n", "Vendor", "KEY-1")


def test_read_local_source_limits_and_encoding(rsa_keys, tmp_path):
    path = tmp_path / "key.txt"
    path.write_bytes(b"key text\n")
    assert read_local_source(path) == "key text\n"

    for name, data in [
        ("empty.txt", b""),
        ("nul.txt", b"abc\x00def"),
        ("bad-utf8.txt", b"\xff\xfe"),
        ("oversize.txt", b"a" * (MAX_SOURCE_BYTES + 1)),
    ]:
        bad = tmp_path / name
        bad.write_bytes(data)
        with pytest.raises(KeySourceError):
            read_local_source(bad)
    with pytest.raises(KeySourceError):
        read_local_source(tmp_path)
    with pytest.raises(KeySourceError):
        read_local_source(tmp_path / "missing.txt")


class _FakeResponse:
    def __init__(self, body, final_url):
        self.body = body
        self.final_url = final_url
        self.closed = False
        self.requests = []

    def geturl(self):
        return self.final_url

    def read(self, limit=-1):
        self.requests.append(limit)
        if limit is None or limit < 0:
            return self.body
        return self.body[:limit]

    def close(self):
        self.closed = True


def test_download_https_accepts_https_and_returns_final_url():
    response = _FakeResponse(b"hello", "https://vendor.example/keys/public.pem")
    seen = []

    def opener(request, timeout):
        seen.append((request.full_url, timeout))
        return response

    data, final_url = download_https("https://vendor.example/start", opener=opener)
    assert data == b"hello"
    assert final_url == "https://vendor.example/keys/public.pem"
    assert seen == [("https://vendor.example/start", 20)]
    assert response.requests == [MAX_SOURCE_BYTES + 1]
    assert response.closed is True


@pytest.mark.parametrize(
    "url",
    ["http://vendor.example/key", "ftp://vendor.example/key", "https:///missing-host", "file:///tmp/key"],
)
def test_download_rejects_non_https_without_opening(url):
    called = []

    def opener(request, timeout):
        called.append(request)
        raise AssertionError("opener must not be called")

    with pytest.raises(KeySourceError):
        download_https(url, opener=opener)
    assert called == []


def test_download_rejects_insecure_redirect_oversize_and_bad_content():
    with pytest.raises(KeySourceError, match="HTTPS"):
        download_https(
            "https://vendor.example/key",
            opener=lambda request, timeout: _FakeResponse(b"ok", "http://vendor.example/key"),
        )
    with pytest.raises(KeySourceError):
        download_https(
            "https://vendor.example/key",
            opener=lambda request, timeout: _FakeResponse(
                b"a" * (MAX_SOURCE_BYTES + 1), "https://vendor.example/key"
            ),
        )
    for body in (b"", b"abc\x00def", b"\xff\xfe"):
        with pytest.raises(KeySourceError):
            download_https(
                "https://vendor.example/key",
                opener=lambda request, timeout, body=body: _FakeResponse(body, "https://vendor.example/key"),
            )
    with pytest.raises(KeySourceError):
        download_https(
            "https://vendor.example/key",
            opener=lambda request, timeout: (_ for _ in ()).throw(OSError("network down")),
        )


def test_default_redirect_handler_rejects_insecure_target_before_following():
    handler = _HttpsOnlyRedirectHandler()
    request = Request("https://vendor.example/start")
    headers = Message()
    headers["location"] = "http://vendor.example/key"
    with pytest.raises(KeySourceError, match="HTTPS"):
        handler.redirect_request(
            request,
            None,
            302,
            "Found",
            headers,
            "http://vendor.example/key",
        )
    redirected = handler.redirect_request(
        request,
        None,
        302,
        "Found",
        headers,
        "https://vendor.example/key",
    )
    assert redirected.full_url == "https://vendor.example/key"


def test_read_source_selects_url_or_local_and_returns_provenance(rsa_keys, tmp_path):
    path = tmp_path / "key.txt"
    path.write_bytes(b"local key\n")
    text, kind, source = read_source(str(path))
    assert (text, kind, source) == ("local key\n", "file", str(path.resolve()))

    class Response(_FakeResponse):
        pass

    response = Response(b"remote key\n", "https://vendor.example/key.pem")
    text, kind, source = read_source("https://vendor.example/key", opener=lambda request, timeout: response)
    assert (text, kind, source) == ("remote key\n", "url", "https://vendor.example/key.pem")
    with pytest.raises(KeySourceError):
        read_source("http://vendor.example/key")


def test_fingerprint_pin_validation(rsa_keys):
    keys = resolve_imported_keys(
        _vendor_block(rsa_keys[0].public_key()).split("`pragma protect end_toolblock")[0],
        None,
        None,
    )
    pin = sha256(_der(rsa_keys[0].public_key())).hexdigest()
    validate_fingerprint_pin(keys, pin.upper())

    with pytest.raises(KeySourceError):
        validate_fingerprint_pin(keys, "0" * 64)
    with pytest.raises(KeySourceError):
        validate_fingerprint_pin(keys, "not-a-fingerprint")
    two_keys = resolve_imported_keys(
        _vendor_block(rsa_keys[0].public_key(), name="K1")
        + _vendor_block(rsa_keys[1].public_key(), owner="Other", name="K2"),
        None,
        None,
    )
    with pytest.raises(KeySourceError):
        validate_fingerprint_pin(two_keys, pin)
