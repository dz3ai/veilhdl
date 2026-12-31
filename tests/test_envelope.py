import base64
import re

import pytest

from ieee1735 import Language, Recipient
from ieee1735.envelope import (
    decrypt_envelope,
    describe_envelope,
    encrypt_envelope,
    parse_document,
)
from ieee1735.errors import DecryptionError, MalformedEnvelopeError, PolicyError, UnsupportedFeatureError


def _recipients(rsa_keys):
    return (
        Recipient("Vendor A", "A-RSA-1", rsa_keys[0].public_key()),
        Recipient("Vendor B", "B-RSA-1", rsa_keys[1].public_key()),
    )


def _encrypted(rsa_keys, *, language=Language.VERILOG, data_method="aes128-cbc", line_length=76):
    return encrypt_envelope(
        "module secret; endmodule\n",
        _recipients(rsa_keys)[:1],
        language=language,
        data_method=data_method,
        line_length=line_length,
    )


def test_envelope_roundtrip_with_multiple_recipients(rsa_keys):
    text = encrypt_envelope(
        "module secret; endmodule\n",
        _recipients(rsa_keys),
        language=Language.VERILOG,
        data_method="aes128-cbc",
        line_length=64,
    )
    assert text.startswith("`pragma protect begin_protected\n")
    assert text.endswith("`pragma protect end_protected\n")
    assert text.count("`pragma protect key_block\n") == 2
    assert text.count("`pragma protect data_block\n") == 1
    assert "module secret" not in text
    key_b64 = re.search(r"`pragma protect key_block\n(.*?)\n`pragma protect encoding", text, re.S)
    assert key_b64 is not None
    assert all(0 < len(line) <= 64 for line in key_b64.group(1).splitlines())

    envelopes = parse_document(text)
    assert len(envelopes) == 1
    envelope = envelopes[0]
    assert envelope.version == 1
    assert envelope.data_method == "aes128-cbc"
    assert len(envelope.key_blocks) == 2
    assert envelope.encrypt_agent == "ieee1735"

    info = describe_envelope(envelope, 0)
    assert info.index == 0
    assert info.start_line == 1
    assert info.end_line == len(text.splitlines())
    assert [block.key_name for block in info.key_blocks] == ["A-RSA-1", "B-RSA-1"]
    assert all(block.key_method == "rsa" for block in info.key_blocks)
    assert info.data_bytes == len(envelope.data)

    assert decrypt_envelope(envelope, [rsa_keys[1]]) == "module secret; endmodule\n"
    assert decrypt_envelope(envelope, [rsa_keys[2], rsa_keys[1]]) == "module secret; endmodule\n"


@pytest.mark.parametrize("method", ["aes128-cbc", "aes192-cbc", "aes256-cbc"])
def test_all_supported_data_methods_roundtrip(rsa_keys, method):
    text = _encrypted(rsa_keys, data_method=method, line_length=76)
    assert f'data_method = "{method}"' in text
    assert decrypt_envelope(parse_document(text)[0], [rsa_keys[0]]) == "module secret; endmodule\n"


def test_tolerant_vhdl_parsing_combined_directives_and_case(rsa_keys):
    canonical = _encrypted(rsa_keys, language=Language.VHDL, data_method="aes192-cbc")
    canonical = canonical.replace("version = 1", "version=1")
    canonical = canonical.replace(
        '`protect key_keyowner = "Vendor A"\n`protect key_keyname = "A-RSA-1"\n`protect key_method = "rsa"\n',
        '`protect key_keyowner="Vendor A", key_keyname="A-RSA-1", key_method="rsa"\n',
    )
    canonical = canonical.replace(
        'encoding = (enctype = "base64", line_length = 76, bytes =',
        'encoding = (enctype="BASE64", line_length=76, bytes=',
    )
    canonical = canonical.replace("aes192-cbc", "AES192-CBC")
    envelope = parse_document(canonical)[0]
    assert envelope.data_method == "aes192-cbc"
    assert decrypt_envelope(envelope, [rsa_keys[0]]) == "module secret; endmodule\n"


def test_metadata_escaping_and_safe_descriptive_directives(rsa_keys):
    recipient = Recipient("A\\B", "K\\1", rsa_keys[0].public_key())
    text = encrypt_envelope(
        "secret;\n",
        (recipient,),
        language=Language.VERILOG,
        data_method="aes128-cbc",
        line_length=76,
    )
    text = text.replace(
        '`pragma protect encrypt_agent = "ieee1735"\n',
        '`pragma protect encrypt_agent = "ieee1735"\n'
        '`pragma protect author = "someone"\n'
        '`pragma protect author_info = "docs"\n'
        '`pragma protect comment = "note"\n'
        '`pragma protect encrypt_agent_info = "metadata"\n',
    )
    envelope = parse_document(text)[0]
    assert envelope.key_blocks[0].key_owner == "A\\B"
    assert envelope.key_blocks[0].key_name == "K\\1"
    assert envelope.encrypt_agent == "ieee1735"
    assert decrypt_envelope(envelope, [rsa_keys[0]]) == "secret;\n"


@pytest.mark.parametrize(
    ("mutate", "error"),
    [
        (lambda text: text.replace("version = 1", "version = 2"), UnsupportedFeatureError),
        (lambda text: text.replace("aes128-cbc", "des-cbc"), UnsupportedFeatureError),
        (lambda text: text.replace('key_method = "rsa"', 'key_method = "oaep"'), UnsupportedFeatureError),
        (
            lambda text: text.replace(
                'key_method = "rsa"\n',
                'key_method = "rsa"\n`pragma protect license_expiration = 1\n',
            ),
            UnsupportedFeatureError,
        ),
        (
            lambda text: text.replace(
                'key_method = "rsa"\n',
                'key_method = "rsa"\n`pragma protect begin_commonblock\n',
            ),
            UnsupportedFeatureError,
        ),
        (
            lambda text: text.replace(
                'key_method = "rsa"\n',
                'key_method = "rsa"\n`pragma protect key_public_key\n',
            ),
            UnsupportedFeatureError,
        ),
        (lambda text: text.replace('enctype = "base64"', 'enctype = "uuencode"', 1), UnsupportedFeatureError),
        (lambda text: text.replace("version = 1", 'author = "a", author = "b"'), MalformedEnvelopeError),
        (
            lambda text: re.sub(r"bytes = (\d+)", lambda m: f"bytes = {int(m.group(1)) + 1}", text, count=1),
            MalformedEnvelopeError,
        ),
        (lambda text: text.replace("data_block\n", "data_block\n!!!!\n"), MalformedEnvelopeError),
        (
            lambda text: re.sub(
                r"(`pragma protect data_block\n).*?(`pragma protect end_protected)",
                r"\1\2",
                text,
                flags=re.S,
            ),
            MalformedEnvelopeError,
        ),
        (lambda text: text.replace("`pragma protect end_protected\n", ""), MalformedEnvelopeError),
        (
            lambda text: text.replace(
                "bytes = 256)",
                "bytes = 256, extra = 1)",
                1,
            ),
            MalformedEnvelopeError,
        ),
        (
            lambda text: text.replace(
                "`pragma protect begin_protected\n",
                "`pragma protect begin_protected\n`pragma protect begin_protected\n",
            ),
            MalformedEnvelopeError,
        ),
        (
            lambda text: text.replace(
                "`pragma protect end_protected\n", "not base64\n`pragma protect end_protected\n"
            ),
            MalformedEnvelopeError,
        ),
    ],
)
def test_reject_unsupported_and_malformed_envelopes(rsa_keys, mutate, error):
    text = _encrypted(rsa_keys)
    with pytest.raises(error):
        parse_document(mutate(text))


def test_duplicate_and_masked_semantic_properties_are_rejected(rsa_keys):
    text = _encrypted(rsa_keys)
    prefix = "`pragma protect "
    version_line = prefix + "version = 1\n"
    method_line = prefix + 'data_method = "aes128-cbc"\n'
    key_owner_line = prefix + 'key_keyowner = "Vendor A"\n'
    key_name_line = prefix + 'key_keyname = "A-RSA-1"\n'
    key_method_line = prefix + 'key_method = "rsa"\n'
    encoding_line = next(line for line in text.splitlines() if "encoding = (enctype" in line) + "\n"

    duplicate_cases = [
        (version_line, version_line + version_line),
        (method_line, method_line + method_line),
        (key_owner_line, key_owner_line + key_owner_line),
        (key_name_line, key_name_line + key_name_line),
        (key_method_line, key_method_line + key_method_line),
        (encoding_line, encoding_line + encoding_line),
    ]
    for original, replacement in duplicate_cases:
        with pytest.raises(MalformedEnvelopeError):
            parse_document(text.replace(original, replacement, 1))

    masked_cases = [
        (version_line, prefix + "version = 2\n" + version_line),
        (method_line, prefix + 'data_method = "des-cbc"\n' + method_line),
        (key_method_line, prefix + 'key_method = "oaep"\n' + key_method_line),
    ]
    for original, replacement in masked_cases:
        with pytest.raises(UnsupportedFeatureError):
            parse_document(text.replace(original, replacement, 1))


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ('encrypt_agent = "ieee1735"', 'encrypt_agent = "bad\u009b"'),
        ('key_keyowner = "Vendor A"', 'key_keyowner = "Vendor\u009bA"'),
        ('key_keyname = "A-RSA-1"', 'key_keyname = "A\u200bRSA-1"'),
    ],
)
def test_untrusted_metadata_with_unsafe_unicode_is_rejected(rsa_keys, original, replacement):
    text = _encrypted(rsa_keys)
    with pytest.raises(MalformedEnvelopeError):
        parse_document(text.replace(original, replacement, 1))


def test_decryption_failures_are_typed_and_do_not_reveal_plaintext(rsa_keys):
    envelope = parse_document(_encrypted(rsa_keys))[0]
    with pytest.raises(DecryptionError) as wrong_key:
        decrypt_envelope(envelope, [rsa_keys[2]])
    assert "Vendor A" in str(wrong_key.value)
    assert "module secret" not in str(wrong_key.value)

    tampered_data = bytearray(envelope.data)
    tampered_data[-17] ^= 1
    tampered = type(envelope)(
        start=envelope.start,
        end=envelope.end,
        start_line=envelope.start_line,
        end_line=envelope.end_line,
        version=envelope.version,
        data_method=envelope.data_method,
        encrypt_agent=envelope.encrypt_agent,
        key_blocks=envelope.key_blocks,
        data=bytes(tampered_data),
    )
    with pytest.raises(DecryptionError):
        decrypt_envelope(tampered, [rsa_keys[0]])


def test_encrypt_rejects_empty_recipients_duplicates_and_bad_line_length(rsa_keys):
    recipient = Recipient("V", "K", rsa_keys[0].public_key())
    with pytest.raises(PolicyError):
        encrypt_envelope("x;\n", (), language=Language.VERILOG, data_method="aes128-cbc", line_length=76)
    with pytest.raises(PolicyError):
        encrypt_envelope(
            "x;\n",
            (recipient, recipient),
            language=Language.VERILOG,
            data_method="aes128-cbc",
            line_length=76,
        )
    with pytest.raises(ValueError):
        encrypt_envelope(
            "x;\n", (recipient,), language=Language.VERILOG, data_method="aes128-cbc", line_length=8
        )


def test_parse_multiple_envelopes_and_keep_outside_text(rsa_keys):
    first = _encrypted(rsa_keys)
    second = _encrypted(rsa_keys, language=Language.VHDL)
    document = f"outside\n{first}middle\n{second}tail\n"
    envelopes = parse_document(document)
    assert len(envelopes) == 2
    assert document[envelopes[0].start : envelopes[0].end] == first
    assert document[envelopes[1].start : envelopes[1].end] == second
    assert [describe_envelope(envelope, index).index for index, envelope in enumerate(envelopes)] == [0, 1]


def test_key_block_payload_matches_base64_byte_count(rsa_keys):
    text = _encrypted(rsa_keys)
    key_match = re.search(r"key_block\n(.*?)\n`pragma protect encoding", text, re.S)
    assert key_match is not None
    payload = base64.b64decode("".join(key_match.group(1).split()), validate=True)
    assert len(payload) == 256
