import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ieee1735 import (
    DecryptionError,
    Language,
    MalformedEnvelopeError,
    PolicyError,
    Recipient,
    UnsupportedFeatureError,
    inspect_protected,
    protect,
    unprotect,
)


def _recipient(rsa_keys, index=0, owner="Vendor", name="KEY-1"):
    return Recipient(owner, name, rsa_keys[index].public_key())


def test_protect_and_unprotect_partial_verilog(rsa_keys):
    recipient = _recipient(rsa_keys)
    source = "module top;\n`pragma protect begin\nwire hidden;\n`pragma protect end\nendmodule\n"
    protected = protect(source, [recipient], language=Language.VERILOG)

    assert "module top;" in protected
    assert "endmodule" in protected
    assert "wire hidden" not in protected
    assert protect(source, [recipient], language=Language.VERILOG) != protected
    assert unprotect(protected, [rsa_keys[0]]) == "module top;\nwire hidden;\nendmodule\n"


def test_whole_file_roundtrip_with_and_without_trailing_newline(rsa_keys):
    recipient = _recipient(rsa_keys)
    for source in (
        "module top;\nwire hidden;\nendmodule\n",
        "module top;\nwire hidden;\nendmodule",
        "",
    ):
        if not source:
            with pytest.raises(PolicyError):
                protect(source, [recipient], language=Language.VERILOG)
            continue
        protected = protect(source, [recipient], language=Language.VERILOG)
        assert protected.startswith("`pragma protect begin_protected\n")
        assert "wire hidden" not in protected
        assert unprotect(protected, [rsa_keys[0]]) == source


def test_vhdl_partial_markers_and_multiple_regions(rsa_keys):
    recipient = _recipient(rsa_keys)
    vhdl = "library ieee;\n`protect begin\nsignal x : bit;\n`protect end\n"
    protected = protect(vhdl, [recipient], language=Language.VHDL)
    assert "`protect begin_protected" in protected
    assert "`protect key_block" in protected
    assert unprotect(protected, [rsa_keys[0]]) == "library ieee;\nsignal x : bit;\n"

    multi = (
        "a\n`pragma protect begin\nx\n`pragma protect end\nb\n"
        "`pragma protect begin\ny\n`pragma protect end\nc\n"
    )
    protected_multi = protect(multi, [recipient], language=Language.VERILOG)
    assert protected_multi.count("begin_protected") == 2
    assert unprotect(protected_multi, [rsa_keys[0]]) == "a\nx\nb\ny\nc\n"


def test_line_endings_non_ascii_and_string_language(rsa_keys):
    recipient = _recipient(rsa_keys)
    crlf = "module top;\r\n`pragma protect begin\r\n// 秘密\r\n`pragma protect end\r\nendmodule\r\n"
    protected = protect(crlf, [recipient], language="verilog")
    assert "module top;\r\n" in protected
    assert "endmodule\r\n" in protected
    assert unprotect(protected, [rsa_keys[0]]) == "module top;\r\n// 秘密\r\nendmodule\r\n"


@pytest.mark.parametrize("method", ["aes128-cbc", "aes192-cbc", "aes256-cbc"])
def test_all_data_methods_scope_through_api(rsa_keys, method):
    recipient = _recipient(rsa_keys)
    protected = protect("secret;\n", [recipient], language=Language.VERILOG, data_method=method)
    assert f'data_method = "{method}"' in protected
    assert unprotect(protected, [rsa_keys[0]]) == "secret;\n"


def test_inspect_metadata_has_no_plaintext_or_key_material(rsa_keys):
    recipient = _recipient(rsa_keys)
    protected = protect("wire hidden;\n", [recipient], language=Language.VERILOG)
    infos = inspect_protected(protected)
    assert isinstance(infos, tuple)
    assert len(infos) == 1
    info = infos[0]
    assert info.version == 1
    assert info.encrypt_agent == "ieee1735"
    assert info.key_blocks[0].key_owner == "Vendor"
    assert info.key_blocks[0].key_name == "KEY-1"
    assert info.key_blocks[0].payload_bytes == 256
    assert info.data_bytes % 16 == 0
    assert "wire hidden" not in repr(info)
    assert inspect_protected("module plain; endmodule\n") == ()


def test_already_protected_and_invalid_plaintext_markers_are_rejected(rsa_keys):
    recipient = _recipient(rsa_keys)
    protected = protect("secret;\n", [recipient], language=Language.VERILOG)
    with pytest.raises(PolicyError):
        protect(protected, [recipient], language=Language.VERILOG)

    for source in (
        "`pragma protect begin\nwire x;\n",
        "`pragma protect end\n",
        "`pragma protect begin\n`pragma protect begin\nx\n`pragma protect end\n",
        "`pragma protect begin\n`pragma protect end\n",
    ):
        with pytest.raises(MalformedEnvelopeError):
            protect(source, [recipient], language=Language.VERILOG)

    with pytest.raises(MalformedEnvelopeError):
        protect("`pragma protect begin_protected\n", [recipient], language=Language.VERILOG)


def test_bom_prefixed_envelope_is_recognized_and_not_encrypted_again(rsa_keys):
    recipient = _recipient(rsa_keys)
    protected = protect("secret;\n", [recipient], language=Language.VERILOG)
    bommed = "\ufeff" + protected

    infos = inspect_protected(bommed)
    assert len(infos) == 1 and infos[0].version == 1
    assert unprotect(bommed, [rsa_keys[0]]) == "secret;\n"
    with pytest.raises(PolicyError):
        protect(bommed, [recipient], language=Language.VERILOG)


def test_bom_with_partial_markers_preserves_outer_bom_and_strips_marker_line_bom(rsa_keys):
    recipient = _recipient(rsa_keys)
    outer_without_bom = "module top;\n`pragma protect begin\nwire hidden;\n`pragma protect end\nendmodule\n"
    with_outer_bom = "\ufeff" + outer_without_bom
    protected = protect(with_outer_bom, [recipient], language=Language.VERILOG)
    assert protected.startswith("\ufeffmodule top;\n")
    assert unprotect(protected, [rsa_keys[0]]) == ("\ufeffmodule top;\nwire hidden;\nendmodule\n")

    with_marker_bom = "\ufeff`pragma protect begin\nsecret;\n`pragma protect end\n"
    protected = protect(with_marker_bom, [recipient], language=Language.VERILOG)
    assert protected.startswith("`pragma protect begin_protected")
    assert unprotect(protected, [rsa_keys[0]]) == "secret;\n"


def test_recipient_and_option_validation(rsa_keys):
    recipient = _recipient(rsa_keys)
    with pytest.raises(PolicyError):
        protect("secret;\n", [], language=Language.VERILOG)
    with pytest.raises(PolicyError):
        protect("secret;\n", [recipient, recipient], language=Language.VERILOG)
    with pytest.raises(PolicyError):
        protect("secret;\n", [recipient], language="vhdlx")
    with pytest.raises(PolicyError):
        protect("secret;\n", [object()], language=Language.VERILOG)
    with pytest.raises(UnsupportedFeatureError):
        protect("secret;\n", [recipient], language=Language.VERILOG, data_method="des-cbc")
    for width in (8, 15, 4097):
        with pytest.raises(ValueError):
            protect("secret;\n", [recipient], language=Language.VERILOG, line_length=width)


def test_decryption_failures_and_private_key_validation(rsa_keys):
    recipient = _recipient(rsa_keys)
    protected = protect("secret;\n", [recipient], language=Language.VERILOG)
    with pytest.raises(DecryptionError):
        unprotect(protected, [rsa_keys[1]])
    with pytest.raises(DecryptionError):
        unprotect("module plain; endmodule\n", [rsa_keys[0]])
    with pytest.raises(PolicyError):
        unprotect(protected, [])
    with pytest.raises(PolicyError):
        unprotect(protected, [object()])


def test_all_envelopes_must_decrypt_before_output_is_built(rsa_keys):
    first = protect("first;\n", [_recipient(rsa_keys, 0)], language=Language.VERILOG)
    second = protect("second;\n", [_recipient(rsa_keys, 1, name="KEY-2")], language=Language.VERILOG)
    mixed = f"{first}{second}"
    assert unprotect(mixed, [rsa_keys[0], rsa_keys[1]]) == "first;\nsecond;\n"
    with pytest.raises(DecryptionError):
        unprotect(mixed, [rsa_keys[0]])


def test_multiple_candidate_keys_select_same_plaintext(rsa_keys):
    recipients = [
        _recipient(rsa_keys, 0, name="KEY-1"),
        _recipient(rsa_keys, 1, name="KEY-2"),
    ]
    protected = protect("secret;\n", recipients, language=Language.VERILOG)
    assert unprotect(protected, [rsa_keys[2], rsa_keys[1], rsa_keys[0]]) == "secret;\n"


def test_legacy_rsa_is_denied_by_default_and_warned_when_allowed():
    legacy = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    recipient = Recipient("Legacy", "OLD-1", legacy.public_key())
    with pytest.raises(PolicyError):
        protect("secret;\n", [recipient], language=Language.VERILOG)
    with pytest.warns(UserWarning, match="legacy RSA"):
        protected = protect(
            "secret;\n",
            [recipient],
            language=Language.VERILOG,
            allow_legacy_rsa=True,
        )
    with pytest.warns(UserWarning, match="legacy RSA"):
        assert unprotect(protected, [legacy]) == "secret;\n"
