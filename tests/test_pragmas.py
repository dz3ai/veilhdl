import pytest

from ieee1735.pragmas import PragmaSyntaxError, iter_lines, parse_protect_line


def test_line_offsets_and_pragma_forms():
    text = (
        "module m;\r\n"
        '`pragma protect version = 1, data_method = "aes128-cbc"\r\n'
        "`protect begin\n"
    )
    lines = iter_lines(text)

    assert [line.content for line in lines] == [
        "module m;",
        '`pragma protect version = 1, data_method = "aes128-cbc"',
        "`protect begin",
    ]
    assert text[lines[0].start : lines[0].end] == "module m;\r\n"
    assert lines[1].start == len("module m;\r\n")
    directive = parse_protect_line(lines[1].content)
    assert directive.kind is None
    assert directive.values == {"version": 1, "data_method": "aes128-cbc"}
    assert parse_protect_line(lines[2].content).kind == "begin"
    assert parse_protect_line("// no pragma") is None
    assert parse_protect_line("  `PRAGMA   PROTECT key_block encoding = (enctype = \"base64\")").kind == (
        "key_block"
    )
    assert parse_protect_line("`protectX version = 1") is None


def test_pragma_encoding_tuple_and_quoted_escapes():
    directive = parse_protect_line(
        '`pragma protect key_block encoding = (enctype = "base64", line_length = 76, bytes = 256)'
    )
    assert directive.kind == "key_block"
    assert directive.values["encoding"] == {
        "enctype": "base64",
        "line_length": 76,
        "bytes": 256,
    }
    escaped = parse_protect_line('`pragma protect key_keyowner = "A \\\\ B \\"C\\""')
    assert escaped.values["key_keyowner"] == 'A \\ B "C"'


@pytest.mark.parametrize(
    "line",
    [
        "`pragma protect",
        "`pragma protect version = ",
        '`pragma protect encoding = (enctype = "base64"',
        "`pragma protect key_block, ",
        "`pragma protect version = 1, version = 2",
        "`pragma protect version = 1,",
        "`pragma protect key_keyowner = \"bad\\n\"",
        '`pragma protect encoding = (enctype = "base64",)',
        "`pragma protect version = -1",
        "`pragma protect begin_protected author = \"x\"",
    ],
)
def test_bad_pragma_syntax(line):
    with pytest.raises(PragmaSyntaxError):
        parse_protect_line(line)
