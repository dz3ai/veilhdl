import pytest

from ieee1735 import Language
from ieee1735.errors import MalformedEnvelopeError
from ieee1735.markers import load_regions


def test_partial_markers_and_vhdl_alias():
    source = "module m;\n`pragma protect begin\nwire x;\n`pragma protect end\nendmodule\n"
    regions = load_regions(source)

    assert len(regions) == 1
    assert source[regions[0].start : regions[0].end].startswith("`pragma protect begin")
    assert regions[0].content == "wire x;\n"
    assert source[regions[0].start : regions[0].end].endswith("`pragma protect end\n")

    vhdl = "library ieee;\n`protect begin\nsecret;\n`protect end\n"
    assert load_regions(vhdl)[0].content == "secret;\n"


def test_markers_preserve_windows_offsets_and_allow_trailing_space():
    source = "a\r\n  `pragma protect begin  \r\nsecret;\r\n`pragma protect end\t\r\nb\r\n"
    region = load_regions(source)[0]
    assert region.content == "secret;\r\n"
    assert source[region.start : region.end] == (
        "  `pragma protect begin  \r\nsecret;\r\n`pragma protect end\t\r\n"
    )


def test_marker_like_lines_that_are_not_markers_are_ignored():
    source = "`pragma protect begin // not a marker\nwire x;\n`pragma protect version = 1\n"
    assert load_regions(source) == ()


@pytest.mark.parametrize(
    "source",
    [
        "`pragma protect begin\nwire x;\n",
        "`pragma protect end\n",
        "`pragma protect begin\n`pragma protect begin\n`pragma protect end\n",
        "`pragma protect begin\n`pragma protect end\n",
        "`protect begin\nwire x;\n`pragma protect end\n",
    ],
)
def test_bad_markers(source):
    with pytest.raises(MalformedEnvelopeError):
        load_regions(source)


def test_suffix_language_mapping():
    for suffix, language in [
        (".v", Language.VERILOG),
        (".SV", Language.VERILOG),
        (".vh", Language.VERILOG),
        (".svh", Language.VERILOG),
        (".vhd", Language.VHDL),
        (".VHDL", Language.VHDL),
        (".vhdp", Language.VHDL),
        (".txt", None),
        ("", None),
    ]:
        assert Language.from_suffix(suffix) is language
