import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ieee1735 import Language, Recipient, __version__
from ieee1735.errors import PolicyError
from ieee1735.models import validate_key_identity


def test_language_values_and_version():
    assert Language.VERILOG.value == "verilog"
    assert Language.VHDL.value == "vhdl"
    assert __version__ == "0.1.0"


def test_recipient_validates_identity_and_key_type():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    recipient = Recipient("Vendor", "VENDOR-RSA-1", key)
    assert recipient.key_name == "VENDOR-RSA-1"
    with pytest.raises(PolicyError):
        Recipient("", "name", key)
    with pytest.raises(PolicyError):
        Recipient("Vendor", 'bad"name', key)
    with pytest.raises(PolicyError):
        Recipient("Vendor", "name", object())
    assert validate_key_identity(" Cadence ", " KEY ") == (" Cadence ", " KEY ")
