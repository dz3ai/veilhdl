import pytest
from cryptography.hazmat.primitives.asymmetric import rsa


@pytest.fixture(scope="session")
def rsa_keys():
    return [
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for _ in range(3)
    ]
