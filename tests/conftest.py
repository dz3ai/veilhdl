import re
import shutil
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

_WORK_ROOT = Path.cwd() / ".test-work"


@pytest.fixture(scope="session")
def rsa_keys():
    return [
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for _ in range(3)
    ]


@pytest.fixture
def tmp_path(request):
    """Create a workspace-local temp directory without pytest's mode-0700 mkdir."""
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", request.node.nodeid)[-80:]
    path = _WORK_ROOT / f"{safe_name}-{uuid.uuid4().hex[:8]}"
    path.mkdir(parents=True, exist_ok=False)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
