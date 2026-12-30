import os

import pytest

from ieee1735 import fileio
from ieee1735.fileio import write_files_atomic


def test_refuses_overwrite_before_writing_anything(tmp_path):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_bytes(b"old")
    with pytest.raises(FileExistsError):
        write_files_atomic(
            {
                first: (b"new", 0o644),
                second: (b"new", 0o644),
            },
            force=False,
        )
    assert first.read_bytes() == b"old"
    assert not second.exists()


def test_rolls_back_when_second_replace_fails(tmp_path, monkeypatch):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_bytes(b"old-first")
    second.write_bytes(b"old-second")
    real_replace = os.replace

    def flaky_replace(source, destination):
        if destination == str(second) or destination == second:
            raise OSError("simulated replace failure")
        return real_replace(source, destination)

    monkeypatch.setattr(fileio.os, "replace", flaky_replace)
    with pytest.raises(OSError):
        write_files_atomic(
            {
                first: (b"new-first", 0o644),
                second: (b"new-second", 0o644),
            },
            force=True,
        )

    assert first.read_bytes() == b"old-first"
    assert second.read_bytes() == b"old-second"
    assert not list(tmp_path.glob("*.tmp"))


def test_new_destination_is_removed_on_rollback(tmp_path, monkeypatch):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    real_replace = os.replace

    def flaky_replace(source, destination):
        if PathLike(destination).name == "second.txt":
            raise OSError("simulated replace failure")
        return real_replace(source, destination)

    monkeypatch.setattr(fileio.os, "replace", flaky_replace)
    with pytest.raises(OSError):
        write_files_atomic(
            {
                first: (b"new-first", 0o644),
                second: (b"new-second", 0o644),
            },
            force=False,
        )
    assert not first.exists()
    assert not second.exists()
    assert not list(tmp_path.glob("*.tmp"))


class PathLike:
    def __init__(self, value):
        self.value = value

    @property
    def name(self):
        return os.path.basename(os.fspath(self.value))


def test_missing_parent_directory_fails_without_creating_files(tmp_path):
    target = tmp_path / "missing" / "out.txt"
    with pytest.raises(OSError):
        write_files_atomic({target: (b"data", 0o644)}, force=False)
    assert not target.parent.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits are not meaningful on Windows")
def test_applies_requested_permissions(tmp_path):
    target = tmp_path / "secret.pem"
    write_files_atomic({target: (b"data", 0o600)}, force=False)
    assert target.stat().st_mode & 0o777 == 0o600
