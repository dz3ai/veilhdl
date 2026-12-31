from __future__ import annotations

import os
import tempfile
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path


def write_files_atomic(files: Mapping[Path, tuple[bytes, int]], force: bool) -> None:
    items = [(Path(destination), data, mode) for destination, (data, mode) in files.items()]
    if not items:
        return

    normalized = [Path(os.path.abspath(destination)) for destination, _, _ in items]
    keys = [os.path.normcase(str(path)) for path in normalized]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate output paths are not allowed")

    for destination, data, mode in items:
        if not isinstance(data, bytes):
            raise TypeError("output data must be bytes")
        if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o777:
            raise ValueError("output mode must be an integer between 0 and 0o777")
        if not destination.parent.is_dir():
            raise FileNotFoundError(f"output directory does not exist: {destination.parent}")
        if destination.exists() and not force:
            raise FileExistsError(f"output already exists: {destination}; use --force to overwrite")

    saved: dict[Path, bytes] = {}
    for destination, _, _ in items:
        if destination.exists():
            saved[destination] = destination.read_bytes()

    temporary_paths: dict[Path, Path] = {}
    replaced: list[Path] = []
    try:
        for destination, data, mode in items:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{destination.name}.",
                suffix=".tmp",
                dir=destination.parent,
            )
            temporary_path = Path(temporary_name)
            temporary_paths[destination] = temporary_path
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary_path, mode)

        for destination, _, _ in items:
            temporary_path = temporary_paths[destination]
            os.replace(temporary_path, destination)
            replaced.append(destination)
    except Exception:
        for temporary_path in temporary_paths.values():
            with suppress(OSError):
                temporary_path.unlink()
        for destination in reversed(replaced):
            prior = saved.get(destination)
            try:
                if prior is None:
                    destination.unlink(missing_ok=True)
                else:
                    with open(destination, "wb") as handle:
                        handle.write(prior)
            except OSError:
                pass
        raise
