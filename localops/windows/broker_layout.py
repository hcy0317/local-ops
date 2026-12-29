"""Canonical paths and stable archive traversal shared by both broker endpoints."""

import os
import stat
from pathlib import Path


def _program_data_dir() -> Path:
    root = os.environ.get("ProgramData") or r"C:\ProgramData"
    return Path(root) / "LocalOps"


def public_config_path(root: Path | None = None) -> Path:
    return (root or _program_data_dir()) / "elevation-broker.json"


def install_incomplete_path(root: Path | None = None) -> Path:
    return (root or _program_data_dir()) / "elevation-install-incomplete.json"


def _bundle_sort_key(name: str) -> tuple[str, str]:
    return name.casefold(), name


def _bundle_metadata(path: Path, *, directory: bool) -> os.stat_result:
    metadata = path.stat(follow_symlinks=False)
    attributes = int(getattr(metadata, "st_file_attributes", 0))
    expected = stat.S_ISDIR(metadata.st_mode) if directory else stat.S_ISREG(
        metadata.st_mode
    )
    if (not expected or path.is_symlink()
            or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError("broker bundle contains a reparse or invalid entry")
    return metadata


def _bundle_entries(root: Path):
    _bundle_metadata(root, directory=True)

    def visit(directory: Path):
        _bundle_metadata(directory, directory=True)
        with os.scandir(directory) as iterator:
            entries = sorted(list(iterator), key=lambda item: _bundle_sort_key(
                item.name
            ))
        folded = [entry.name.casefold() for entry in entries]
        if len(folded) != len(set(folded)):
            raise OSError("broker bundle contains case-folding name collisions")
        for entry in entries:
            candidate = directory / entry.name
            metadata = candidate.stat(follow_symlinks=False)
            attributes = int(getattr(metadata, "st_file_attributes", 0))
            if (entry.is_symlink()
                    or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise OSError("broker bundle contains a reparse point")
            if stat.S_ISDIR(metadata.st_mode):
                yield "D", candidate, metadata
                yield from visit(candidate)
            elif stat.S_ISREG(metadata.st_mode):
                yield "F", candidate, metadata
            else:
                raise OSError("broker bundle contains an invalid entry")

    yield from visit(root)


def _metadata_identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return (
        int(metadata.st_dev), int(metadata.st_ino), int(metadata.st_size),
        int(metadata.st_mtime_ns),
    )
