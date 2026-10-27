"""OS locks prove whether a unique server owner has exited.

Lock files are intentionally retained: unlinking an actively used lock path
would let a second process lock a different inode under the same name.
"""
from __future__ import annotations

import os
import re
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .util import ensure_private_dir


def _lock(fd: int) -> bool:
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


class ProcessOwner:
    def __init__(self, directory: Path):
        ensure_private_dir(str(directory))
        self.owner_id = uuid.uuid4().hex
        self.path = directory / f"{self.owner_id}.lock"
        self._fd: int | None = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(self._fd, b"1")
        if not _lock(self._fd):
            self.close()
            raise RuntimeError("Could not acquire server ownership lock")

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None


@contextmanager
def claim_abandoned(directory: Path, owner_id: str) -> Iterator[bool]:
    """Missing, malformed, or still-locked ownership is never proof of death."""
    if not re.fullmatch(r"[a-f0-9]{32}", owner_id):
        yield False
        return
    try:
        fd = os.open(directory / f"{owner_id}.lock", os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        yield False
        return
    try:
        yield _lock(fd)
    finally:
        os.close(fd)
