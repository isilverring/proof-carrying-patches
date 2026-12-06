"""Bounded staging and source extraction for the Linux consumer verifier."""

from __future__ import annotations

import gzip
import os
import re
import stat
import tarfile
import tempfile
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from .state_binding import relative_path

MAX_ENTRIES = 100_000
MAX_BYTES = 1 << 30
MAX_PATCH_BYTES = 32 << 20
MAX_TRACE_BYTES = 32 << 20
MAX_JSON_BYTES = 16 << 20
MAX_RECIPE_BYTES = 2 << 20
_MAX_HEADERS = 128 << 20
_MAX_EXTENDED_HEADER = 64 << 10
_CHUNK_SIZE = 1 << 20


@dataclass
class _Budget:
    entries: int = 0
    size: int = 0

    def add(self, size: int) -> None:
        self.entries += 1
        self.size += size
        if self.entries > MAX_ENTRIES or self.size > MAX_BYTES or size < 0:
            raise ValueError("Source or package exceeds its entry or byte limit.")


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _expect_unchanged(before: os.stat_result, after: os.stat_result) -> None:
    if _identity(before) != _identity(after):
        raise ValueError("An intake entry changed while it was being captured.")


def _copy_exact(incoming, outgoing, size: int) -> None:
    remaining = size
    while remaining:
        block = incoming.read(min(remaining, _CHUNK_SIZE))
        if not block:
            raise ValueError("Input ended before its declared length.")
        outgoing.write(block)
        remaining -= len(block)
    if incoming.read(1):
        raise ValueError("Input exceeds its declared length.")


def _copy_directory(fd: int, destination: Path, prefix: str, budget: _Budget, device: int) -> None:
    before = os.fstat(fd)
    with os.scandir(fd) as entries:
        for item in entries:
            name = f"{prefix}/{item.name}" if prefix else item.name
            relative_path(name)
            info = item.stat(follow_symlinks=False)
            directory = stat.S_ISDIR(info.st_mode)
            regular = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            if info.st_dev != device or not (directory or regular):
                raise ValueError("Intake entries must be local directories or single-link regular files.")
            budget.add(0 if directory else info.st_size)
            flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY
            child = os.open(item.name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=fd)
            target = destination / item.name
            try:
                _expect_unchanged(info, os.fstat(child))
                if directory:
                    target.mkdir()
                    _copy_directory(child, target, name, budget, device)
                else:
                    with os.fdopen(child, "rb", closefd=False) as reader, target.open("xb") as writer:
                        _copy_exact(reader, writer, info.st_size)
                    target.chmod(0o755 if info.st_mode & stat.S_IXUSR else 0o644)
                _expect_unchanged(info, os.fstat(child))
            finally:
                os.close(child)
    _expect_unchanged(before, os.fstat(fd))


def stage_package(package: Path, destination: Path) -> None:
    """Copy the opened Linux directory without following links in its entries."""
    if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        raise RuntimeError("Secure intake requires Linux descriptor-relative file operations.")
    fd = os.open(package, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        destination.mkdir()
        _copy_directory(fd, destination, "", _Budget(), os.fstat(fd).st_dev)
    finally:
        os.close(fd)


class _SourceMember(tarfile.TarInfo):
    """Limit tar extensions to the per-file metadata emitted by standard writers."""

    _ALLOWED_KEYS = frozenset({b"path", b"size", b"mtime", b"atime", b"ctime",
                               b"uid", b"gid", b"uname", b"gname"})
    _HEADER = re.compile(rb"([1-9][0-9]{0,5}) ([A-Za-z0-9_.]+)=")

    def _proc_member(self, archive):
        if self.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
            return super()._proc_member(archive)
        if (self.type != tarfile.XHDTYPE or not 0 < self.size <= _MAX_EXTENDED_HEADER
                or getattr(archive, "_pcp_file_header", False)):
            raise ValueError("Snapshot contains an unsupported tar entry or extension.")
        location = archive.fileobj.tell()
        metadata = archive.fileobj.read(self.size)
        seen = set()
        offset = 0
        while offset < self.size:
            match = self._HEADER.match(metadata, offset)
            if match is None:
                raise ValueError("Malformed snapshot metadata.")
            length = int(match[1])
            key = match[2]
            end = offset + length
            if (key not in self._ALLOWED_KEYS or key in seen or
                    not match.end() < end <= len(metadata) or metadata[end - 1] != 10):
                raise ValueError("Unsupported snapshot metadata.")
            seen.add(key)
            offset = end
        archive.fileobj.seek(location)
        archive._pcp_file_header = True
        try:
            return super()._proc_member(archive)
        finally:
            archive._pcp_file_header = False


def _mkdirs(target: Path, parts: tuple[str, ...], known: set[tuple[str, ...]], budget: _Budget) -> None:
    for end in range(1, len(parts) + 1):
        prefix = parts[:end]
        if prefix not in known:
            budget.add(0)
            target.joinpath(*prefix).mkdir()
            known.add(prefix)


def extract_snapshot(archive: Path, target: Path) -> None:
    """Extract a bounded plain or gzip POSIX tar into an empty private directory."""
    seen: set[tuple[str, ...]] = set()
    directories: set[tuple[str, ...]] = set()
    budget = _Budget()
    with ExitStack() as stack:
        incoming = stack.enter_context(archive.open("rb"))
        if incoming.peek(2)[:2] == b"\x1f\x8b":
            incoming = stack.enter_context(gzip.GzipFile(fileobj=incoming))
        raw = stack.enter_context(tempfile.TemporaryFile(dir=target.parent))
        remaining = MAX_BYTES + _MAX_HEADERS
        while block := incoming.read(_CHUNK_SIZE):
            remaining -= len(block)
            if remaining < 0:
                raise ValueError("Inflated snapshot exceeds its byte limit.")
            raw.write(block)
        raw_length = raw.tell()
        raw.seek(0)
        stream = stack.enter_context(tarfile.open(fileobj=raw, mode="r:", tarinfo=_SourceMember))
        for entry in stream:
            if entry.isdir() and entry.name in (".", "./") and entry.size == 0:
                parts = ()
            else:
                parts = relative_path(entry.name.removeprefix("./")).parts
            if parts in seen:
                raise ValueError("Duplicate snapshot entry.")
            seen.add(parts)
            if len(seen) > MAX_ENTRIES or entry.size < 0 or entry.offset_data + entry.size > raw_length:
                raise ValueError("Snapshot exceeds its entry or byte limit.")
            if entry.isdir() and entry.size == 0:
                _mkdirs(target, parts, directories, budget)
            elif entry.isfile() and parts:
                budget.add(entry.size)
                _mkdirs(target, parts[:-1], directories, budget)
                path = target.joinpath(*parts)
                reader = stream.extractfile(entry)
                if reader is None:
                    raise ValueError("Snapshot file has no content.")
                with reader, path.open("xb") as writer:
                    _copy_exact(reader, writer, entry.size)
                path.chmod(0o755 if entry.mode & stat.S_IXUSR else 0o644)
            else:
                raise ValueError("Snapshot entries must be regular files or empty directory records.")
