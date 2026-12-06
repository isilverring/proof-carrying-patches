"""Linux replay in a pinned root filesystem with a single-process seccomp profile."""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator

from .hashing import sha256_file
from .state_binding import digest_string, receipt_payload, source_sha256

PROFILE = "pcp-linux-bwrap-single-process-v1"
DEFAULT_LIMITS = {"wall_seconds": 5, "cpu_seconds": 2, "memory_mib": 256, "output_mib": 1, "scratch_mib": 8}
MAX_LIMITS = {"wall_seconds": 900, "cpu_seconds": 900, "memory_mib": 8192, "output_mib": 64, "scratch_mib": 2048}
_BLOCKED = (
    "clone", "clone3", "fork", "vfork", "unshare", "setns", "mount", "umount2",
    "pivot_root", "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount",
    "fspick", "mount_setattr", "ptrace", "process_vm_readv", "process_vm_writev",
    "io_uring_setup", "io_uring_enter", "io_uring_register", "bpf", "keyctl",
    "add_key", "request_key", "perf_event_open", "socket", "socketpair",
)


def normalize_plan(plan: dict[str, Any]) -> dict[str, Any]:
    required = {"runtime_sha256", "commands", "limits"}
    if not isinstance(plan, dict) or not required <= set(plan) or set(plan) - required - {"profile", "expected_stdout_sha256"}:
        raise ValueError("A plan requires runtime_sha256, commands, and limits.")
    if plan.get("profile", PROFILE) != PROFILE:
        raise ValueError("Unsupported sandbox profile.")
    if not digest_string(plan["runtime_sha256"]):
        raise ValueError("Runtime must be pinned by SHA-256.")
    commands = plan["commands"]
    if not isinstance(commands, list) or not 1 <= len(commands) <= 32:
        raise ValueError("A plan requires 1 to 32 consumer commands.")
    for argv in commands:
        if (not isinstance(argv, list) or not 1 <= len(argv) <= 128 or
                any(not isinstance(x, str) or "\0" in x or len(x) > 32_768 for x in argv)):
            raise ValueError("Commands must be bounded arrays of strings.")
        exe = PurePosixPath(argv[0])
        if not exe.is_absolute() or ".." in exe.parts:
            raise ValueError("The executable must be an absolute path within the sandbox.")
    limits = plan["limits"]
    if not isinstance(limits, dict) or set(limits) - set(DEFAULT_LIMITS):
        raise ValueError("Unsupported resource limit.")
    filled = DEFAULT_LIMITS | limits
    for key, value in filled.items():
        if type(value) is not int or not 1 <= value <= MAX_LIMITS[key]:
            raise ValueError(f"Invalid {key} limit.")
    normalized = {"profile": PROFILE, "runtime_sha256": plan["runtime_sha256"],
                  "commands": [list(argv) for argv in commands], "limits": filled}
    if "expected_stdout_sha256" in plan:
        expected = plan["expected_stdout_sha256"]
        if (not isinstance(expected, list) or len(expected) != len(commands)
                or any(value is not None and not digest_string(value) for value in expected)):
            raise ValueError("Expected stdout digests must correspond to the consumer commands.")
        if any(digest is not None for digest in expected):
            normalized["expected_stdout_sha256"] = list(expected)
    return normalized


def _seccomp_filter(fd: int) -> None:
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = (ctypes.c_uint32,)
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = (ctypes.c_char_p,)
    lib.seccomp_rule_add.argtypes = (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint)
    lib.seccomp_export_bpf.argtypes = (ctypes.c_void_p, ctypes.c_int)
    lib.seccomp_release.argtypes = (ctypes.c_void_p,)
    ctx = lib.seccomp_init(0x7FFF0000)
    if not ctx:
        raise RuntimeError("Cannot create seccomp filter.")
    try:
        for name in _BLOCKED:
            number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, number, 0):
                raise RuntimeError(f"Cannot restrict syscall {name}.")
        if lib.seccomp_export_bpf(ctx, fd):
            raise RuntimeError("Cannot export seccomp filter.")
        os.lseek(fd, 0, os.SEEK_SET)
    finally:
        lib.seccomp_release(ctx)


@contextmanager
def prepared_runtime(archive: Path, expected_sha256: str) -> Iterator[Path]:
    """Prepare a consumer-pinned runtime archive. Archives are trusted configuration."""
    if platform.system() != "Linux":
        raise RuntimeError("The sandbox requires Linux namespaces and seccomp.")
    with tempfile.TemporaryDirectory(prefix="pcp-runtime-") as work:
        workdir = Path(work)
        frozen = workdir / "runtime.tar"
        shutil.copyfile(archive, frozen)
        if sha256_file(frozen) != expected_sha256:
            raise ValueError("Runtime archive differs from the consumer's pinned digest.")
        root = workdir / "root"
        root.mkdir()
        subprocess.run(
            ["tar", "--extract", "--file", str(frozen), "--directory", str(root), "--no-same-owner", "--no-same-permissions"],
            check=True, stdin=subprocess.DEVNULL, capture_output=True,
        )
        for directory in ("src", "tmp", "dev", "proc"):
            point = root / directory
            if point.is_symlink():
                raise ValueError("Unexpected runtime mount point.")
            point.mkdir(exist_ok=True)
        yield root


def observe(state: Path, plan: dict[str, Any], runtime: Path, bubblewrap: Path,
            *, capture: Callable[[int, Path, Path], None] | None = None) -> dict[str, Any]:
    """Observe consumer commands on one privately staged, read-only source state."""
    before = source_sha256(state)
    limits = plan["limits"]
    mib = 1_048_576
    outcomes = []
    for index, command in enumerate(plan["commands"]):
        with tempfile.TemporaryFile() as profile, tempfile.TemporaryDirectory(prefix="pcp-streams-") as tmp:
            _seccomp_filter(profile.fileno())
            out = Path(tmp) / "stdout"
            err = Path(tmp) / "stderr"
            argv = [
                "prlimit", f"--as={limits['memory_mib'] * mib}", f"--cpu={limits['cpu_seconds']}",
                f"--fsize={limits['output_mib'] * mib}", "--nofile=96", "--core=0", "--",
                str(bubblewrap.resolve()), "--unshare-all", "--unshare-user", "--disable-userns",
                "--cap-drop", "ALL", "--die-with-parent", "--new-session",
                "--ro-bind", str(runtime), "/", "--ro-bind", str(state.resolve()), "/src",
                "--size", str(limits["scratch_mib"] * mib), "--tmpfs", "/tmp", "--dev", "/dev",
                "--proc", "/proc", "--chdir", "/src", "--clearenv",
                "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
                "--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp",
                "--setenv", "LC_ALL", "C.UTF-8", "--setenv", "TZ", "UTC",
                "--setenv", "PYTHONDONTWRITEBYTECODE", "1", "--setenv", "PYTHONHASHSEED", "0",
                "--seccomp", str(profile.fileno()), "--", *command,
            ]
            with out.open("wb") as stdout, err.open("wb") as stderr:
                try:
                    result = subprocess.run(
                        argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                        timeout=limits["wall_seconds"], pass_fds=(profile.fileno(),), check=False,
                    )
                    status, code = "completed", result.returncode
                except subprocess.TimeoutExpired:
                    status, code = "timeout", None
            with err.open("rb") as stderr:
                if stderr.read(256).startswith(b"bwrap:"):
                    raise RuntimeError("Sandbox setup or command startup failed.")
            if capture is not None:
                capture(index, out, err)
            outcomes.append({
                "status": status, "exit_code": code,
                "stdout_sha256": sha256_file(out), "stderr_sha256": sha256_file(err),
            })
    if source_sha256(state) != before:
        raise ValueError("The staged source state changed during validation.")
    return receipt_payload(before, plan, outcomes)
