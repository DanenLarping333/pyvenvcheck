#!/usr/bin/env python3
"""pyvenvcheck: read-only static inspector for Python virtual environments.

Zero third-party dependencies (Python 3.11+ standard library only).
Never executes target interpreters, scripts, activation files, .pth, or .start files.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import sys
from collections import Counter
from pathlib import Path

SCHEMA_VERSION = 1
SCOPE_VERSION = "0.1"
POLICY_EPOCH = "python-3.11-3.15-static-v1"
TOOL_VERSION = "0.1.0"

MAX_FILE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_SITE_DIRS = 16
MAX_PTH_FILES = 128
MAX_LAUNCHERS = 32
MAX_FINDINGS = 512
MAX_ISSUES = 512
MAX_REFERENCES = 1024

IS_WIN = sys.platform == "win32"

RESERVED_WIN_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        "conin$",
        "conout$",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

PYTHON_LIB_DIR_RE = re.compile(r"^python[0-9]+(?:\.[0-9]+)?t?$")
CUSTOMIZE_RE = re.compile(r"^(?:site|user)customize(?:\.(?:py|pyc|pyw)|(?:\.[A-Za-z0-9_-]+)*\.(?:so|pyd))?$")
LIB_VERSION_RE = re.compile(r"^python3\.([0-9]+)t?$")
MAX_ALIAS_HOPS = 8
POSIX_INTERP_NAME_RE = re.compile(r"^python(?:3(?:\.[0-9]+)?t?)?$")
BINARY_LAUNCHER_EXTS = frozenset({".exe", ".dll", ".pyd", ".com", ".so", ".dylib"})

UNSAFE_TEXT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff]"
)

HELP_TEXT = """Usage:
  pyvenvcheck [--json] [--launcher <rel-path>]... [--] <venv-root>
  pyvenvcheck --help
  pyvenvcheck --version

Inspect a Python virtual environment statically without executing target code.

Options:
  --json                 Emit a single ASCII-escaped JSON v1 object on stdout
  --launcher <rel-path>  Inspect an explicit in-root text launcher (repeatable)
  --                     End option parsing
  --help                 Show help and exit 0
  --version              Show version and exit 0

Exit codes (precedence 3 > 2 > 1 > 0):
  0  Complete within static scope; no mismatch or review-required findings
  1  Complete within static scope; mismatch or review-required findings present
  2  Partial coverage (unsupported surface, invalid config, unreadable, or cap)
  3  Fatal application error (invalid arguments/root, internal or output error)
"""


def sanitize_text(value: str) -> str:
    def _esc(match: re.Match[str]) -> str:
        cp = ord(match.group(0))
        if cp <= 0xFF:
            return f"\\x{cp:02x}"
        return f"\\u{cp:04x}"

    return UNSAFE_TEXT_RE.sub(_esc, value)


def silence_failed_output(stream: object) -> None:
    """Prevent a second buffered flush failure from replacing exit 3 at shutdown."""
    destination: int | None = None
    descriptor: int | None = None
    try:
        destination = stream.fileno()
        descriptor = os.open(os.devnull, os.O_WRONLY)
        os.dup2(descriptor, destination)
    except (AttributeError, OSError, ValueError):
        pass
    finally:
        if descriptor is not None and descriptor != destination:
            os.close(descriptor)


def write_bytes_safe(stream: object, payload: bytes) -> bool:
    buf = getattr(stream, "buffer", None)
    if buf is None:
        return False
    view = memoryview(payload)
    try:
        while len(view) > 0:
            written = buf.write(view)
            if written is None or written <= 0 or written > len(view):
                silence_failed_output(stream)
                return False
            view = view[written:]
        buf.flush()
        return True
    except (BrokenPipeError, OSError, ValueError):
        silence_failed_output(stream)
        return False


def has_control_or_nul(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp <= 0x1F or cp == 0x7F:
            return True
    return False


def is_win_reserved_segment(seg: str) -> bool:
    if seg in ("", ".", ".."):
        return False
    stripped = seg.rstrip(" .")
    stem = stripped.split(".", 1)[0].lower()
    return stem in RESERVED_WIN_NAMES


def has_win_trailing_space_or_dot(seg: str) -> bool:
    if seg in ("", ".", ".."):
        return False
    return seg.endswith(" ") or seg.endswith(".")


def is_unc_or_device_prefix(raw: str) -> bool:
    if len(raw) < 2:
        return False
    c0, c1 = raw[0], raw[1]
    if c0 in ("\\", "/") and c1 in ("\\", "/"):
        return True
    return False


def check_windows_lexical_path(raw: str, *, allow_relative: bool = True) -> str | None:
    """Return error reason if raw violates Windows lexical safety rules, else None."""
    if not raw:
        return "empty-path"
    if has_control_or_nul(raw):
        return "control-char"
    if is_unc_or_device_prefix(raw):
        return "unc-or-device-namespace"

    # Root without drive (\foo or /foo)
    if raw[0] in ("\\", "/"):
        return "root-without-drive"

    rest = raw
    if len(raw) >= 2 and raw[1] == ":":
        if not ("A" <= raw[0] <= "Z" or "a" <= raw[0] <= "z"):
            return "non-letter-drive"
        if len(raw) < 3 or raw[2] not in ("\\", "/"):
            return "drive-relative"
        rest = raw[3:]
    elif not allow_relative:
        return "relative-not-allowed"

    # Any remaining ':' indicates alternate data stream (ADS) or malformed drive
    if ":" in rest:
        return "alternate-data-stream"

    segments = re.split(r"[\\/]", rest)
    for seg in segments:
        if not seg:
            continue
        if has_win_trailing_space_or_dot(seg):
            return "trailing-space-or-dot"
        if is_win_reserved_segment(seg):
            return "reserved-device-name"
    return None


def validate_root_lexical(raw_root: str) -> str | None:
    if not raw_root or has_control_or_nul(raw_root):
        return "invalid-root"
    if IS_WIN:
        if check_windows_lexical_path(raw_root, allow_relative=True) is not None:
            return "invalid-root"
    return None


def validate_relative_launcher_arg(raw: str) -> list[str] | None:
    if not raw or has_control_or_nul(raw):
        return None
    if is_unc_or_device_prefix(raw) or raw[0] in ("\\", "/"):
        return None
    if len(raw) >= 2 and raw[1] == ":":
        return None
    if ":" in raw:
        return None
    parts = [p for p in re.split(r"[\\/]", raw) if p != ""]
    if not parts:
        return None
    for seg in parts:
        if seg in (".", ".."):
            return None
        if IS_WIN and (has_win_trailing_space_or_dot(seg) or is_win_reserved_segment(seg)):
            return None
    return parts


def is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def normalize_for_compare(path_str: str) -> str:
    norm = os.path.normpath(path_str)
    if IS_WIN:
        return os.path.normcase(norm)
    return norm


def strip_trailing_root_separators(raw_root: str) -> str:
    """Strip trailing separators and '/.' so lstat inspects the link itself."""
    seps = ("/", "\\") if IS_WIN else ("/",)
    drive = ""
    body = raw_root
    if IS_WIN:
        drive, body = os.path.splitdrive(raw_root)
    if body and all(ch in seps for ch in body):
        return drive + body[0]
    while True:
        trimmed = body
        while len(trimmed) > 1 and trimmed[-1] in seps:
            trimmed = trimmed[:-1]
        if len(trimmed) >= 2 and trimmed[-1] == "." and trimmed[-2] in seps:
            trimmed = trimmed[:-2]
            if trimmed == "":
                trimmed = body[0] if body[0] in seps else "."
        if trimmed == body:
            break
        body = trimmed
    return drive + body


class PathProblem(Exception):
    def __init__(self, status: str) -> None:
        self.status = status


def file_identity(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def windows_open_no_follow(path: str, *, read: bool = False) -> int:
    # Directory handles deny write/delete sharing, preventing rename and reparse mutation.
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    # Directory handles use FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES (0x81)
    # with FILE_SHARE_READ (1) so Windows enforces sharing against rename and reparse mutation.
    handle = create(path, 0x80000000 if read else 0x81, 3 if read else 1, None, 3,
                    0x02000000 | 0x00200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())

    class AttributeTag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    query = kernel.GetFileInformationByHandleEx
    query.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    query.restype = wintypes.BOOL
    info = AttributeTag()
    if not query(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
        error = ctypes.get_last_error()
        close(handle)
        raise ctypes.WinError(error)
    if info.attributes & 0x400:
        close(handle)
        raise PathProblem("symlink-skipped")
    return handle


def windows_close_handle(handle: int) -> None:
    import ctypes
    from ctypes import wintypes

    close = ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    close(handle)


class GuardedPath:
    """Pin every directory before addressing a target-controlled leaf."""

    def __init__(self, root: str, parts: list[str], root_identity: tuple[int, int] | None = None) -> None:
        if not parts or any(p in ("", ".", "..") or "/" in p or (IS_WIN and "\\" in p) for p in parts):
            raise PathProblem("read-failed")
        if IS_WIN and any(check_windows_lexical_path(p) is not None for p in parts):
            raise PathProblem("read-failed")
        self.root = root
        self.root_identity = root_identity
        self.parts = parts
        self.full_path = os.path.join(root, *parts)
        self.parent_fd: int | None = None
        self._fds: list[int] = []
        self._handles: list[int] = []
        self._chain: list[tuple[int, str, tuple[int, int]]] = []

    def __enter__(self) -> GuardedPath:
        try:
            if IS_WIN:
                drive, tail = os.path.splitdrive(self.root)
                current = drive + os.sep
                self._handles.append(windows_open_no_follow(current))
                for part in [p for p in tail.split(os.sep) if p] + self.parts[:-1]:
                    current = os.path.join(current, part)
                    handle = windows_open_no_follow(current)
                    self._handles.append(handle)
                    current_stat = os.lstat(current)
                    if not stat.S_ISDIR(current_stat.st_mode):
                        raise NotADirectoryError(current)
                    if (normalize_for_compare(current) == normalize_for_compare(self.root)
                            and self.root_identity is not None
                            and file_identity(current_stat) != self.root_identity):
                        raise PathProblem("filesystem-changed")
            else:
                rd_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                path_flags = (getattr(os, "O_PATH", os.O_RDONLY)) | os.O_DIRECTORY | os.O_NOFOLLOW
                root_parts = [p for p in self.root.split(os.sep) if p]
                all_dirs = root_parts + self.parts[:-1]
                parent = os.open(os.sep, path_flags if all_dirs else rd_flags)
                self._fds.append(parent)
                if not root_parts and self.root_identity is not None and file_identity(os.fstat(parent)) != self.root_identity:
                    raise PathProblem("filesystem-changed")
                for index, part in enumerate(all_dirs):
                    before = os.stat(part, dir_fd=parent, follow_symlinks=False)
                    if is_reparse_or_symlink(before):
                        raise PathProblem("symlink-skipped")
                    if not stat.S_ISDIR(before.st_mode):
                        raise NotADirectoryError(part)
                    open_flags = path_flags if index < len(all_dirs) - 1 else rd_flags
                    try:
                        child = os.open(part, open_flags, dir_fd=parent)
                    except OSError as exc:
                        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ENOENT):
                            raise PathProblem("filesystem-changed") from None
                        raise
                    self._fds.append(child)
                    if file_identity(os.fstat(child)) != file_identity(before):
                        raise PathProblem("filesystem-changed")
                    if (index == len(root_parts) - 1 and self.root_identity is not None
                            and file_identity(os.fstat(child)) != self.root_identity):
                        raise PathProblem("filesystem-changed")
                    self._chain.append((parent, part, file_identity(before)))
                    parent = child
                self.parent_fd = parent
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def verify(self) -> None:
        if IS_WIN:
            return  # Open directory handles deny write/delete for the whole path.
        for parent, name, identity in self._chain:
            try:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except OSError:
                raise PathProblem("filesystem-changed") from None
            if is_reparse_or_symlink(current) or file_identity(current) != identity:
                raise PathProblem("filesystem-changed")

    def lstat(self) -> os.stat_result:
        if IS_WIN:
            return os.lstat(self.full_path)
        return os.stat(self.parts[-1], dir_fd=self.parent_fd, follow_symlinks=False)

    def open_file(self) -> int:
        if IS_WIN:
            import msvcrt

            handle = windows_open_no_follow(self.full_path, read=True)
            try:
                return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            except BaseException:
                windows_close_handle(handle)
                raise
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        return os.open(self.parts[-1], flags, dir_fd=self.parent_fd)

    def __exit__(self, *_args: object) -> None:
        for fd in reversed(self._fds):
            os.close(fd)
        for handle in reversed(self._handles):
            windows_close_handle(handle)
        self._fds.clear()
        self._handles.clear()


def filesystem_status(exc: Exception) -> str:
    if isinstance(exc, PathProblem):
        return exc.status
    if isinstance(exc, FileNotFoundError):
        return "missing"
    if isinstance(exc, PermissionError):
        return "access-denied"
    if isinstance(exc, NotADirectoryError):
        return "missing"
    if isinstance(exc, OSError) and exc.errno == errno.ELOOP:
        return "symlink-skipped"
    return "read-failed"


class Inspector:
    def __init__(self, root_arg: str, launchers: list[str]) -> None:
        self.root_arg = root_arg
        self.launchers = launchers
        self.root_real: str = ""
        self._root_identity: tuple[int, int] | None = None
        self.layout: str = "unknown"
        self.total_bytes_read: int = 0
        self.files: list[dict[str, object]] = []
        self.references: list[dict[str, object]] = []
        self.findings: list[dict[str, object]] = []
        self.issues: list[dict[str, object]] = []
        self.exclusions: list[str] = [
            "no-target-execution",
            "no-outside-root-filesystem-probe",
            "no-pe-exe-launcher-parsing",
            "no-activation-script-parsing",
        ]
        self._budget_exhausted_recorded = False
        self._finding_cap_recorded = False
        self._issue_cap_recorded = False
        self._reference_cap_recorded = False
        self._cfg_valid = False
        self._cfg_present = False
        self._target_version: tuple[int, int | None] | None = None

    def add_file(self, rel_path: str, role: str, status: str, bytes_read: int = 0) -> str:
        fid = f"file-{len(self.files) + 1:03d}"
        self.files.append(
            {
                "id": fid,
                "path": rel_path,
                "role": role,
                "status": status,
                "bytesRead": bytes_read,
            }
        )
        return fid

    def add_reference(
        self,
        source_file_id: str,
        line: int | None,
        kind: str,
        containment: str,
        resolution_status: str,
        relative_target: str | None,
    ) -> str | None:
        if len(self.references) >= MAX_REFERENCES:
            if not self._reference_cap_recorded:
                self._reference_cap_recorded = True
                self.add_issue("inspection-limit", None, "Maximum reference count reached.")
            return None
        rid = f"ref-{len(self.references) + 1:03d}"
        self.references.append(
            {
                "id": rid,
                "sourceFileId": source_file_id,
                "line": line,
                "kind": kind,
                "containment": containment,
                "resolutionStatus": resolution_status,
                "relativeTarget": relative_target,
            }
        )
        return rid

    def add_finding(
        self,
        rule_id: str,
        review_level: str,
        confidence: str,
        rel_path: str,
        line: int | None,
        reference_id: str | None,
        message: str,
    ) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            if not self._finding_cap_recorded:
                self._finding_cap_recorded = True
                self.add_issue("inspection-limit", None, "Maximum finding count reached.")
            return
        fid = f"fn-{len(self.findings) + 1:03d}"
        self.findings.append(
            {
                "id": fid,
                "ruleId": rule_id,
                "reviewLevel": review_level,
                "confidence": confidence,
                "path": rel_path,
                "line": line,
                "referenceId": reference_id,
                "message": message,
                "contentOmitted": True,
            }
        )

    def add_issue(self, code: str, rel_path: str | None, message: str) -> None:
        if len(self.issues) >= MAX_ISSUES:
            if not self._issue_cap_recorded:
                self._issue_cap_recorded = True
                self.issues[-1] = {
                    "id": f"iss-{MAX_ISSUES:03d}",
                    "code": "inspection-limit",
                    "path": None,
                    "message": "Maximum issue count reached; additional issues omitted.",
                }
            return
        iid = f"iss-{len(self.issues) + 1:03d}"
        self.issues.append(
            {
                "id": iid,
                "code": code,
                "path": rel_path,
                "message": message,
            }
        )

    def resolve_target_reference(
        self,
        raw_ref: str,
        base_rel_parts: list[str],
    ) -> tuple[str, str | None, str | None]:
        """Resolve a target-controlled path without collapsing '..' across symlinks.

        Returns (containment, rel_posix_or_none, early_resolution_status_or_none).
        Never probes any path outside self.root_real (DR-10 Option A).
        """
        if not raw_ref or has_control_or_nul(raw_ref):
            return "unsafe-skipped", None, None
        if is_unc_or_device_prefix(raw_ref):
            return "unsafe-skipped", None, None

        has_win_drive = len(raw_ref) >= 2 and raw_ref[1] == ":"
        cur_parts: list[str]
        remaining_segs: list[str]

        if has_win_drive:
            if not ("A" <= raw_ref[0] <= "Z" or "a" <= raw_ref[0] <= "z"):
                return "unsafe-skipped", None, None
            if len(raw_ref) < 3 or raw_ref[2] not in ("\\", "/"):
                return "unsafe-skipped", None, None
            if ":" in raw_ref[3:]:
                return "unsafe-skipped", None, None
            raw_segs = [s for s in re.split(r"[\\/]", raw_ref[3:]) if s]
            for seg in raw_segs:
                if has_win_trailing_space_or_dot(seg) or is_win_reserved_segment(seg):
                    return "unsafe-skipped", None, None
            if not IS_WIN:
                return "outside-root-uninspected", None, None
            root_drive, root_tail = os.path.splitdrive(self.root_real)
            if not root_drive or raw_ref[0].lower() != root_drive[0].lower():
                return "outside-root-uninspected", None, None
            root_segs = [s for s in re.split(r"[\\/]", root_tail) if s]
            if len(raw_segs) < len(root_segs) or [s.lower() for s in raw_segs[:len(root_segs)]] != [s.lower() for s in root_segs]:
                return "outside-root-uninspected", None, None
            cur_parts = []
            remaining_segs = raw_segs[len(root_segs):]
        elif ":" in raw_ref and IS_WIN:
            return "unsafe-skipped", None, None
        elif raw_ref[0] in ("/", "\\"):
            if IS_WIN:
                if raw_ref[0] == "\\":
                    return "unsafe-skipped", None, None
                return "outside-root-uninspected", None, None
            root_segs = [s for s in self.root_real.split("/") if s]
            raw_segs = [s for s in raw_ref.split("/") if s]
            if len(raw_segs) < len(root_segs) or raw_segs[:len(root_segs)] != root_segs:
                return "outside-root-uninspected", None, None
            cur_parts = []
            remaining_segs = raw_segs[len(root_segs):]
        else:
            if IS_WIN:
                raw_segs = [s for s in re.split(r"[\\/]", raw_ref) if s]
                for seg in raw_segs:
                    if has_win_trailing_space_or_dot(seg) or is_win_reserved_segment(seg):
                        return "unsafe-skipped", None, None
            else:
                raw_segs = [s for s in raw_ref.split("/") if s]
            cur_parts = list(base_rel_parts)
            remaining_segs = raw_segs

        if raw_ref.endswith(("/", "\\")) if (IS_WIN or has_win_drive) else raw_ref.endswith("/"):
            remaining_segs.append(".")  # A trailing separator also requires a directory.
        for seg in remaining_segs:
            if seg in (".", ".."):
                if not cur_parts:
                    if seg == "..":
                        return "outside-root-uninspected", None, None
                    continue  # A leading '.' refers to the already validated root.
                status, _, _ = self.walk_no_follow(cur_parts)
                if status == "ok-dir":
                    if seg == "..":
                        cur_parts.pop()
                    continue
                rel_here = "/".join(cur_parts)
                if status == "symlink-skipped":
                    self.add_issue(
                        "symlink-skipped",
                        rel_here,
                        "In-root reference crosses a symlink or reparse point before a dot path component.",
                    )
                    return "inside-root", rel_here, "symlink-skipped"
                if status == "missing":
                    return "inside-root", rel_here, "missing"
                if status in ("ok-file", "non-regular"):
                    return "inside-root", rel_here, "not-a-directory"
                code = status if status in ("access-denied", "filesystem-changed") else "read-failed"
                self.add_issue(code, rel_here, "Could not inspect in-root reference component before a dot path component.")
                return "inside-root", rel_here, "unknown"
            cur_parts.append(seg)

        return "inside-root", "/".join(cur_parts), None

    def walk_no_follow(self, rel_parts: list[str]) -> tuple[str, str | None, os.stat_result | None]:
        """Walk every component with pinned directories and no-follow checks."""
        try:
            with GuardedPath(self.root_real, rel_parts, self._root_identity) as guard:
                st = guard.lstat()
                guard.verify()
                if is_reparse_or_symlink(st):
                    return "symlink-skipped", guard.full_path, st
                if stat.S_ISREG(st.st_mode):
                    return "ok-file", guard.full_path, st
                if stat.S_ISDIR(st.st_mode):
                    return "ok-dir", guard.full_path, st
                return "non-regular", guard.full_path, st
        except (OSError, PathProblem) as exc:
            return filesystem_status(exc), None, None

    def list_directory(self, parts: list[str]) -> list[str]:
        # Pin the requested directory as the parent of an unused leaf name.
        with GuardedPath(self.root_real, [*parts, "__directory_guard__"], self._root_identity) as guard:
            names = os.listdir(os.path.dirname(guard.full_path) if IS_WIN else guard.parent_fd)
            guard.verify()
            return sorted(names)

    def read_link(self, parts: list[str]) -> str:
        with GuardedPath(self.root_real, parts, self._root_identity) as guard:
            if not is_reparse_or_symlink(guard.lstat()):
                raise PathProblem("filesystem-changed")
            value = os.readlink(guard.full_path) if IS_WIN else os.readlink(parts[-1], dir_fd=guard.parent_fd)
            guard.verify()
            return value

    def read_regular_file_bounded(
        self, rel_parts: list[str], rel_label: str,
    ) -> tuple[str, bytes | None, int]:
        """Read a pinned regular file with byte limits and final metadata rechecks."""
        read_count = 0
        try:
            with GuardedPath(self.root_real, rel_parts, self._root_identity) as guard:
                pre = guard.lstat()
                if is_reparse_or_symlink(pre):
                    return "symlink-skipped", None, 0
                if not stat.S_ISREG(pre.st_mode):
                    return "not-a-file", None, 0
                remaining = MAX_TOTAL_BYTES - self.total_bytes_read
                if pre.st_size > MAX_FILE_BYTES or remaining <= 0 or pre.st_size > remaining:
                    return "inspection-limit", None, 0
                guard.verify()
                fd = guard.open_file()
                try:
                    opened = os.fstat(fd)
                    if not stat.S_ISREG(opened.st_mode) or file_identity(pre) != file_identity(opened):
                        return "filesystem-changed", None, 0
                    if opened.st_size > MAX_FILE_BYTES or opened.st_size > remaining:
                        return "inspection-limit", None, 0
                    chunks = []
                    cap = min(MAX_FILE_BYTES, remaining)
                    while True:
                        size = min(8192, cap + 1 - read_count)
                        if size <= 0:
                            break
                        data = os.read(fd, size)
                        if not data:
                            break
                        read_count += len(data)
                        self.total_bytes_read += len(data)
                        if read_count > cap:
                            return "inspection-limit", None, read_count
                        chunks.append(data)
                    after = os.fstat(fd)
                    leaf = guard.lstat()
                    guard.verify()
                    if (is_reparse_or_symlink(leaf) or not stat.S_ISREG(leaf.st_mode)
                            or file_identity(leaf) != file_identity(opened)
                            or after.st_size != opened.st_size
                            or after.st_mtime_ns != opened.st_mtime_ns):
                        return "filesystem-changed", None, read_count
                    return "ok", b"".join(chunks), read_count
                finally:
                    os.close(fd)
        except (OSError, PathProblem) as exc:
            return filesystem_status(exc), None, read_count

    def inspect_in_root_path_metadata(self, rel_posix: str, expect_dir: bool) -> str:
        if rel_posix == "":
            return "present" if expect_dir else "not-a-file"
        parts = [p for p in rel_posix.split("/") if p]
        status, _, _ = self.walk_no_follow(parts)
        if status == "ok-dir":
            return "present" if expect_dir else "not-a-file"
        if status == "ok-file":
            return "not-a-directory" if expect_dir else "present"
        if status == "missing":
            return "missing"
        if status == "symlink-skipped":
            self.add_issue("symlink-skipped", rel_posix,
                           "In-root reference crosses a symlink or reparse point.")
            return "symlink-skipped"
        code = status if status in ("access-denied", "filesystem-changed") else "read-failed"
        self.add_issue(code, rel_posix, "Could not inspect in-root reference metadata.")
        return "unknown"

    def inspect_pyvenv_cfg(self) -> None:
        status, raw, nbytes = self.read_regular_file_bounded(["pyvenv.cfg"], "pyvenv.cfg")
        if status == "missing":
            self.add_issue("unsupported-layout", "pyvenv.cfg", "pyvenv.cfg is missing from target root.")
            return
        if status != "ok" or raw is None:
            self.add_file("pyvenv.cfg", "pyvenv-config", status, nbytes)
            issue_code = status if status in ("symlink-skipped", "access-denied", "inspection-limit", "filesystem-changed") else "read-failed"
            self.add_issue(issue_code, "pyvenv.cfg", f"Could not inspect pyvenv.cfg ({status}).")
            return

        self._cfg_present = True
        fid = self.add_file("pyvenv.cfg", "pyvenv-config", "scanned", nbytes)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.add_issue("unsupported-encoding", "pyvenv.cfg", "pyvenv.cfg is not valid UTF-8.")
            return

        if text.startswith("\ufeff"):
            text = text[1:]

        seen_keys: set[str] = set()
        cfg_ok = True
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "=" not in raw_line:
                cfg_ok = False
                self.add_issue("invalid-config", "pyvenv.cfg", f"Malformed pyvenv.cfg line {line_no} (missing '=').")
                continue
            key_raw, val_raw = raw_line.split("=", 1)
            key = key_raw.strip().lower()
            val = val_raw.strip()
            if not key:
                cfg_ok = False
                self.add_issue("invalid-config", "pyvenv.cfg", f"Malformed pyvenv.cfg line {line_no} (empty key).")
                continue
            if key in seen_keys:
                cfg_ok = False
                self.add_issue("invalid-config", "pyvenv.cfg", f"Duplicate key in pyvenv.cfg at line {line_no}.")
                continue
            seen_keys.add(key)

            if key == "include-system-site-packages":
                if val.lower() not in ("true", "false"):
                    self.add_finding(
                        "venv.config-contradiction",
                        "review-required",
                        "observed",
                        "pyvenv.cfg",
                        line_no,
                        None,
                        "include-system-site-packages must be 'true' or 'false'.",
                    )
                elif val.lower() == "true":
                    self.add_finding(
                        "venv.system-site-packages", "notice", "observed", "pyvenv.cfg", line_no, None,
                        "System site-packages are enabled; their startup files are outside the inspected scope.",
                    )
            elif key == "version":
                match = re.fullmatch(r"3\.(11|12|13|14|15)(?:\.([0-9]+))?", val)
                if match:
                    self._target_version = (
                        int(match.group(1)),
                        int(match.group(2)) if match.group(2) is not None else None,
                    )
                else:
                    self._target_version = None
            elif key == "home":
                containment, rel_target, early_st = self.resolve_target_reference(val, [])
                if containment == "unsafe-skipped":
                    rid = self.add_reference(fid, line_no, "pyvenv-home", "unsafe-skipped", "unsafe-skipped", None)
                    self.add_finding(
                        "venv.unsafe-reference",
                        "review-required",
                        "observed",
                        "pyvenv.cfg",
                        line_no,
                        rid,
                        "pyvenv.cfg home value uses an unsafe UNC, device, or malformed path.",
                    )
                elif containment == "inside-root":
                    res_st = early_st if early_st is not None else self.inspect_in_root_path_metadata(rel_target or "", expect_dir=True)
                    rid = self.add_reference(fid, line_no, "pyvenv-home", "inside-root", res_st, rel_target)
                    self.add_finding(
                        "venv.config-contradiction",
                        "review-required",
                        "observed",
                        "pyvenv.cfg",
                        line_no,
                        rid,
                        "pyvenv.cfg home points inside the virtual environment root itself.",
                    )
                else:
                    # DR-10 Option A: never probe outside root
                    self.add_reference(fid, line_no, "pyvenv-home", "outside-root-uninspected", "unknown", None)

        if cfg_ok:
            self._cfg_valid = True
        else:
            self._target_version = None

    @staticmethod
    def _dir_minor(sp_parts: list[str]) -> int | None:
        if len(sp_parts) == 3 and sp_parts[0] in ("lib", "lib64"):
            match = LIB_VERSION_RE.match(sp_parts[1])
            if match:
                return int(match.group(1))
        return None

    @staticmethod
    def _pth_lines_legacy(text: str) -> list[str]:
        return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    def resolve_interpreter_alias(
        self, containment: str, rel_target: str | None, early: str | None,
    ) -> tuple[str, str | None, str | None]:
        """Follow in-root bin/python* -> bin/python* aliases by readlink only."""
        seen: set[str] = set()
        while containment == "inside-root" and early is None and rel_target:
            parts = rel_target.split("/")
            if len(parts) != 2 or parts[0] != "bin" or not POSIX_INTERP_NAME_RE.match(parts[1]):
                break
            status, _, st = self.walk_no_follow(parts)
            if status != "symlink-skipped" or st is None or not stat.S_ISLNK(st.st_mode):
                break
            if rel_target in seen or len(seen) >= MAX_ALIAS_HOPS:
                return containment, rel_target, "missing"
            seen.add(rel_target)
            try:
                raw_target = self.read_link(parts)
            except (OSError, PathProblem):
                break
            containment, rel_target, early = self.resolve_target_reference(raw_target, ["bin"])
        return containment, rel_target, early

    def _skips_dot_pth(self) -> bool:
        """CPython skips dotfile .pth starting at 3.11.8, 3.12.2, and 3.13+ (gh-113659)."""
        if self._target_version is None:
            return False
        minor, micro = self._target_version
        if minor >= 13:
            return True
        if minor == 12:
            return micro is not None and micro >= 2
        if minor == 11:
            return micro is not None and micro >= 8
        return False

    def discover_site_packages_dirs(self) -> list[tuple[list[str], str]]:
        """Discover standard PEP 405 site-packages directories without recursion."""
        found: list[tuple[list[str], str]] = []
        seen_real: set[str] = set()

        # Windows layout: <root> (prefix) and Lib/site-packages per CPython site.getsitepackages()
        w_st, w_full, _ = self.walk_no_follow(["Lib", "site-packages"])
        if w_st == "ok-dir" and w_full is not None:
            self.layout = "windows-venv"
            seen_real.add(normalize_for_compare(w_full))
            found.append((["Lib", "site-packages"], "Lib/site-packages"))
        elif w_st == "symlink-skipped":
            self.layout = "windows-venv"
            self.add_issue("symlink-skipped", "Lib/site-packages", "Skipped symlink or reparse point at Lib/site-packages.")
        elif w_st in ("access-denied", "read-failed", "filesystem-changed"):
            self.add_issue(w_st, "Lib/site-packages", f"Could not inspect Lib/site-packages ({w_st}).")

        if self.layout == "unknown":
            s_st, _, _ = self.walk_no_follow(["Scripts"])
            if s_st == "ok-dir":
                self.layout = "windows-venv"

        if self.layout == "windows-venv":
            root_norm = normalize_for_compare(self.root_real)
            if root_norm not in seen_real and len(found) < MAX_SITE_DIRS:
                seen_real.add(root_norm)
                found.insert(0, ([], "."))

        # POSIX layout: lib/pythonX.Y/site-packages and lib64/pythonX.Y/site-packages
        for lib_name in ("lib", "lib64"):
            l_st, l_full, l_stat = self.walk_no_follow([lib_name])
            if l_st == "missing":
                continue
            if l_st == "symlink-skipped" and l_full is not None:
                # Special PEP 405 case: lib64 -> lib inside root is a standard alias; deduplicate without escaping
                if lib_name == "lib64" and l_stat is not None and stat.S_ISLNK(l_stat.st_mode):
                    try:
                        link_target = self.read_link([lib_name])
                    except (OSError, PathProblem):
                        self.add_issue("symlink-skipped", "lib64", "Skipped unreadable symlink at lib64.")
                        continue
                    cont, rel_t, early_st = self.resolve_target_reference(link_target, [])
                    if cont == "inside-root" and rel_t == "lib" and early_st is None:
                        target_status, _, _ = self.walk_no_follow(["lib"])
                        if target_status == "ok-dir":
                            continue
                    if early_st in ("symlink-skipped", "unknown"):
                        continue  # The resolver already recorded the inspection failure.
                self.add_issue("symlink-skipped", lib_name, f"Skipped symlink or reparse point at {lib_name}.")
                continue
            if l_st != "ok-dir" or l_full is None:
                if l_st in ("access-denied", "read-failed", "filesystem-changed"):
                    self.add_issue(l_st, lib_name, f"Could not inspect {lib_name} ({l_st}).")
                continue

            if self.layout == "unknown":
                self.layout = "posix-venv"

            try:
                entries = self.list_directory([lib_name])
            except PermissionError:
                self.add_issue("access-denied", lib_name, f"Permission denied listing {lib_name}.")
                continue
            except (OSError, PathProblem):
                self.add_issue("read-failed", lib_name, f"Failed listing {lib_name}.")
                continue

            for entry in entries:
                if not PYTHON_LIB_DIR_RE.match(entry):
                    continue
                if len(found) >= MAX_SITE_DIRS:
                    self.add_issue("inspection-limit", lib_name, "Maximum site-packages directory count reached.")
                    return found
                sp_parts = [lib_name, entry, "site-packages"]
                sp_label = "/".join(sp_parts)
                sp_st, sp_full, _ = self.walk_no_follow(sp_parts)
                if sp_st == "ok-dir" and sp_full is not None:
                    norm = normalize_for_compare(sp_full)
                    if norm not in seen_real:
                        seen_real.add(norm)
                        found.append((sp_parts, sp_label))
                elif sp_st == "symlink-skipped":
                    self.add_issue("symlink-skipped", sp_label, f"Skipped symlink or reparse point at {sp_label}.")
                elif sp_st in ("access-denied", "read-failed", "filesystem-changed"):
                    self.add_issue(sp_st, sp_label, f"Could not inspect {sp_label} ({sp_st}).")
                elif self._cfg_present and self.walk_no_follow([lib_name, entry])[0] == "ok-dir":
                    self.add_issue("unsupported-layout", sp_label, "Python library directory has no site-packages.")

        return found

    def inspect_site_packages(self) -> None:
        sp_dirs = self.discover_site_packages_dirs()
        if self._cfg_present and not sp_dirs and not any(
            i["code"] in ("symlink-skipped", "access-denied", "read-failed", "filesystem-changed")
            for i in self.issues
        ):
            self.add_issue("unsupported-layout", None, "No supported PEP 405 site-packages directory discovered.")
            return
        if self._cfg_present and self.layout == "windows-venv" and not any(parts for parts, _ in sp_dirs) and not any(
            i["path"] == "Lib/site-packages" for i in self.issues
        ):
            self.add_issue("unsupported-layout", "Lib/site-packages", "Windows layout has no Lib/site-packages.")
        seen_startup_files = 0

        for sp_parts, sp_label in sp_dirs:
            self.add_file(sp_label, "site-directory", "scanned", 0)
            try:
                names = self.list_directory(sp_parts)
            except PermissionError:
                self.add_issue("access-denied", sp_label, f"Permission denied listing {sp_label}.")
                continue
            except (OSError, PathProblem):
                self.add_issue("read-failed", sp_label, f"Failed listing {sp_label}.")
                continue

            dir_minor = self._dir_minor(sp_parts)
            declared = self._target_version
            if dir_minor is not None and declared is not None and declared[0] != dir_minor:
                self.add_finding(
                    "venv.config-contradiction", "review-required", "observed", sp_label, None, None,
                    "pyvenv.cfg version disagrees with the library directory version.",
                )

            for name in names:
                lower = name.lower()
                # On Windows the venv root (empty sp_parts) is a site directory too.
                if (sp_parts or self.layout == "windows-venv") and CUSTOMIZE_RE.match(name):
                    rel = f"{sp_label}/{name}" if sp_parts else name
                    self.add_finding(
                        "startup.customize-module-present", "review-required", "observed", rel, None, None,
                        "sitecustomize or usercustomize module present; Python may import it at startup.",
                    )
                if name.startswith("."):
                    if lower.endswith(".start"):
                        continue
                    if lower.endswith(".pth") and dir_minor is not None and dir_minor >= 13:
                        continue
                if not (name.endswith(".pth") or name.endswith(".start")):
                    continue
                seen_startup_files += 1
                if seen_startup_files > MAX_PTH_FILES:
                    self.add_issue("inspection-limit", sp_label, "Maximum .pth/.start file count reached.")
                    return

                rel_parts = [*sp_parts, name]
                rel_label = name if not sp_parts else f"{sp_label}/{name}"

                if lower.endswith(".start"):
                    # DR-12 Locked: Python 3.15+ .start files are presence-only (partial + review-required)
                    w_st, _, _ = self.walk_no_follow(rel_parts)
                    if w_st == "symlink-skipped":
                        self.add_file(rel_label, "startup-file", "symlink-skipped", 0)
                        self.add_issue("symlink-skipped", rel_label, "Skipped symlink or reparse point for .start file.")
                        continue
                    self.add_file(rel_label, "startup-file", "unsupported-presence-only", 0)
                    self.add_issue(
                        "unsupported-startup-file",
                        rel_label,
                        "Python 3.15+ .start startup file present; semantic parsing is unsupported in v0.1.",
                    )
                    self.add_finding(
                        "startup.start-file-present",
                        "review-required",
                        "observed",
                        rel_label,
                        None,
                        None,
                        "Startup .start file present in site-packages (executes at Python 3.15+ startup unless -S).",
                    )
                    continue

                # .pth inspection
                self.inspect_pth_file(rel_parts, rel_label, sp_parts)

    def inspect_pth_file(self, rel_parts: list[str], rel_label: str, sp_parts: list[str]) -> None:
        status, raw, nbytes = self.read_regular_file_bounded(rel_parts, rel_label)
        if status != "ok" or raw is None:
            self.add_file(rel_label, "pth", status, nbytes)
            if status in ("symlink-skipped", "access-denied", "inspection-limit", "filesystem-changed"):
                code = status
            else:
                code = "read-failed"
            self.add_issue(code, rel_label, f"Could not inspect .pth file ({status}).")
            return

        fid = self.add_file(rel_label, "pth", "scanned", nbytes)
        if b"\x00" in raw:
            self.add_issue("unsupported-encoding", rel_label, ".pth file contains NUL byte.")
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.add_issue("unsupported-encoding", rel_label, ".pth file is not valid UTF-8.")
            return

        declared = self._target_version
        dir_minor = self._dir_minor(sp_parts)
        if declared is None:
            self.add_issue("unsupported-layout", rel_label,
                           "Target Python version is missing or unsupported for .pth semantics.")
            minor, micro = None, None
        elif dir_minor is not None and dir_minor != declared[0]:
            minor, micro = dir_minor, None  # Only Python 3.<dir_minor> reads this directory.
        else:
            minor, micro = declared

        # The epoch covers distinct CPython policies, not the inspector's runtime.
        # 3.11.* and 3.12.0-3.12.3 iterate universal-newline text without stripping BOM.
        # 3.12.4+ and 3.13+ strip UTF-8 BOM and splitlines() (gh-117802).
        # Bare 3.12 without micro is ambiguous: mark partial and scan conservatively (3.12.4+ rules).
        if minor == 12 and micro is None:
            self.add_issue(
                "unsupported-layout",
                rel_label,
                "Target Python 3.12 version omits patch level; .pth BOM and line-splitting semantics vary across 3.12.x.",
            )
        if minor == 11 or (minor == 12 and micro is not None and micro < 4):
            lines = self._pth_lines_legacy(text)
        else:
            lines = text.removeprefix("\ufeff").splitlines()

        # Rules a real interpreter could apply, given what cannot be verified from the tree.
        modern = text.removeprefix("\ufeff").splitlines()
        alternatives: list[list[str]] = []
        if dir_minor is None:  # Windows layout: the declared version is unverifiable.
            alternatives = [modern, [line.strip() for line in modern]]
        elif dir_minor == 12:
            alternatives = [modern]
        elif dir_minor >= 15:
            alternatives = [[line.strip() for line in modern]]

        dot_name = rel_parts[-1].startswith(".")
        # Dotfiles are skipped from 3.11.8/3.12.2/3.13; the patch level is only a claim.
        dot_skipped = dot_name and self._skips_dot_pth()
        chosen = [] if dot_skipped else [
            (number, line.strip() if minor is None or minor >= 15 else line.rstrip())
            for number, line in enumerate(lines, start=1)
        ]
        covered = Counter(line.strip() for _, line in chosen if line.startswith(("import ", "import\t")))
        candidates = ([lines] if dot_skipped else []) + alternatives
        for candidate in candidates:
            remaining = covered.copy()
            for number, line in enumerate(candidate, start=1):
                if not line.startswith(("import ", "import\t")):
                    continue
                key = line.strip()
                if remaining[key] > 0:
                    remaining[key] -= 1
                    continue
                covered[key] += 1
                self.add_finding(
                    "pth.version-dependent-line", "review-required", "inferred", rel_label, number, None,
                    "Line executes at startup under some CPython versions that the tree cannot rule out.",
                )

        for line_no, line_rstripped in chosen:
            if not line_rstripped.strip() or line_rstripped.startswith("#"):
                continue

            if line_rstripped.startswith(("import ", "import\t")):
                self.add_finding(
                    "pth.executable-line",
                    "review-required",
                    "inferred",
                    rel_label,
                    line_no,
                    None,
                    "Executable import statement in .pth file (runs at startup via site unless -S).",
                )
                continue

            if len(self.references) >= MAX_REFERENCES:
                if not self._reference_cap_recorded:
                    self._reference_cap_recorded = True
                    self.add_issue("inspection-limit", None, "Maximum reference count reached.")
                continue

            path_entry = line_rstripped
            containment, rel_target, early_st = self.resolve_target_reference(path_entry, sp_parts)
            if containment == "unsafe-skipped":
                rid = self.add_reference(fid, line_no, "pth-path", "unsafe-skipped", "unsafe-skipped", None)
                self.add_finding(
                    "pth.unsafe-reference",
                    "review-required",
                    "observed",
                    rel_label,
                    line_no,
                    rid,
                    ".pth entry uses an unsafe UNC, device, or malformed path.",
                )
            elif containment == "inside-root":
                res_st = early_st if early_st is not None else self.inspect_in_root_path_metadata(rel_target or "", expect_dir=True)
                rid = self.add_reference(fid, line_no, "pth-path", "inside-root", res_st, rel_target)
                self.add_finding(
                    "pth.path-reference",
                    "notice",
                    "observed",
                    rel_label,
                    line_no,
                    rid,
                    f".pth path reference inside root ({res_st}).",
                )
            else:
                rid = self.add_reference(fid, line_no, "pth-path", "outside-root-uninspected", "unknown", None)
                self.add_finding(
                    "pth.path-reference",
                    "notice",
                    "observed",
                    rel_label,
                    line_no,
                    rid,
                    ".pth path reference outside root (not inspected in v0.1).",
                )

    def inspect_posix_interpreter_symlinks(self) -> None:
        b_st, b_full, _ = self.walk_no_follow(["bin"])
        if b_st == "missing":
            return
        if b_st == "symlink-skipped":
            self.add_issue("symlink-skipped", "bin", "Skipped symlink or reparse point at bin.")
            return
        if b_st in ("access-denied", "read-failed", "filesystem-changed"):
            self.add_issue(b_st, "bin", f"Could not inspect bin ({b_st}).")
            return
        if b_st != "ok-dir" or b_full is None:
            self.add_issue("unsupported-layout", "bin", "Expected directory at bin.")
            return
        try:
            entries = self.list_directory(["bin"])
        except (OSError, PathProblem) as exc:
            code = filesystem_status(exc)
            self.add_issue(
                code if code in ("symlink-skipped", "access-denied", "filesystem-changed") else "read-failed",
                "bin",
                "Failed listing bin.",
            )
            return

        for name in entries:
            if not POSIX_INTERP_NAME_RE.match(name):
                continue
            rel_label = f"bin/{name}"
            link_status, _, st = self.walk_no_follow(["bin", name])
            if link_status in ("ok-file", "ok-dir", "missing"):
                continue
            if link_status != "symlink-skipped":
                code = link_status if link_status in ("access-denied", "filesystem-changed") else "read-failed"
                self.add_issue(code, rel_label, f"Could not inspect {rel_label} ({link_status}).")
                continue
            if st is None or not stat.S_ISLNK(st.st_mode):
                self.add_issue("symlink-skipped", rel_label, f"Skipped symlink or reparse point at {rel_label}.")
                continue
            fid = self.add_file(rel_label, "interpreter-symlink", "scanned", 0)
            try:
                raw_target = self.read_link(["bin", name])
            except (OSError, PathProblem):
                self.add_issue("read-failed", rel_label, "Could not readlink interpreter symlink.")
                continue

            containment, rel_target, early_st = self.resolve_interpreter_alias(
                *self.resolve_target_reference(raw_target, ["bin"]))
            if containment == "unsafe-skipped":
                rid = self.add_reference(fid, None, "interpreter-symlink", "unsafe-skipped", "unsafe-skipped", None)
                self.add_finding(
                    "venv.unsafe-reference",
                    "review-required",
                    "observed",
                    rel_label,
                    None,
                    rid,
                    "Interpreter symlink target uses an unsafe path form.",
                )
            elif containment == "inside-root":
                res_st = early_st if early_st is not None else self.inspect_in_root_path_metadata(rel_target or "", expect_dir=False)
                rid = self.add_reference(fid, None, "interpreter-symlink", "inside-root", res_st, rel_target)
                if res_st in ("missing", "not-a-file", "not-a-directory"):
                    self.add_finding(
                        "launcher.missing-interpreter-reference",
                        "review-required",
                        "observed",
                        rel_label,
                        None,
                        rid,
                        "In-root interpreter symlink target is missing or not a regular file.",
                    )
            else:
                self.add_reference(fid, None, "interpreter-symlink", "outside-root-uninspected", "unknown", None)

    def compare_launcher_identity(self, relative_target: str) -> bool | None:
        """Return whether a nonstandard target differs from all known interpreters."""
        status, _, target = self.walk_no_follow(relative_target.split("/"))
        if status != "ok-file" or target is None or not target.st_ino:
            return None
        known: list[tuple[int, int]] = []
        incomplete = False
        for directory in ("bin", "Scripts"):
            dir_status, _, _ = self.walk_no_follow([directory])
            if dir_status == "missing":
                continue
            if dir_status != "ok-dir":
                incomplete = True
                continue
            try:
                names = self.list_directory([directory])
            except (OSError, PathProblem):
                incomplete = True
                continue
            for name in names:
                match_name = name.lower() if IS_WIN else name
                if not (POSIX_INTERP_NAME_RE.fullmatch(match_name)
                        or match_name in ("python.exe", "pythonw.exe")):
                    continue
                state, _, candidate = self.walk_no_follow([directory, name])
                if state == "symlink-skipped":
                    try:
                        raw_target = self.read_link([directory, name])
                        containment, relative, early_st = self.resolve_target_reference(raw_target, [directory])
                        if containment == "inside-root" and relative and early_st is None:
                            state, _, candidate = self.walk_no_follow(relative.split("/"))
                            if state in ("missing", "ok-dir", "non-regular"):
                                continue  # A proven stale or non-file alias cannot match this present target.
                        elif early_st in ("missing", "not-a-directory"):
                            continue  # A proven invalid alias cannot match this present target.
                    except (OSError, PathProblem):
                        incomplete = True
                if state == "ok-file" and candidate is not None and candidate.st_ino:
                    known.append(file_identity(candidate))
                else:
                    incomplete = True
        if file_identity(target) in known:
            return False
        if incomplete or not known:
            return None
        return True

    def inspect_explicit_launchers(self) -> None:
        for raw_launcher in self.launchers:
            parts = validate_relative_launcher_arg(raw_launcher)
            assert parts is not None
            rel_label = "/".join(parts)

            ext = os.path.splitext(parts[-1])[1].lower()
            if ext in BINARY_LAUNCHER_EXTS:
                self.add_file(rel_label, "selected-launcher", "unsupported-launcher", 0)
                self.add_issue(
                    "unsupported-launcher",
                    rel_label,
                    "Binary/PE launcher format is unsupported in v0.1.",
                )
                continue

            status, raw, nbytes = self.read_regular_file_bounded(parts, rel_label)
            if status != "ok" or raw is None:
                self.add_file(rel_label, "selected-launcher", status, nbytes)
                code = status if status in ("symlink-skipped", "access-denied", "inspection-limit", "filesystem-changed") else "read-failed"
                self.add_issue(code, rel_label, f"Could not inspect launcher ({status}).")
                continue

            if b"\x00" in raw or raw.startswith(b"MZ") or raw.startswith(b"\x7fELF"):
                self.add_file(rel_label, "selected-launcher", "unsupported-launcher", nbytes)
                self.add_issue(
                    "unsupported-launcher",
                    rel_label,
                    "Binary launcher content is unsupported in v0.1.",
                )
                continue

            fid = self.add_file(rel_label, "selected-launcher", "scanned", nbytes)
            first_nl = raw.find(b"\n")
            first_line_bytes = raw if first_nl == -1 else raw[:first_nl]
            if b"\r" in first_line_bytes:
                self.add_issue("unsupported-launcher", rel_label, "CR/CRLF shebang line ending is unsupported in v0.1.")
                continue
            try:
                first_line = first_line_bytes.decode("utf-8")
            except UnicodeDecodeError:
                self.add_issue("unsupported-encoding", rel_label, "Launcher shebang line is not valid UTF-8.")
                continue

            if not first_line.startswith("#!"):
                self.add_issue("unsupported-launcher", rel_label, "Launcher does not start with a supported shebang.")
                continue

            shebang_body = first_line[2:].strip(" \t")
            if not shebang_body:
                self.add_issue("unsupported-launcher", rel_label, "Empty shebang line in launcher.")
                continue

            tokens = re.split(r"[ \t]+", shebang_body)
            interp_path = tokens[0]
            base_interp = os.path.basename(interp_path.replace("\\", "/")).lower()

            # Dynamic /usr/bin/env or shell wrappers are unsupported in v0.1
            if base_interp in ("env", "sh", "bash", "dash", "zsh", "ash", "cmd.exe", "powershell.exe", "pwsh"):
                self.add_issue(
                    "unsupported-launcher",
                    rel_label,
                    "Dynamic env or shell-wrapper shebang is unsupported in v0.1.",
                )
                continue

            direct = self.resolve_target_reference(interp_path, [])
            containment, rel_target, early_st = self.resolve_interpreter_alias(*direct)
            if containment == "unsafe-skipped":
                rid = self.add_reference(fid, 1, "launcher-shebang", "unsafe-skipped", "unsafe-skipped", None)
                self.add_finding(
                    "venv.unsafe-reference",
                    "review-required",
                    "observed",
                    rel_label,
                    1,
                    rid,
                    "Launcher shebang references an unsafe path form.",
                )
            elif containment == "inside-root":
                res_st = early_st if early_st is not None else self.inspect_in_root_path_metadata(rel_target or "", expect_dir=False)
                rid = self.add_reference(fid, 1, "launcher-shebang", "inside-root", res_st, rel_target)
                if res_st in ("missing", "not-a-file", "not-a-directory"):
                    self.add_finding(
                        "launcher.missing-interpreter-reference",
                        "review-required",
                        "observed",
                        rel_label,
                        1,
                        rid,
                        "Launcher shebang target inside root is missing or not a regular file.",
                    )
                elif res_st == "present" and rel_target:
                    directory = rel_target.split("/", 1)[0]
                    if IS_WIN:
                        directory = directory.lower()
                    if directory not in (("bin", "scripts") if IS_WIN else ("bin", "Scripts")):
                        disagreement = self.compare_launcher_identity(rel_target)
                        if disagreement is True:
                            self.add_finding(
                                "launcher.metadata-disagreement", "review-required", "observed",
                                rel_label, 1, rid,
                                "Launcher target differs from observed in-root interpreter identities.",
                            )
                        elif disagreement is None:
                            self.add_issue("unsupported-launcher", rel_label,
                                           "Launcher target identity cannot be compared with an in-root interpreter.")
            else:
                rid = self.add_reference(fid, 1, "launcher-shebang", "outside-root-uninspected", "unknown", None)
                if direct[0] == "outside-root-uninspected":  # Not an in-root alias of the base Python.
                    self.add_finding(
                        "launcher.external-interpreter-reference", "review-required", "observed",
                        rel_label, 1, rid, "Launcher shebang points outside the virtual environment.",
                    )

    def run(self) -> dict[str, object]:
        self.inspect_pyvenv_cfg()
        self.inspect_site_packages()
        self.inspect_posix_interpreter_symlinks()
        self.inspect_explicit_launchers()

        reason_codes = sorted({iss["code"] for iss in self.issues})
        complete = len(self.issues) == 0

        mismatch_rules = {
            "venv.config-contradiction",
            "launcher.missing-interpreter-reference",
            "launcher.metadata-disagreement",
        }
        has_mismatch = any(f["ruleId"] in mismatch_rules for f in self.findings)
        review_count = sum(1 for f in self.findings if f["reviewLevel"] == "review-required")
        notice_count = sum(1 for f in self.findings if f["reviewLevel"] == "notice")

        if has_mismatch:
            assessment = "mismatch"
        elif not complete or not self._cfg_valid:
            assessment = "unknown"
        else:
            assessment = "consistent-with-observed-metadata"

        if not complete:
            exit_code = 2
        elif has_mismatch or review_count > 0:
            exit_code = 1
        else:
            exit_code = 0

        return {
            "schemaVersion": SCHEMA_VERSION,
            "scopeVersion": SCOPE_VERSION,
            "policyEpoch": POLICY_EPOCH,
            "toolVersion": TOOL_VERSION,
            "target": {
                "root": self.root_arg,
                "layout": self.layout,
            },
            "files": self.files,
            "references": self.references,
            "findings": self.findings,
            "issues": self.issues,
            "assessment": assessment,
            "coverage": {
                "complete": complete,
                "reasonCodes": reason_codes,
                "exclusions": self.exclusions,
            },
            "summary": {
                "filesInspected": len(self.files),
                "referencesRecorded": len(self.references),
                "findingCount": len(self.findings),
                "reviewRequiredCount": review_count,
                "noticeCount": notice_count,
                "issueCount": len(self.issues),
            },
            "fatalError": None,
            "exitCode": exit_code,
        }


def build_fatal_report(code: str, message: str, root_arg: str | None = None) -> dict[str, object]:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "scopeVersion": SCOPE_VERSION,
        "policyEpoch": POLICY_EPOCH,
        "toolVersion": TOOL_VERSION,
        "target": {"root": root_arg, "layout": "unknown"} if root_arg is not None else None,
        "files": [],
        "references": [],
        "findings": [],
        "issues": [],
        "assessment": None,
        "coverage": {
            "complete": False,
            "reasonCodes": [code],
            "exclusions": [],
        },
        "summary": {
            "filesInspected": 0,
            "referencesRecorded": 0,
            "findingCount": 0,
            "reviewRequiredCount": 0,
            "noticeCount": 0,
            "issueCount": 0,
        },
        "fatalError": {
            "code": code,
            "message": message,
        },
        "exitCode": 3,
    }


def format_json_report(report: dict[str, object]) -> bytes:
    return (json.dumps(report, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def format_text_report(report: dict[str, object]) -> bytes:
    fatal = report.get("fatalError")
    if isinstance(fatal, dict):
        msg = f"Error ({sanitize_text(str(fatal['code']))}): {sanitize_text(str(fatal['message']))}\n"
        return msg.encode("utf-8", "backslashreplace")

    target = report["target"]
    cov = report["coverage"]
    summary = report["summary"]
    lines = [
        f"Target: {sanitize_text(str(target['root']))} (layout: {sanitize_text(str(target['layout']))})",
        f"Assessment: {sanitize_text(str(report['assessment']))}",
        f"Coverage: {'complete' if cov['complete'] else 'partial (' + ', '.join(cov['reasonCodes']) + ')'}",
        f"Policy epoch: {POLICY_EPOCH}",
        (
            f"Summary: files={summary['filesInspected']} refs={summary['referencesRecorded']} "
            f"findings={summary['findingCount']} (review={summary['reviewRequiredCount']}, notice={summary['noticeCount']}) "
            f"issues={summary['issueCount']}"
        ),
    ]
    if report["findings"]:
        lines.append("Findings:")
        for fn in report["findings"]:
            loc = sanitize_text(str(fn["path"]))
            if fn["line"] is not None:
                loc = f"{loc}:{fn['line']}"
            lines.append(f"  - [{fn['reviewLevel']}] {fn['ruleId']} {loc}: {sanitize_text(str(fn['message']))}")
    if report["issues"]:
        lines.append("Issues:")
        for iss in report["issues"]:
            loc = sanitize_text(str(iss["path"])) if iss["path"] is not None else "<global>"
            lines.append(f"  - [{iss['code']}] {loc}: {sanitize_text(str(iss['message']))}")
    return ("\n".join(lines) + "\n").encode("utf-8", "backslashreplace")


def parse_args(argv: list[str]) -> tuple[str, dict[str, object]]:
    json_mode = False
    help_flag = False
    version_flag = False
    launchers: list[str] = []
    positionals: list[str] = []
    after_dd = False

    i = 0
    while i < len(argv):
        arg = argv[i]
        if after_dd:
            positionals.append(arg)
        elif arg == "--":
            after_dd = True
        elif arg == "--json":
            if json_mode:
                return "fatal", {"json": True, "code": "invalid-arguments", "message": "Duplicate --json option."}
            json_mode = True
        elif arg == "--help":
            help_flag = True
        elif arg == "--version":
            version_flag = True
        elif arg == "--launcher":
            if i + 1 >= len(argv):
                return "fatal", {"json": json_mode, "code": "invalid-arguments", "message": "--launcher requires a relative path."}
            i += 1
            launchers.append(argv[i])
        elif arg.startswith("-"):
            return "fatal", {"json": json_mode, "code": "invalid-arguments", "message": "Unrecognized CLI option."}
        else:
            positionals.append(arg)
        i += 1

    if help_flag or version_flag:
        if (help_flag and version_flag) or json_mode or launchers or positionals or after_dd:
            return "fatal", {
                "json": json_mode,
                "code": "invalid-arguments",
                "message": "--help and --version cannot be combined with other arguments.",
            }
        return ("help" if help_flag else "version"), {}

    if len(positionals) != 1:
        return "fatal", {
            "json": json_mode,
            "code": "invalid-arguments",
            "message": "Specify exactly one virtual environment root directory.",
        }

    root_arg = positionals[0]
    if root_arg == "":
        return "fatal", {"json": json_mode, "code": "invalid-arguments", "message": "Root directory argument must not be empty."}

    if len(launchers) > MAX_LAUNCHERS:
        return "fatal", {"json": json_mode, "code": "invalid-arguments", "message": f"Too many --launcher arguments (max {MAX_LAUNCHERS})."}

    for l_arg in launchers:
        if validate_relative_launcher_arg(l_arg) is None:
            return "fatal", {
                "json": json_mode,
                "code": "invalid-arguments",
                "message": "--launcher path must be a safe relative path inside the virtual environment root.",
            }

    return "run", {"json": json_mode, "root": root_arg, "launchers": launchers}


def main(argv: list[str] | None = None) -> int:
    json_mode = False
    try:
        args = sys.argv[1:] if argv is None else list(argv)
        kind, parsed = parse_args(args)
        json_mode = bool(parsed.get("json", False))

        if kind == "help":
            return 0 if write_bytes_safe(sys.stdout, HELP_TEXT.encode("utf-8")) else 3
        if kind == "version":
            return 0 if write_bytes_safe(sys.stdout, f"pyvenvcheck {TOOL_VERSION}\n".encode("utf-8")) else 3
        if kind == "fatal":
            report = build_fatal_report(str(parsed["code"]), str(parsed["message"]))
            if json_mode:
                return 3 if write_bytes_safe(sys.stdout, format_json_report(report)) else 3
            write_bytes_safe(sys.stderr, format_text_report(report))
            return 3

        root_arg = str(parsed["root"])
        launchers = list(parsed["launchers"])

        if validate_root_lexical(root_arg) is not None:
            report = build_fatal_report("invalid-root", "Root path failed lexical safety policy.", root_arg=None)
            if json_mode:
                write_bytes_safe(sys.stdout, format_json_report(report))
            else:
                write_bytes_safe(sys.stderr, format_text_report(report))
            return 3

        root_probe = strip_trailing_root_separators(root_arg)
        try:
            root_lstat = os.lstat(root_probe)
        except OSError:
            report = build_fatal_report("invalid-root", "Target root directory does not exist or is unreadable.", root_arg=None)
            if json_mode:
                write_bytes_safe(sys.stdout, format_json_report(report))
            else:
                write_bytes_safe(sys.stderr, format_text_report(report))
            return 3

        if is_reparse_or_symlink(root_lstat) or not stat.S_ISDIR(root_lstat.st_mode):
            report = build_fatal_report("invalid-root", "Target root must be a regular non-symlink directory.", root_arg=None)
            if json_mode:
                write_bytes_safe(sys.stdout, format_json_report(report))
            else:
                write_bytes_safe(sys.stderr, format_text_report(report))
            return 3

        inspector = Inspector(root_arg, launchers)
        inspector.root_real = os.path.realpath(root_probe)
        inspector._root_identity = file_identity(root_lstat)
        report = inspector.run()

        out_bytes = format_json_report(report) if json_mode else format_text_report(report)
        if not write_bytes_safe(sys.stdout, out_bytes):
            return 3
        return int(report["exitCode"])
    except Exception:
        report = build_fatal_report("internal-error", "Unexpected internal error during inspection.")
        if json_mode:
            write_bytes_safe(sys.stdout, format_json_report(report))
        else:
            write_bytes_safe(sys.stderr, format_text_report(report))
        return 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
