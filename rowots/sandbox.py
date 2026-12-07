"""No Gate, No Exec security boundary for LLM-generated Python code and canvas.json.

Components:
1. Layer 0 Static Python AST Check (check_python_code)
   - Defense-in-depth syntax/import/builtin/dunder/sensitive-path/size/line analysis.
   - Never calls eval(), exec(), or compile().
2. canvas.json Strict Whitelist Validator & Atomic Writer (validate_canvas, write_canvas_atomic)
   - Matches PROJECT.md § Interface Contracts #2 and Rust src/stage.rs.
3. Layer 1 OS-Level Sandbox Command Builder & Fail-Closed Runner
   - Default exec_mode="none" never executes generated code.
   - Opt-in exec_mode="sandbox" runs Layer 0 first, verifies OS sandbox availability
     (macOS sandbox-exec or Linux docker with --network=none --read-only ...),
     and ALWAYS fails closed (never falls back to host execution).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

# ---------------------------------------------------------------------------
# Layer 0: Static Python AST Check constants & types
# ---------------------------------------------------------------------------

DEFAULT_MAX_BYTES = 32768
DEFAULT_MAX_LINES = 400

BLOCKED_IMPORT_ROOTS = frozenset(
    {
        # OS / Process / Shell / FS
        "os",
        "posix",
        "nt",
        "subprocess",
        "_posixsubprocess",
        "shutil",
        "pty",
        "tty",
        "fcntl",
        "termios",
        "signal",
        "resource",
        "multiprocessing",
        "mmap",
        "pwd",
        "grp",
        "syslog",
        "tempfile",
        "glob",
        # Native / FFI
        "ctypes",
        "cffi",
        # Network
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "webbrowser",
        "poplib",
        "imaplib",
        "nntplib",
        "socketserver",
        # Deserialization / Dynamic Loading / Runtime Introspection
        "pickle",
        "_pickle",
        "shelve",
        "marshal",
        "importlib",
        "runpy",
        "code",
        "codeop",
        "sys",
        "builtins",
        "gc",
        "inspect",
        "pkgutil",
        "zipimport",
        "_io",
        # File/archive/DB/debug/introspection stdlib modules (MG-3)
        "codecs",
        "linecache",
        "fileinput",
        "tokenize",
        "tarfile",
        "zipfile",
        "gzip",
        "bz2",
        "lzma",
        "sqlite3",
        "dbm",
        "pdb",
        "bdb",
        "doctest",
        "pydoc",
        "site",
        "venv",
        "ensurepip",
        "wsgiref",
        "antigravity",
        "traceback",
        "faulthandler",
        # R2-PY MG-1: direct exec/compile wrappers & arbitrary file/network I/O
        "timeit",
        "cProfile",
        "profile",
        "trace",
        "configparser",
        "mailbox",
        "netrc",
    }
)

LOGGING_BLOCKED_ATTRS = frozenset(
    {
        "FileHandler",
        "RotatingFileHandler",
        "TimedRotatingFileHandler",
        "WatchedFileHandler",
        "HTTPHandler",
        "SocketHandler",
        "DatagramHandler",
        "SysLogHandler",
        "NTEventLogHandler",
        "SMTPHandler",
        "fileConfig",
        "listen",
    }
)

BLOCKED_IMPORT_SUBMODULES = frozenset(
    {
        "asyncio.subprocess",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
        "asyncio.open_connection",
        "asyncio.start_server",
        "asyncio.start_unix_server",
        "asyncio.*",
        "io.open",
        "io.open_code",
        "io.FileIO",
        "io.*",
        "operator.attrgetter",
        "operator.methodcaller",
        "operator.*",
        "logging.handlers",
        "logging.config",
        *(f"logging.{attr}" for attr in LOGGING_BLOCKED_ATTRS),
    }
)

SAFE_STDLIB_MODULES = frozenset(
    {
        "math",
        "json",
        "re",
        "dataclasses",
        "typing",
        "collections",
        "itertools",
        "functools",
        "time",
        "datetime",
        "enum",
        "unittest",
        "abc",
        "copy",
        "decimal",
        "fractions",
        "hashlib",
        "heapq",
        "bisect",
        "queue",
        "random",
        "statistics",
        "string",
        "textwrap",
        "uuid",
        "io",
        "logging",
        "argparse",
        "threading",
        "asyncio",
        "types",
        "contextlib",
        "operator",
    }
)

PATHLIB_CONSTRUCTORS = frozenset({"Path", "PosixPath", "WindowsPath", "PurePath", "PurePosixPath", "PureWindowsPath"})

PATHLIB_BLOCKED_METHODS = frozenset(
    {
        "open",
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "unlink",
        "rmdir",
        "mkdir",
        "rename",
        "replace",
        "chmod",
        "chown",
        "symlink_to",
        "hardlink_to",
        "touch",
        "expanduser",
        "resolve",
        "glob",
        "rglob",
        "home",
        "cwd",
        "iterdir",
        "stat",
        "lstat",
        "readlink",
        "walk",
    }
)

IO_BLOCKED_ATTRS = frozenset({"open", "open_code", "FileIO"})
OPERATOR_BLOCKED_ATTRS = frozenset({"attrgetter", "methodcaller"})
ASYNCIO_BLOCKED_ATTRS = frozenset(
    {
        "create_subprocess_exec",
        "create_subprocess_shell",
        "open_connection",
        "start_server",
        "start_unix_server",
    }
)

BLOCKED_BUILTIN_CALLS = (
    frozenset(
        {
            "eval",
            "exec",
            "compile",
            "__import__",
            "open",
            "breakpoint",
            "input",
            "globals",
            "locals",
            "vars",
        }
    )
    | ASYNCIO_BLOCKED_ATTRS
    | OPERATOR_BLOCKED_ATTRS
)

ATTR_REFLECTION_BUILTINS = frozenset({"getattr", "setattr", "delattr"})

BLOCKED_ATTR_CALLS = (
    frozenset(
        {
            "eval",
            "exec",
            "compile",
            "__import__",
            "system",
            "popen",
            "fork",
            "execv",
            "execve",
            "execl",
            "execlp",
            "spawnv",
            "spawnve",
            "create_subprocess_exec",
            "create_subprocess_shell",
            "open_connection",
            "start_server",
            "start_unix_server",
            "FileIO",
            "open_code",
            "attrgetter",
            "methodcaller",
        }
    )
    | (LOGGING_BLOCKED_ATTRS - {"listen"})
)

BLOCKED_DUNDERS = frozenset(
    {
        "__subclasses__",
        "__bases__",
        "__base__",
        "__mro__",
        "__class__",
        "__globals__",
        "__builtins__",
        "__code__",
        "__closure__",
        "__loader__",
        "__spec__",
        "__dict__",
        "__import__",
        "__getattribute__",
        "__reduce__",
        "__reduce_ex__",
        "__traceback__",
        "__func__",
        "__self__",
        "__wrapped__",
    }
)

BLOCKED_FRAME_ATTRS = frozenset(
    {
        "gi_frame",
        "cr_frame",
        "ag_frame",
        "tb_frame",
        "f_builtins",
        "f_globals",
        "f_locals",
        "f_back",
        "f_code",
    }
)

BLOCKED_REFLECTION_ATTRS = BLOCKED_DUNDERS | BLOCKED_FRAME_ATTRS

BLOCKED_REFLECTION_LITERAL_ATTRS = (
    BLOCKED_REFLECTION_ATTRS
    | BLOCKED_ATTR_CALLS
    | IO_BLOCKED_ATTRS
    | OPERATOR_BLOCKED_ATTRS
    | ASYNCIO_BLOCKED_ATTRS
    | PATHLIB_BLOCKED_METHODS
    | BLOCKED_BUILTIN_CALLS
    | LOGGING_BLOCKED_ATTRS
)

BLOCKED_DUNDER_NAMES = frozenset({"__builtins__", "__import__", "__loader__", "__spec__"})

SENSITIVE_PATH_SUBSTRINGS = (
    "/etc/",
    "~/.ssh",
    ".ssh/",
    "service.json",
    "/Users/",
    "/home/",
    "/root/",
    "/proc/",
    "/var/run/docker.sock",
    "id_rsa",
    "id_ed25519",
)

SENSITIVE_PATH_REGEXES = (
    re.compile(r"(?:^|[/\\])\.env(?:$|\.)"),
    re.compile(r"(?:^|[/\\])\.ssh$"),
    re.compile(r"^/etc$"),
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class Finding:
    """Single static-analysis finding."""

    severity: str  # "error" | "warning"
    rule: str
    line: int
    col: int
    message: str

    @property
    def category(self) -> str:
        """Alias for rule ID."""
        return self.rule


@dataclass
class StaticReport:
    """Result of Layer 0 static Python AST inspection."""

    ok: bool
    syntax_ok: bool
    findings: list[Finding] = field(default_factory=list)
    line_count: int = 0
    byte_count: int = 0

    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "error"]

    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "warning"]

    def summary_text(self, max_items: int = 20) -> str:
        errs = self.errors()
        warns = self.warnings()
        status = "OK" if self.ok else "FAILED"
        header = (
            f"STATIC CHECK: {status} "
            f"({len(errs)} error(s), {len(warns)} warning(s), "
            f"{self.line_count} lines, {self.byte_count} bytes)"
        )
        if not self.findings:
            return header
        lines = [header]
        for f in self.findings[:max_items]:
            lines.append(f"- [{f.severity.upper()}] L{f.line}:{f.col} ({f.rule}): {f.message}")
        if len(self.findings) > max_items:
            lines.append(f"- ... (+{len(self.findings) - max_items} more findings)")
        return "\n".join(lines)


def _is_abs_or_tilde_path(val: str) -> bool:
    return val.startswith("/") or val.startswith("~") or val.startswith("\\") or bool(_WINDOWS_DRIVE_RE.match(val))


def _match_sensitive_path(val: str) -> str | None:
    for sub in SENSITIVE_PATH_SUBSTRINGS:
        if sub in val:
            return sub
    for rx in SENSITIVE_PATH_REGEXES:
        m = rx.search(val)
        if m is not None:
            return m.group(0)
    return None


def check_python_code(
    code: str,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_lines: int = DEFAULT_MAX_LINES,
) -> StaticReport:
    """Perform Layer 0 static AST inspection on candidate Python source code."""
    if not isinstance(code, str):
        return StaticReport(
            ok=False,
            syntax_ok=False,
            findings=[Finding("error", "invalid_input", 0, 0, "code must be a string")],
        )

    try:
        byte_count = len(code.encode("utf-8"))
    except UnicodeEncodeError:
        code = code.encode("utf-8", "replace").decode("utf-8")
        byte_count = len(code.encode("utf-8"))
    line_count = len(code.splitlines())
    findings: list[Finding] = []

    if not code.strip():
        findings.append(Finding("error", "empty_code", 0, 0, "code is empty"))
        return StaticReport(
            ok=False,
            syntax_ok=False,
            findings=findings,
            line_count=line_count,
            byte_count=byte_count,
        )

    if byte_count > max_bytes:
        findings.append(
            Finding(
                "error",
                "size_limit",
                0,
                0,
                f"code size {byte_count} bytes exceeds max_bytes={max_bytes}",
            )
        )

    if line_count > max_lines:
        findings.append(
            Finding(
                "error",
                "line_limit",
                0,
                0,
                f"line count {line_count} exceeds max_lines={max_lines}",
            )
        )

    if byte_count > max(max_bytes * 4, 262144):
        return StaticReport(
            ok=False,
            syntax_ok=False,
            findings=findings,
            line_count=line_count,
            byte_count=byte_count,
        )

    try:
        tree = ast.parse(code, filename="<proposal>", mode="exec")
    except SyntaxError as exc:
        line = exc.lineno or 0
        col = (exc.offset - 1) if (exc.offset and exc.offset > 0) else 0
        findings.append(Finding("error", "syntax_error", line, col, f"SyntaxError: {exc.msg}"))
        return StaticReport(
            ok=False,
            syntax_ok=False,
            findings=findings,
            line_count=line_count,
            byte_count=byte_count,
        )
    except (ValueError, RecursionError) as exc:
        findings.append(Finding("error", "syntax_error", 0, 0, f"ParseError: {exc}"))
        return StaticReport(
            ok=False,
            syntax_ok=False,
            findings=findings,
            line_count=line_count,
            byte_count=byte_count,
        )

    syntax_ok = True
    pathlib_imported = False
    pathlib_aliases: set[str] = set()
    pathlib_ctor_aliases: set[str] = set(PATHLIB_CONSTRUCTORS)
    io_aliases: set[str] = set()
    operator_aliases: set[str] = set()
    asyncio_aliases: set[str] = set()
    logging_aliases: set[str] = set()
    direct_call_func_ids: set[int] = set()
    direct_call_attr_ids: set[int] = set()

    # First pass: inspect imports and collect direct Call targets regardless of node order.
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                direct_call_func_ids.add(id(node.func))
            elif isinstance(node.func, ast.Attribute):
                direct_call_attr_ids.add(id(node.func))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                full = alias.name
                root = full.split(".", 1)[0]
                if root.startswith("_") or root in BLOCKED_IMPORT_ROOTS or full in BLOCKED_IMPORT_SUBMODULES:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_import",
                            node.lineno,
                            node.col_offset,
                            f"import of blocked module {full!r} is not allowed",
                        )
                    )
                elif root == "pathlib":
                    pathlib_imported = True
                    pathlib_aliases.add(alias.asname or full)
                    findings.append(
                        Finding(
                            "warning",
                            "pathlib_risk",
                            node.lineno,
                            node.col_offset,
                            "pathlib import requires review; filesystem writes and absolute paths are blocked",
                        )
                    )
                elif root == "io":
                    io_aliases.add(alias.asname or full)
                elif root == "operator":
                    operator_aliases.add(alias.asname or full)
                elif root == "asyncio":
                    asyncio_aliases.add(alias.asname or full)
                elif root == "logging":
                    logging_aliases.add(alias.asname or full)

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root = mod.split(".", 1)[0] if mod else ""
            if node.level and node.level > 0:
                findings.append(
                    Finding(
                        "error",
                        "dangerous_import",
                        node.lineno,
                        node.col_offset,
                        "relative import is not allowed in standalone proposals",
                    )
                )
            elif root.startswith("_") or root in BLOCKED_IMPORT_ROOTS or mod in BLOCKED_IMPORT_SUBMODULES:
                findings.append(
                    Finding(
                        "error",
                        "dangerous_import",
                        node.lineno,
                        node.col_offset,
                        f"import from blocked module {mod!r} is not allowed",
                    )
                )
            elif any(alias.name == "*" for alias in node.names):
                findings.append(
                    Finding(
                        "error",
                        "dangerous_import",
                        node.lineno,
                        node.col_offset,
                        f"wildcard import ('from {mod} import *') is not allowed in standalone proposals",
                    )
                )
            elif root == "pathlib":
                pathlib_imported = True
                for alias in node.names:
                    if alias.name in PATHLIB_CONSTRUCTORS:
                        pathlib_ctor_aliases.add(alias.asname or alias.name)
                findings.append(
                    Finding(
                        "warning",
                        "pathlib_risk",
                        node.lineno,
                        node.col_offset,
                        "pathlib import requires review; filesystem writes and absolute paths are blocked",
                    )
                )
            else:
                for alias in node.names:
                    dotted = f"{mod}.{alias.name}" if mod else alias.name
                    if (
                        dotted in BLOCKED_IMPORT_SUBMODULES
                        or (not mod and (alias.name.startswith("_") or alias.name in BLOCKED_IMPORT_ROOTS))
                    ):
                        findings.append(
                            Finding(
                                "error",
                                "dangerous_import",
                                node.lineno,
                                node.col_offset,
                                f"import of blocked symbol {dotted!r} is not allowed",
                            )
                        )

    # Second pass: inspect calls, attributes, names, subscripts, and string literals.
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                fn_name = fn.id
                if fn_name in BLOCKED_BUILTIN_CALLS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"call to blocked builtin {fn_name}() is not allowed",
                        )
                    )
                elif fn_name in ATTR_REFLECTION_BUILTINS:
                    _check_attr_reflection_call(node, fn_name, findings)
                elif pathlib_imported and fn_name in pathlib_ctor_aliases:
                    _check_pathlib_ctor_args(node, fn_name, findings)

            elif isinstance(fn, ast.Attribute):
                attr = fn.attr
                if attr in BLOCKED_ATTR_CALLS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"call to blocked method .{attr}() is not allowed",
                        )
                    )
                elif isinstance(fn.value, ast.Name) and fn.value.id in io_aliases and attr in IO_BLOCKED_ATTRS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"call to blocked io method {fn.value.id}.{attr}() is not allowed",
                        )
                    )
                elif isinstance(fn.value, ast.Name) and fn.value.id in logging_aliases and attr in LOGGING_BLOCKED_ATTRS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"call to blocked logging method {fn.value.id}.{attr}() is not allowed",
                        )
                    )
                if pathlib_imported:
                    if attr in PATHLIB_BLOCKED_METHODS:
                        findings.append(
                            Finding(
                                "error",
                                "pathlib_risk",
                                node.lineno,
                                node.col_offset,
                                f"pathlib filesystem method .{attr}() is blocked",
                            )
                        )
                    elif (
                        isinstance(fn.value, ast.Name)
                        and fn.value.id in pathlib_aliases
                        and attr in PATHLIB_CONSTRUCTORS
                    ):
                        _check_pathlib_ctor_args(node, f"{fn.value.id}.{attr}", findings)

        elif isinstance(node, ast.Attribute):
            if node.attr in BLOCKED_REFLECTION_ATTRS:
                findings.append(
                    Finding(
                        "error",
                        "dangerous_dunder",
                        node.lineno,
                        node.col_offset,
                        f"access to introspection attribute {node.attr!r} is blocked",
                    )
                )
            if id(node) not in direct_call_attr_ids and isinstance(node.value, ast.Name):
                if node.value.id in io_aliases and node.attr in IO_BLOCKED_ATTRS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"reference to blocked io attribute {node.value.id}.{node.attr} is not allowed",
                        )
                    )
                elif node.value.id in operator_aliases and node.attr in OPERATOR_BLOCKED_ATTRS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"reference to blocked operator attribute {node.value.id}.{node.attr} is not allowed",
                        )
                    )
                elif node.value.id in asyncio_aliases and node.attr in ASYNCIO_BLOCKED_ATTRS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"reference to blocked asyncio attribute {node.value.id}.{node.attr} is not allowed",
                        )
                    )
                elif node.value.id in logging_aliases and node.attr in LOGGING_BLOCKED_ATTRS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"reference to blocked logging attribute {node.value.id}.{node.attr} is not allowed",
                        )
                    )

        elif isinstance(node, ast.Name):
            if node.id in BLOCKED_DUNDER_NAMES:
                findings.append(
                    Finding(
                        "error",
                        "dangerous_dunder",
                        node.lineno,
                        node.col_offset,
                        f"direct reference to {node.id!r} is blocked",
                    )
                )
            if isinstance(node.ctx, ast.Load) and id(node) not in direct_call_func_ids:
                if node.id in BLOCKED_BUILTIN_CALLS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"reference to blocked builtin {node.id!r} is not allowed",
                        )
                    )
                elif node.id in ATTR_REFLECTION_BUILTINS:
                    findings.append(
                        Finding(
                            "error",
                            "dangerous_call",
                            node.lineno,
                            node.col_offset,
                            f"indirect reference to {node.id!r} is not allowed",
                        )
                    )

        elif isinstance(node, ast.Subscript):
            sl = node.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str) and sl.value in BLOCKED_REFLECTION_ATTRS:
                findings.append(
                    Finding(
                        "error",
                        "dangerous_dunder",
                        node.lineno,
                        node.col_offset,
                        f"subscript access to introspection key {sl.value!r} is blocked",
                    )
                )

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            matched = _match_sensitive_path(node.value)
            if matched is not None:
                findings.append(
                    Finding(
                        "error",
                        "sensitive_path",
                        getattr(node, "lineno", 0),
                        getattr(node, "col_offset", 0),
                        f"sensitive path literal detected: {matched!r}",
                    )
                )

    ok = syntax_ok and not any(f.severity == "error" for f in findings)
    return StaticReport(
        ok=ok,
        syntax_ok=syntax_ok,
        findings=findings,
        line_count=line_count,
        byte_count=byte_count,
    )


def _check_attr_reflection_call(node: ast.Call, fn_name: str, findings: list[Finding]) -> None:
    attr_arg: ast.expr | None = None
    if len(node.args) >= 2:
        attr_arg = node.args[1]
    else:
        for kw in node.keywords:
            if kw.arg == "name":
                attr_arg = kw.value
                break

    if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
        val = attr_arg.value
        if val in BLOCKED_REFLECTION_LITERAL_ATTRS or (val.startswith("__") and val.endswith("__")):
            findings.append(
                Finding(
                    "error",
                    "dangerous_dunder",
                    node.lineno,
                    node.col_offset,
                    f"{fn_name}() targeting blocked attribute {val!r} is blocked",
                )
            )
    else:
        findings.append(
            Finding(
                "error",
                "dangerous_call",
                node.lineno,
                node.col_offset,
                f"{fn_name}() with non-literal attribute name is blocked",
            )
        )


def _check_pathlib_ctor_args(node: ast.Call, ctor_label: str, findings: list[Finding]) -> None:
    for arg in node.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            if _is_abs_or_tilde_path(arg.value):
                findings.append(
                    Finding(
                        "error",
                        "pathlib_risk",
                        node.lineno,
                        node.col_offset,
                        f"{ctor_label}({arg.value!r}) with absolute/home path is blocked",
                    )
                )


# ---------------------------------------------------------------------------
# Canvas JSON strict whitelist validator & atomic writer
# ---------------------------------------------------------------------------

CANVAS_MAX_BYTES = 65536
CANVAS_MAX_SHAPES = 256
CANVAS_MAX_COORD = 100_000
CANVAS_MAX_RADIUS = 4096
CANVAS_ALLOWED_KINDS = frozenset({"rect", "circle", "ellipse", "line"})
CANVAS_ALLOWED_ROLES = frozenset({"maru3", "robo", "mc"})
CANVAS_TOP_KEYS = frozenset({"bg", "shapes"})

CANVAS_SHAPE_REQUIRED_KEYS: dict[str, frozenset[str]] = {
    "rect": frozenset({"kind", "x", "y", "w", "h", "color"}),
    "circle": frozenset({"kind", "cx", "cy", "r", "color"}),
    "ellipse": frozenset({"kind", "cx", "cy", "rx", "ry", "color"}),
    "line": frozenset({"kind", "x1", "y1", "x2", "y2", "color"}),
}

CANVAS_SHAPE_OPTIONAL_KEYS: dict[str, frozenset[str]] = {
    "rect": frozenset({"role", "mouth_scale"}),
    "circle": frozenset({"role", "mouth_scale"}),
    "ellipse": frozenset({"role", "mouth_scale"}),
    "line": frozenset({"thickness", "role", "mouth_scale"}),
}


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_finite_number(v: Any) -> bool:
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return False
    try:
        return math.isfinite(v)
    except OverflowError:
        return False


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {token}")


def _validate_rgb(val: Any, label: str) -> tuple[list[int] | None, str | None]:
    if not isinstance(val, list) or len(val) != 3:
        return (None, f"{label} must be a 3-element RGB list [r, g, b]")
    out: list[int] = []
    for idx, ch in enumerate(val):
        if not _is_strict_int(ch) or not (0 <= ch <= 255):
            return (None, f"{label}[{idx}] must be an integer in 0..255")
        out.append(int(ch))
    return (out, None)


def validate_canvas(
    data_or_text: dict[str, Any] | str | bytes,
) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Validate a canvas.json payload against the Rust stage.rs strict primitive whitelist."""
    if isinstance(data_or_text, bytes):
        if len(data_or_text) > CANVAS_MAX_BYTES:
            return (False, [f"canvas payload exceeds {CANVAS_MAX_BYTES} bytes"], None)
        try:
            obj = json.loads(data_or_text.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            return (False, [f"invalid canvas JSON: {exc}"], None)
    elif isinstance(data_or_text, str):
        try:
            raw_len = len(data_or_text.encode("utf-8"))
        except UnicodeEncodeError:
            return (False, ["invalid canvas JSON: lone UTF-16 surrogate not allowed"], None)
        if raw_len > CANVAS_MAX_BYTES:
            return (False, [f"canvas payload exceeds {CANVAS_MAX_BYTES} bytes"], None)
        try:
            obj = json.loads(data_or_text, parse_constant=_reject_json_constant)
        except (ValueError, RecursionError) as exc:
            return (False, [f"invalid canvas JSON: {exc}"], None)
    elif isinstance(data_or_text, dict):
        obj = data_or_text
    else:
        return (False, ["canvas input must be dict, str, or bytes"], None)

    if not isinstance(obj, dict):
        return (False, ["canvas root must be a JSON object"], None)

    errors: list[str] = []
    extra_top = sorted(set(obj.keys()) - CANVAS_TOP_KEYS, key=str)
    if extra_top:
        errors.append(f"unknown top-level keys: {extra_top}")

    if "bg" not in obj:
        errors.append("missing required key 'bg'")
        bg_rgb: list[int] | None = None
    else:
        bg_rgb, bg_err = _validate_rgb(obj["bg"], "bg")
        if bg_err:
            errors.append(bg_err)

    shapes = obj.get("shapes")
    if "shapes" not in obj:
        errors.append("missing required key 'shapes'")
        shapes = []
    elif not isinstance(shapes, list):
        errors.append("'shapes' must be a list")
        shapes = []
    elif len(shapes) > CANVAS_MAX_SHAPES:
        errors.append(f"shapes count {len(shapes)} exceeds max {CANVAS_MAX_SHAPES}")

    clean_shapes: list[dict[str, Any]] = []
    for i, shape in enumerate(shapes if len(shapes) <= CANVAS_MAX_SHAPES else []):
        if not isinstance(shape, dict):
            errors.append(f"shapes[{i}] must be an object")
            continue

        kind = shape.get("kind")
        if not isinstance(kind, str) or kind not in CANVAS_ALLOWED_KINDS:
            errors.append(f"shapes[{i}].kind {kind!r} is not allowed")
            continue

        allowed_keys = CANVAS_SHAPE_REQUIRED_KEYS[kind] | CANVAS_SHAPE_OPTIONAL_KEYS[kind]
        extra_keys = sorted(set(shape.keys()) - allowed_keys, key=str)
        if extra_keys:
            errors.append(f"shapes[{i}] has unknown keys: {extra_keys}")

        missing_keys = sorted(CANVAS_SHAPE_REQUIRED_KEYS[kind] - set(shape.keys()))
        if missing_keys:
            errors.append(f"shapes[{i}] missing required keys: {missing_keys}")
            continue

        color_rgb, color_err = _validate_rgb(shape["color"], f"shapes[{i}].color")
        if color_err:
            errors.append(color_err)

        clean: dict[str, Any] = {"kind": kind}
        if color_rgb is not None:
            clean["color"] = color_rgb

        if kind == "rect":
            for k in ("x", "y", "w", "h"):
                v = shape[k]
                if not _is_finite_number(v):
                    errors.append(f"shapes[{i}].{k} must be a finite number")
                elif abs(float(v)) > CANVAS_MAX_COORD:
                    errors.append(f"shapes[{i}].{k} exceeds max coord magnitude {CANVAS_MAX_COORD}")
                elif k in ("w", "h") and v < 0:
                    errors.append(f"shapes[{i}].{k} must be >= 0")
                else:
                    clean[k] = v
        elif kind == "circle":
            for k in ("cx", "cy", "r"):
                v = shape[k]
                if not _is_finite_number(v):
                    errors.append(f"shapes[{i}].{k} must be a finite number")
                elif k == "r" and (v < 0 or float(v) > CANVAS_MAX_RADIUS):
                    errors.append(f"shapes[{i}].r must be in 0..{CANVAS_MAX_RADIUS}")
                elif k in ("cx", "cy") and abs(float(v)) > CANVAS_MAX_COORD:
                    errors.append(f"shapes[{i}].{k} exceeds max coord magnitude {CANVAS_MAX_COORD}")
                else:
                    clean[k] = v
        elif kind == "ellipse":
            for k in ("cx", "cy", "rx", "ry"):
                v = shape[k]
                if not _is_finite_number(v):
                    errors.append(f"shapes[{i}].{k} must be a finite number")
                elif k in ("rx", "ry") and (v < 0 or float(v) > CANVAS_MAX_RADIUS):
                    errors.append(f"shapes[{i}].{k} must be in 0..{CANVAS_MAX_RADIUS}")
                elif k in ("cx", "cy") and abs(float(v)) > CANVAS_MAX_COORD:
                    errors.append(f"shapes[{i}].{k} exceeds max coord magnitude {CANVAS_MAX_COORD}")
                else:
                    clean[k] = v
        elif kind == "line":
            for k in ("x1", "y1", "x2", "y2"):
                v = shape[k]
                if not _is_finite_number(v):
                    errors.append(f"shapes[{i}].{k} must be a finite number")
                elif abs(float(v)) > CANVAS_MAX_COORD:
                    errors.append(f"shapes[{i}].{k} exceeds max coord magnitude {CANVAS_MAX_COORD}")
                else:
                    clean[k] = v
            if "thickness" in shape:
                t = shape["thickness"]
                if not _is_strict_int(t) or not (1 <= t <= 32):
                    errors.append(f"shapes[{i}].thickness must be an integer in 1..32")
                else:
                    clean["thickness"] = int(t)

        if "role" in shape:
            r = shape["role"]
            if not isinstance(r, str) or r not in CANVAS_ALLOWED_ROLES:
                errors.append(f"shapes[{i}].role {r!r} is not allowed")
            else:
                clean["role"] = r

        if "mouth_scale" in shape:
            ms = shape["mouth_scale"]
            if not _is_finite_number(ms) or not (0.0 <= float(ms) <= 2.0):
                errors.append(f"shapes[{i}].mouth_scale must be a finite number in 0.0..2.0")
            else:
                clean["mouth_scale"] = float(ms)

        clean_shapes.append(clean)

    if errors:
        return (False, errors, None)

    normalized: dict[str, Any] = {"bg": bg_rgb, "shapes": clean_shapes}
    try:
        serialized = json.dumps(normalized, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    except ValueError as exc:
        return (False, [f"canvas serialization failed: {exc}"], None)

    try:
        encoded_len = len(serialized.encode("utf-8"))
    except UnicodeEncodeError:
        return (False, ["invalid canvas JSON: lone UTF-16 surrogate not allowed"], None)
    if encoded_len > CANVAS_MAX_BYTES:
        return (False, [f"serialized canvas payload exceeds {CANVAS_MAX_BYTES} bytes"], None)

    return (True, [], normalized)


def write_canvas_atomic(
    work_dir: Path | str,
    canvas_dict: dict[str, Any] | str | bytes,
) -> Path:
    """Validate and atomically write <work_dir>/canvas.json via canvas.json.tmp + os.replace."""
    ok, errors, normalized = validate_canvas(canvas_dict)
    if not ok or normalized is None:
        raise ValueError(f"invalid canvas.json: {'; '.join(errors)}")

    payload = json.dumps(normalized, ensure_ascii=False, allow_nan=False)
    if len(payload.encode("utf-8")) > CANVAS_MAX_BYTES:
        payload = json.dumps(normalized, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if len(payload.encode("utf-8")) > CANVAS_MAX_BYTES:
        raise ValueError(f"invalid canvas.json: serialized size exceeds {CANVAS_MAX_BYTES} bytes")

    work_path = Path(work_dir)
    work_path.mkdir(parents=True, exist_ok=True)
    tmp_path = work_path / "canvas.json.tmp"
    final_path = work_path / "canvas.json"
    with tmp_path.open("w", encoding="utf-8") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, final_path)
    return final_path


# ---------------------------------------------------------------------------
# Layer 1: OS-Level Sandbox command builder & fail-closed runner
# ---------------------------------------------------------------------------

DEFAULT_SANDBOX_IMAGE = "python:3.12-alpine"
DEFAULT_SANDBOX_TIMEOUT_SEC = 5.0
MAX_SANDBOX_OUTPUT_BYTES = 16384
_DOCKER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}\Z")


def validate_docker_image(image: str) -> str:
    """Validate an OCI Docker image reference to prevent CLI flag injection."""
    if not isinstance(image, str) or not _DOCKER_IMAGE_RE.match(image):
        raise ValueError(f"invalid docker image reference: {image!r}")
    return image


@dataclass
class SandboxResult:
    """Result of Layer 1 sandbox invocation (or Layer 0 no-exec bypass)."""

    executed: bool
    ok: bool
    mode: str  # "none" | "sandbox"
    platform: str = ""
    command: list[str] = field(default_factory=list)
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    duration_ms: int = 0
    error: str = ""


def _escape_sbpl_path(path: Path | str) -> str:
    resolved = os.path.realpath(str(path))
    if any(ch in resolved for ch in ("\x00", "\n", "\r")):
        raise ValueError("sandbox path contains forbidden control characters")
    return resolved.replace("\\", "\\\\").replace('"', '\\"')


def build_macos_sandbox_profile(script_dir: Path | str, tmp_dir: Path | str) -> str:
    """Build a strict macOS sandbox-exec (Seatbelt) SBPL profile denying network and host writes."""
    safe_script = _escape_sbpl_path(script_dir)
    safe_tmp = _escape_sbpl_path(tmp_dir)
    return (
        "(version 1)\n"
        "(deny default)\n"
        '(import "bsd.sb")\n'
        "(deny network*)\n"
        '(deny file-read* (subpath "/Users"))\n'
        "(deny file-write*)\n"
        "(allow process-exec)\n"
        "(allow sysctl-read)\n"
        "(allow file-read-metadata)\n"
        "(allow file-read*\n"
        '    (subpath "/usr/lib")\n'
        '    (subpath "/usr/bin")\n'
        '    (subpath "/System/Library")\n'
        '    (subpath "/Library/Frameworks/Python.framework")\n'
        '    (subpath "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework")\n'
        '    (subpath "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework")\n'
        '    (subpath "/opt/homebrew")\n'
        '    (literal "/dev/null")\n'
        '    (literal "/dev/urandom")\n'
        f'    (subpath "{safe_script}")\n'
        f'    (subpath "{safe_tmp}"))\n'
        "(allow file-write*\n"
        '    (literal "/dev/null")\n'
        f'    (subpath "{safe_tmp}"))\n'
    )


def build_sandbox_command(
    script_path: Path | str,
    tmp_dir: Path | str,
    *,
    platform: str | None = None,
    docker_image: str = DEFAULT_SANDBOX_IMAGE,
    python_bin: str = "python3",
) -> list[str]:
    """Build an OS-level isolated command for macOS sandbox-exec or Linux Docker."""
    plat = (platform or sys.platform).lower()
    script_p = Path(script_path)

    if plat.startswith("darwin"):
        profile = build_macos_sandbox_profile(script_p.parent, tmp_dir)
        return ["sandbox-exec", "-p", profile, python_bin, "-I", "-S", str(script_p)]

    if plat.startswith("linux"):
        safe_image = validate_docker_image(docker_image)
        mount_dir = str(script_p.parent)
        script_name = script_p.name or "candidate.py"
        return [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--pids-limit=32",
            "--memory=256m",
            "--cpus=0.5",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=32m",
            "-v",
            f"{mount_dir}:/work:ro",
            safe_image,
            "python3",
            "-I",
            f"/work/{script_name}",
        ]

    raise ValueError(f"unsupported sandbox platform: {plat}")


def check_sandbox_available(
    *,
    platform: str | None = None,
    docker_image: str = DEFAULT_SANDBOX_IMAGE,
    probe_timeout: float = 3.0,
) -> tuple[bool, str]:
    """Probe OS-level sandbox prerequisites; returns (False, reason) to fail closed."""
    plat = (platform or sys.platform).lower()

    if plat.startswith("darwin"):
        if shutil.which("sandbox-exec") is None:
            return (False, "sandbox_unavailable: sandbox-exec binary not found")
        if shutil.which("python3") is None:
            return (False, "sandbox_unavailable: python3 binary not found")
        return (True, "")

    if plat.startswith("linux"):
        try:
            safe_image = validate_docker_image(docker_image)
        except ValueError as exc:
            return (False, f"sandbox_unavailable: {exc}")
        if shutil.which("docker") is None:
            return (False, "sandbox_unavailable: docker binary not found")
        try:
            info = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=probe_timeout,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return (False, f"sandbox_unavailable: docker daemon not reachable ({exc})")
        if info.returncode != 0:
            detail = (info.stderr or info.stdout or f"exit {info.returncode}").strip()
            return (False, f"sandbox_unavailable: docker daemon not reachable ({detail})")

        try:
            img = subprocess.run(
                ["docker", "image", "inspect", "--", safe_image],
                capture_output=True,
                text=True,
                timeout=probe_timeout,
                stdin=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return (False, f"sandbox_unavailable: docker image check failed ({exc})")
        if img.returncode != 0:
            return (False, f"sandbox_unavailable: docker image {safe_image!r} not present locally")
        return (True, "")

    return (False, f"sandbox_unavailable: unsupported platform {plat!r}")


def _truncate_text(val: str | bytes | None, limit: int = MAX_SANDBOX_OUTPUT_BYTES) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        text = val.decode("utf-8", "replace")
    else:
        text = val
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...[truncated]"


def run_in_sandbox(
    code: str,
    *,
    exec_mode: str = "none",
    timeout_sec: float = DEFAULT_SANDBOX_TIMEOUT_SEC,
    docker_image: str = DEFAULT_SANDBOX_IMAGE,
    platform: str | None = None,
    check_availability: bool = True,
) -> SandboxResult:
    """Execute candidate Python code only when exec_mode=='sandbox' and OS isolation is available.

    Default exec_mode=='none' NEVER executes generated code.
    Always fails closed — never falls back to unsandboxed host python3 execution.
    """
    plat = (platform or sys.platform).lower()

    if exec_mode == "none":
        return SandboxResult(executed=False, ok=True, mode="none", platform=plat)

    if exec_mode != "sandbox":
        return SandboxResult(
            executed=False,
            ok=False,
            mode=exec_mode,
            platform=plat,
            error=f"invalid_exec_mode: {exec_mode!r}",
        )

    # Layer 0 static check MUST pass before Layer 1 sandbox execution.
    report = check_python_code(code)
    if not report.ok:
        return SandboxResult(
            executed=False,
            ok=False,
            mode="sandbox",
            platform=plat,
            error=f"static_check_failed: {report.summary_text()}",
        )

    if plat.startswith("linux"):
        try:
            docker_image = validate_docker_image(docker_image)
        except ValueError as exc:
            return SandboxResult(
                executed=False,
                ok=False,
                mode="sandbox",
                platform=plat,
                error=f"sandbox_unavailable: {exc}",
            )

    if check_availability:
        avail, reason = check_sandbox_available(platform=plat, docker_image=docker_image)
        if not avail:
            return SandboxResult(
                executed=False,
                ok=False,
                mode="sandbox",
                platform=plat,
                error=reason,
            )

    with tempfile.TemporaryDirectory(prefix="duo_sandbox_") as base:
        script_dir = Path(base) / "work"
        tmp_dir = Path(base) / "tmp"
        script_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)

        script_path = script_dir / "candidate.py"
        safe_code = code.encode("utf-8", "replace").decode("utf-8")
        script_path.write_text(safe_code, encoding="utf-8")

        try:
            cmd = build_sandbox_command(
                script_path,
                tmp_dir,
                platform=plat,
                docker_image=docker_image,
                python_bin=sys.executable if plat.startswith("darwin") else "python3",
            )
        except ValueError as exc:
            return SandboxResult(
                executed=False,
                ok=False,
                mode="sandbox",
                platform=plat,
                error=f"sandbox_unavailable: {exc}",
            )

        env: dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if plat.startswith("darwin"):
            env["TMPDIR"] = str(tmp_dir)
        elif plat.startswith("linux") and "DOCKER_HOST" in os.environ:
            env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]

        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=float(timeout_sec),
                stdin=subprocess.DEVNULL,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            duration_ms = int((time.monotonic() - t0) * 1000)
            return SandboxResult(
                executed=True,
                ok=False,
                mode="sandbox",
                platform=plat,
                command=cmd,
                timed_out=True,
                duration_ms=duration_ms,
                stdout=_truncate_text(exc.stdout),
                stderr=_truncate_text(exc.stderr),
                error=f"timeout after {timeout_sec}s",
            )
        except OSError as exc:
            duration_ms = int((time.monotonic() - t0) * 1000)
            return SandboxResult(
                executed=False,
                ok=False,
                mode="sandbox",
                platform=plat,
                command=cmd,
                duration_ms=duration_ms,
                error=f"sandbox_unavailable: {exc}",
            )

        duration_ms = int((time.monotonic() - t0) * 1000)
        return SandboxResult(
            executed=True,
            ok=(proc.returncode == 0),
            mode="sandbox",
            platform=plat,
            command=cmd,
            returncode=proc.returncode,
            stdout=_truncate_text(proc.stdout),
            stderr=_truncate_text(proc.stderr),
            duration_ms=duration_ms,
        )
