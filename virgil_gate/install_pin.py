"""Pin an install artifact to the exact bytes that will be scanned and detonated.

The copy in a private directory is what later steps read. Replacing the original path
after the copy returns does not change the fingerprint. Symlinks, hard links, and path
components that escape the tree are refused. File sha256 values are the plain digest of
the bytes (the same value ``sha256sum`` prints). A directory fingerprint is the sha256 of
a canonical manifest, because a folder is more than one file.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import shutil
import stat
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .canonical import canonical_bytes
from .install_limits import (
    MANIFEST_VERSION,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_PATH_CHARS,
    MAX_TREE_BYTES,
)
from .install_static import sniff_kind

# JSON, YAML, and TOML are not inert. Agent and package-manager config is code.
_INERT_EXTENSIONS = {".md", ".txt", ".rst", ".csv"}
_INERT_NAMES = {"LICENSE", "COPYING", "README", "NOTICE", "SKILL.md"}
_INSTALLER_NAMES = {"setup.py", "conftest.py", "sitecustomize.py", "usercustomize.py"}
_CONFIG_DIR_NAMES = {".claude", ".cursor", ".vscode", ".devcontainer"}
_DETONATIONS = (
    "python", "multiple-python", "inert", "shell", "archive", "binary", "unsupported", "mixed", "unknown",
)


def _reparse_point(path: Path) -> bool:
    """True for a Windows junction or other reparse point. False on other systems."""
    if os.name != "nt":
        return False
    checker = getattr(path, "is_junction", None)
    try:
        if callable(checker) and checker():
            return True
    except OSError:
        return True
    try:
        wintypes = ctypes.wintypes
        get_attrs = ctypes.windll.kernel32.GetFileAttributesW
        get_attrs.argtypes = [wintypes.LPCWSTR]
        get_attrs.restype = wintypes.DWORD
        attrs = get_attrs(os.fspath(path))
    except (AttributeError, OSError, ValueError):
        return False
    if attrs == 0xFFFFFFFF:
        return False
    return bool(attrs & 0x400)


class PinError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class PinnedArtifact:
    kind: str
    detonation: str
    sha256: str
    size: int
    filename: str
    staged_dir: str
    entry_rel: str | None
    manifest: list[dict]
    file_hashes: dict[str, str]
    _tmp: tempfile.TemporaryDirectory = field(repr=False)

    def cleanup(self) -> None:
        # Do not call TemporaryDirectory.cleanup(). On Python 3.10 its error
        # handler calls itself, and a directory Windows still has open becomes
        # a RecursionError instead of a retry.
        path = self._tmp.name
        last: OSError | None = None
        attempts = 40 if os.name == "nt" else 4
        pause = 0.1 if os.name == "nt" else 0.05
        for _ in range(attempts):
            if not os.path.exists(path):
                last = None
                break
            try:
                _remove_tree(path)
            except OSError as exc:
                last = exc
                time.sleep(pause)
                continue
            last = None
            break
        finalizer = getattr(self._tmp, "_finalizer", None)
        if finalizer is not None:
            finalizer.detach()
        if last is not None:
            raise last


def _make_writable(path: str) -> None:
    """Give the owner write permission, including inside a directory the sample locked."""
    try:
        info = os.lstat(path)
    except OSError:
        return
    if not stat.S_ISLNK(info.st_mode):
        try:
            os.chmod(path, stat.S_IRWXU)
        except OSError:
            return
    if not stat.S_ISDIR(info.st_mode):
        return
    try:
        names = os.listdir(path)
    except OSError:
        return
    for name in names:
        _make_writable(os.path.join(path, name))


def _remove_tree(path: str) -> None:
    """Delete a tree after restoring write permission a sample may have removed."""
    _make_writable(path)
    shutil.rmtree(path)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def manifest_sha256(manifest: list[dict]) -> str:
    # Permission bits stay on the manifest for emit. They are not part of the
    # fingerprint, so a different umask does not look like a different folder.
    hashed = [{key: value for key, value in item.items() if key != "mode"} for item in manifest]
    body = {"manifest": MANIFEST_VERSION, "files": hashed}
    return sha256_bytes(canonical_bytes(body))


def _open_flags(base: int) -> int:
    """Binary, close-on-exec flags. Windows text mode would rewrite newlines and stop at byte 0x1a."""
    flags = base
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    return flags


def _open_nofollow(path: Path, *, directory: bool) -> int | None:
    """Open path without following a final symlink. None means the caller should use the path."""
    flags = _open_flags(os.O_RDONLY)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if directory and hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        return os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PinError("SYMLINK_REFUSED", "refusing to pin a symlink; pass the real file or folder") from None
        if directory:
            return None
        raise PinError("FILE_UNREADABLE", f"cannot read {path.name}: {exc.strerror}") from None


def pin_path(path: str | Path, *, claimed_kind: str | None = None) -> PinnedArtifact:
    src = Path(path)
    if not src.exists() and not src.is_symlink():
        raise PinError("FILE_UNREADABLE", f"cannot read {src.name}: no such file")
    if src.is_symlink() or _reparse_point(src):
        raise PinError("SYMLINK_REFUSED", "refusing to pin a symlink; pass the real file or folder")
    tmp = tempfile.TemporaryDirectory(prefix="virgil-gate-")
    try:
        stage = Path(tmp.name) / "stage"
        stage.mkdir(mode=0o700)
        dir_fd = _open_nofollow(src, directory=True)
        try:
            is_dir_handle = dir_fd is not None and stat.S_ISDIR(os.fstat(dir_fd).st_mode)
            if dir_fd is not None and not is_dir_handle:
                os.close(dir_fd)
                dir_fd = None
            if is_dir_handle or (src.is_dir() and not src.is_symlink()):
                owned = dir_fd
                dir_fd = None  # _pin_tree closes the fd when it has one
                pinned = _pin_tree(src, stage, tmp, dir_fd=owned)
            elif src.is_file() and not src.is_symlink():
                if dir_fd is not None:
                    os.close(dir_fd)
                    dir_fd = None
                pinned = _pin_file(src, stage, tmp)
            else:
                raise PinError("UNSAFE_FILE_TYPE", "only a regular file or a folder can be pinned")
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
    except Exception:
        tmp.cleanup()
        raise
    if claimed_kind is not None and claimed_kind != pinned.kind:
        pinned.cleanup()
        raise PinError(
            "KIND_MISMATCH",
            f"this artifact looks like {pinned.kind}, not {claimed_kind}",
        )
    if pinned.detonation not in _DETONATIONS:
        pinned.cleanup()
        raise PinError("UNKNOWN_CONTENT", "unhandled artifact kind")
    return pinned


def _pin_file(src: Path, stage: Path, tmp: tempfile.TemporaryDirectory) -> PinnedArtifact:
    filename = _safe_basename(src.name)
    data = _read_regular(src)
    dest = stage / filename
    _write_exclusive(dest, data)
    digest = sha256_bytes(data)
    kind_sniff = sniff_kind(data, filename)
    detonation, entry = _detonation_for([(filename, data, kind_sniff)])
    kind = _public_kind(detonation, folder=False)
    return PinnedArtifact(
        kind=kind,
        detonation=detonation,
        sha256=digest,
        size=len(data),
        filename=filename,
        staged_dir=str(stage),
        entry_rel=entry,
        manifest=[{"path": filename, "sha256": digest, "size": len(data)}],
        file_hashes={filename: digest},
        _tmp=tmp,
    )


def _pin_tree(src: Path, stage: Path, tmp: tempfile.TemporaryDirectory, *, dir_fd: int | None = None) -> PinnedArtifact:
    records: list[tuple[str, bytes, str]] = []
    directories: list[dict] = []
    total = 0
    try:
        walked = _walk_from_fd(dir_fd) if dir_fd is not None else _walk_tree(src)
        for rel, data, mode in walked:
            if data is None:
                directories.append({"path": rel, "kind": "dir", "sha256": None, "size": 0, "mode": mode})
                continue
            total += len(data)
            if total > MAX_TREE_BYTES:
                raise PinError("TOO_LARGE", "folder is larger than the install gate allows")
            dest = stage / rel
            if _escapes(stage, dest):
                raise PinError("PATH_TRAVERSAL", "folder member escapes the folder")
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(dest.parent, 0o700)
            _write_exclusive(dest, data)
            records.append((rel, data, sniff_kind(data, rel)))
            directories.append(
                {"path": rel, "kind": "file", "sha256": sha256_bytes(data), "size": len(data), "mode": mode}
            )
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    if not records and not directories:
        raise PinError("UNKNOWN_CONTENT", "folder is empty")
    records.sort(key=lambda item: item[0])
    manifest = sorted(directories, key=lambda item: item["path"])
    detonation, entry = _detonation_for(records)
    return PinnedArtifact(
        kind="skill-folder",
        detonation=detonation,
        sha256=manifest_sha256(manifest),
        size=total,
        filename=_safe_basename(src.name),
        staged_dir=str(stage),
        entry_rel=entry,
        manifest=manifest,
        file_hashes={item["path"]: item["sha256"] for item in manifest if item.get("kind") == "file"},
        _tmp=tmp,
    )


def _read_all(fd: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_FILE_BYTES:
            raise PinError("TOO_LARGE", "file is larger than the install gate allows")
        chunks.append(chunk)
    return b"".join(chunks)


def _walk_from_fd(dir_fd: int):
    """Walk a directory fd so a symlink swapped in for the original folder is not followed."""
    count = 0
    for dirpath, dirnames, filenames, fd in os.fwalk(dir_fd=dir_fd, follow_symlinks=False):
        dirnames.sort()
        filenames.sort()
        for dirname in dirnames:
            _reject_name(dirname)
            flags = _open_flags(os.O_RDONLY)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            if hasattr(os, "O_DIRECTORY"):
                flags |= os.O_DIRECTORY
            try:
                sub = os.open(dirname, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PinError("SYMLINK_REFUSED", "refusing a symlink inside the folder") from None
                raise PinError("FILE_UNREADABLE", f"cannot read {dirname}: {exc.strerror}") from None
            os.close(sub)
        rel_dir = dirpath.replace("\\", "/").strip("/")
        while rel_dir.startswith("./"):
            rel_dir = rel_dir[2:]
        if rel_dir == ".":
            rel_dir = ""
        if rel_dir:
            yield rel_dir + "/", None, stat.S_IMODE(os.fstat(fd).st_mode)
        for filename in list(filenames):
            _reject_name(filename)
            flags = _open_flags(os.O_RDONLY)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                file_fd = os.open(filename, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PinError("SYMLINK_REFUSED", "refusing a symlink inside the folder") from None
                raise PinError("FILE_UNREADABLE", f"cannot read {filename}: {exc.strerror}") from None
            try:
                st = os.fstat(file_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PinError("UNSAFE_FILE_TYPE", "only regular files can be pinned")
                if st.st_nlink > 1:
                    raise PinError("HARDLINK_REFUSED", "refusing a hard link; the same bytes could also live elsewhere")
                data = _read_all(file_fd)
            finally:
                os.close(file_fd)
            count += 1
            if count > MAX_FILES:
                raise PinError("TOO_MANY_FILES", "folder has too many files")
            rel = filename if not rel_dir else f"{rel_dir}/{filename}"
            if ".." in rel.split("/") or len(rel) > MAX_PATH_CHARS:
                raise PinError("PATH_TRAVERSAL", "folder member escapes the folder")
            yield rel, data, stat.S_IMODE(st.st_mode)


def _walk_tree(src: Path):
    count = 0
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames.sort()
        filenames.sort()
        kept: list[str] = []
        for dirname in dirnames:
            _reject_name(dirname)
            child = Path(dirpath) / dirname
            if child.is_symlink() or _reparse_point(child):
                raise PinError("SYMLINK_REFUSED", "refusing a symlink inside the folder")
            kept.append(dirname)
        dirnames[:] = kept
        rel_dir = Path(dirpath).relative_to(src).as_posix()
        if rel_dir not in {".", ""}:
            yield rel_dir + "/", None, stat.S_IMODE(Path(dirpath).lstat().st_mode)
        for filename in filenames:
            _reject_name(filename)
            child = Path(dirpath) / filename
            if _reparse_point(child):
                raise PinError("SYMLINK_REFUSED", "refusing a reparse point inside the folder")
            rel = child.relative_to(src).as_posix()
            if ".." in rel.split("/") or rel.startswith("/"):
                raise PinError("PATH_TRAVERSAL", "folder member escapes the folder")
            if len(rel) > MAX_PATH_CHARS:
                raise PinError("UNSAFE_NAME", "path inside the folder is too long")
            data = _read_regular(child)
            count += 1
            if count > MAX_FILES:
                raise PinError("TOO_MANY_FILES", "folder has too many files")
            yield rel, data, stat.S_IMODE(child.lstat().st_mode)


def _read_regular(path: Path) -> bytes:
    if path.is_symlink() or _reparse_point(path):
        raise PinError("SYMLINK_REFUSED", "refusing to read a symlink")
    before = path.lstat()
    flags = _open_flags(os.O_RDONLY)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        # ELOOP is what O_NOFOLLOW raises when the final component is a symlink.
        if exc.errno == errno.ELOOP:
            raise PinError("SYMLINK_REFUSED", "refusing to read a symlink") from None
        raise PinError("FILE_UNREADABLE", f"cannot read {path.name}: {exc.strerror}") from None
    try:
        st = os.fstat(fd)
        if not hasattr(os, "O_NOFOLLOW") and (before.st_dev, before.st_ino) != (st.st_dev, st.st_ino):
            raise PinError("SYMLINK_REFUSED", "the file changed between the name check and the read")
        if _reparse_point(path):
            raise PinError("SYMLINK_REFUSED", "refusing a reparse point")
        if not stat.S_ISREG(st.st_mode):
            raise PinError("UNSAFE_FILE_TYPE", "only regular files can be pinned")
        if st.st_nlink > 1:
            raise PinError("HARDLINK_REFUSED", "refusing a hard link; the same bytes could also live elsewhere")
        if st.st_size > MAX_FILE_BYTES:
            raise PinError("TOO_LARGE", "file is larger than the install gate allows")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise PinError("TOO_LARGE", "file is larger than the install gate allows")
            chunks.append(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)
    return data


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = _open_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise PinError("FILE_UNREADABLE", "could not finish writing the pinned copy")
            view = view[written:]
    finally:
        os.close(fd)


def _safe_basename(name: str) -> str:
    base = Path(name).name
    _reject_name(base)
    if base in {".", ".."}:
        raise PinError("UNSAFE_NAME", "refusing a file name of . or ..")
    return base


def _reject_name(name: str) -> None:
    if not name or name in {".", ".."}:
        raise PinError("UNSAFE_NAME", "refusing an empty or dotted path component")
    if any(ord(ch) < 32 or ch in {"/", "\\", "\x00"} for ch in name):
        raise PinError("UNSAFE_NAME", "refusing a file name with a separator or control character")
    if name.startswith("-"):
        raise PinError("UNSAFE_NAME", "refusing a file name that starts with -")
    if len(name) > MAX_PATH_CHARS:
        raise PinError("UNSAFE_NAME", "file name is too long")


def _escapes(root: Path, child: Path) -> bool:
    try:
        child.resolve().relative_to(root.resolve())
    except ValueError:
        return True
    return False


def _public_kind(detonation: str, *, folder: bool) -> str:
    if folder:
        return "skill-folder"
    if detonation == "archive":
        return "archive"
    if detonation == "binary":
        return "binary"
    if detonation == "unsupported":
        return "unsupported"
    return "file"


def _detonation_for(records: list[tuple[str, bytes, str]]) -> tuple[str, str | None]:
    if not records:
        return "unknown", None
    kinds = [kind for _rel, _data, kind in records]
    if any(kind == "unsupported-archive" for kind in kinds):
        return "unsupported", None
    if any(kind == "binary" for kind in kinds):
        return "binary", None
    if any(kind == "archive" for kind in kinds):
        return "archive", None
    labeled = [(rel, _label_text(rel, kind)) for rel, _data, kind in records]
    labels = [label for _rel, label in labeled]
    if any(label == "unknown" for label in labels):
        return "unknown", None
    exec_labels = {label for label in labels if label in {"python", "shell"}}
    if exec_labels == {"python", "shell"}:
        return "mixed", None
    if exec_labels == {"shell"}:
        shells = [rel for rel, label in labeled if label == "shell"]
        if len(shells) != 1:
            return "mixed", None
        return "shell", shells[0]
    if exec_labels == {"python"}:
        py = [rel for rel, label in labeled if label == "python"]
        # One entrypoint must not stand in for the other Python files.
        if len(py) != 1:
            return "multiple-python", None
        return "python", py[0]
    if labels and all(label == "inert" for label in labels):
        return "inert", None
    return "unknown", None


def _package_text_name(base: str) -> bool:
    lower = base.lower()
    if lower in {"requirements.txt", "constraints.txt"}:
        return True
    if lower.startswith("requirements-") and lower.endswith(".txt"):
        return True
    if lower.startswith("constraints-") and lower.endswith(".txt"):
        return True
    return False


def _label_text(rel: str, sniff: str) -> str:
    if sniff in {"python", "shell", "archive", "binary", "unsupported-archive"}:
        return "python" if sniff == "python" else "shell" if sniff == "shell" else sniff
    base = rel.split("/")[-1]
    ext = Path(base).suffix.lower()
    if _package_text_name(base):
        return "unknown"
    if base in _INERT_NAMES or ext in _INERT_EXTENSIONS:
        return "inert"
    return "unknown"


def config_blocks(paths: list[str]) -> list[tuple[str, str]]:
    """Paths that are agent, IDE, or package-manager config, or installer entrypoints."""
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for rel in paths:
        norm = rel.replace("\\", "/").lower()
        parts = [part for part in norm.split("/") if part]
        base = parts[-1] if parts else ""
        code = None
        if base.endswith(".pth") or base in _INSTALLER_NAMES:
            code = "INSTALLER_FILE"
        elif base in {".mcp.json", ".yarnrc.yml"} or any(part in _CONFIG_DIR_NAMES for part in parts):
            code = "AGENT_CONFIG"
        elif norm.startswith(".github/workflows/") or "/.github/workflows/" in f"/{norm}":
            code = "AGENT_CONFIG"
        elif base in {"package.json", "pyproject.toml"} or _package_text_name(base):
            code = "PACKAGE_CONFIG"
        if code and code not in seen:
            seen.add(code)
            found.append((code, rel))
    return found


def staged_bytes(pinned: PinnedArtifact, rel: str) -> bytes:
    """Read one pinned file back. Refuses symlinks and reports a mutation if the digest moved."""
    if rel not in pinned.file_hashes:
        raise PinError("PATH_TRAVERSAL", "that path is not part of the pinned artifact")
    path = Path(pinned.staged_dir) / rel
    data = _read_regular(path)
    if sha256_bytes(data) != pinned.file_hashes[rel]:
        raise PinError("ARTIFACT_MUTATED", "pinned bytes changed before they were scanned")
    return data


def originals_problem(pinned: PinnedArtifact) -> str | None:
    """Re-read the pinned bytes. A change, a new symlink, or a new hard link is a block."""
    root = Path(pinned.staged_dir)
    for rel, digest in pinned.file_hashes.items():
        path = root / rel
        if not path.exists() and not path.is_symlink():
            return "ARTIFACT_MUTATED"
        if path.is_symlink():
            return "SYMLINK_REFUSED"
        try:
            st = path.lstat()
        except OSError:
            return "ARTIFACT_MUTATED"
        if not stat.S_ISREG(st.st_mode):
            return "UNSAFE_FILE_TYPE"
        if st.st_nlink > 1:
            return "HARDLINK_REFUSED"
        try:
            data = _read_regular(path)
        except PinError as exc:
            return exc.code
        if sha256_bytes(data) != digest:
            return "ARTIFACT_MUTATED"
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in list(dirnames) + list(filenames):
            if (Path(dirpath) / name).is_symlink():
                return "SYMLINK_REFUSED"
    return None
