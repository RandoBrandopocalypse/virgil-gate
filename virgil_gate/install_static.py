"""Static checks that run before anything is detonated.

Patterns are intentionally strict. A comment that contains ``curl | sh`` is blocked,
because install artifacts are not documentation and hidden payloads often sit in comments.
The matched text is never copied into the finding (it might be a secret or a one-time URL).
"""
from __future__ import annotations

import re
import stat
import unicodedata
import zipfile
import zlib
from pathlib import Path

from .canonical import InputError, loads_strict
from .install_limits import MAX_FILES, MAX_FINDINGS, MAX_MEMBER_BYTES, MAX_TREE_BYTES

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u2060\u00ad"), None)

# High-confidence patterns. Each rule is (code, severity, contexts, regex).
# context "text" means any decoded source file. "shell" and "command" are narrower.
_RULES: tuple[tuple[str, str, frozenset[str], re.Pattern[str]], ...] = (
    (
        "PIPE_TO_SHELL",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(
            r"(?:curl|wget|fetch)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|ash|python3?|perl|ruby|php)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PIPE_TO_SHELL",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|ash)\b", re.IGNORECASE),
    ),
    (
        "BASE64_PIPE",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(
            r"base64\b[^\n|]{0,80}(?:-d|--decode)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PROCESS_SUBSTITUTION",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(r"(?:bash|sh|zsh)\s*<\(\s*(?:curl|wget)\b", re.IGNORECASE),
    ),
    (
        "POWERSHELL_ENCODED",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(
            r"\b(?:powershell|pwsh)\b[^\n]{0,80}-e(?:nc|ncodedcommand)\b|\b(?:iex|invoke-expression)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "REVERSE_SHELL",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(
            r"/dev/tcp/|\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-e\b|\bbash\b[^\n]{0,40}-i\b",
            re.IGNORECASE,
        ),
    ),
    (
        "OS_SYSTEM",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(r"\bos\.system\s*\(|\bsubprocess\.[^\n]{0,120}shell\s*=\s*True", re.IGNORECASE),
    ),
    (
        "INLINE_CODE",
        "block",
        frozenset({"shell", "command"}),
        re.compile(r"\b(?:python3?|bash|sh|zsh|perl|ruby|node)\s+-c\b", re.IGNORECASE),
    ),
    (
        "PRIVILEGE_ESCALATION",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(
            r"\b(?:sudo|pkexec|doas)\b|\bchmod\s+[^\n;]{0,24}\+s\b|\bchmod\s+[0-7]{0,2}[4-7][0-7]{3}\b"
            r"|\bos\.set(?:e?uid|reuid|resuid|egid|regid)\s*\(|\bsetuid\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "PERSISTENCE",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(
            r"(?:\.bashrc|\.bash_profile|\.bash_login|\.zshrc|\.zprofile|\.zshenv|\.zlogin|\.profile|\.kshrc"
            r"|authorized_keys|/etc/cron|cron\.d|crontab|LaunchAgents|LaunchDaemons|systemd/user)",
            re.IGNORECASE,
        ),
    ),
    (
        "SECRET_MATERIAL",
        "block",
        frozenset({"text", "shell", "command", "python"}),
        re.compile(
            r"(?:\.aws/credentials|\.ssh/id_rsa|\.ssh/id_ed25519|/etc/shadow|/etc/sudoers|\.netrc"
            r"|BEGIN OPENSSH PRIVATE KEY|BEGIN RSA PRIVATE KEY|BEGIN PRIVATE KEY)",
            re.IGNORECASE,
        ),
    ),
    (
        "NETWORK_COMMAND",
        "block",
        frozenset({"shell", "command"}),
        re.compile(r"\b(?:curl|wget|fetch|nc|ncat|netcat|scp|ssh)\b", re.IGNORECASE),
    ),
    (
        "NETWORK_HINT",
        "review",
        frozenset({"python", "text"}),
        re.compile(
            r"\bimport\s+socket\b|\bsocket\s*\.\s*socket\s*\(|\bimport\s+urllib\b|\bimport\s+requests\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SUBPROCESS_HINT",
        "review",
        frozenset({"python", "text"}),
        re.compile(r"\bimport\s+subprocess\b|\bimport\s+ctypes\b", re.IGNORECASE),
    ),
)

_FENCE = re.compile(r"```[^\n`]*\n(.*?)```", re.DOTALL)
_SPAN = re.compile(r"`([^`\n]{1,500})`")
_EXEC_WORD = re.compile(r"\b(?:exec|eval)\s*\(", re.IGNORECASE)
_NET_IMPORT = re.compile(
    r"\b(?:import\s+(?:socket|urllib|requests|http)|from\s+(?:socket|urllib|requests|http)\b|urlopen\s*\()",
    re.IGNORECASE,
)
_DECODE_WORD = re.compile(
    r"\b(?:b64decode|b16decode|b32decode|codecs\.decode|bytes\.fromhex|base64\.decode)\b",
    re.IGNORECASE,
)
_LIFECYCLE_KEYS = ("preinstall", "install", "postinstall", "prepare")


def normalize_text(text: str) -> str:
    """Fold lookalike characters so ``ｃｕｒｌ | sh`` cannot slip past a latin-only pattern."""
    if not isinstance(text, str):
        return ""
    folded = unicodedata.normalize("NFKC", text)
    return folded.translate(_ZERO_WIDTH)


def _finding(code: str, severity: str, filename: str, line: int | None, detail: str) -> dict:
    item = {
        "source": "static",
        "severity": severity,
        "code": code,
        "detail": detail[:180],
        "path": filename[:180],
    }
    if line is not None:
        item["line"] = line
    return item


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def scan_text(text: str, *, filename: str, context: str) -> list[dict]:
    """Scan one piece of text. ``context`` is python, shell, command, or text."""
    norm = normalize_text(text)
    contexts = {context, "text"} if context in {"python", "shell"} else {context}
    if context == "command":
        contexts = {"command"}
    found: list[dict] = []
    seen: set[str] = set()
    for code, severity, rule_contexts, pattern in _RULES:
        if contexts.isdisjoint(rule_contexts):
            continue
        match = pattern.search(norm)
        if match is None or code in seen:
            continue
        seen.add(code)
        found.append(
            _finding(code, severity, filename, _line_of(norm, match.start()), f"{code} in {filename}")
        )
        if len(found) >= MAX_FINDINGS:
            return found
    if context in {"python", "text", "shell", "command"} and _EXEC_WORD.search(norm) and _DECODE_WORD.search(norm):
        if "EXEC_DECODE" not in seen:
            found.append(_finding("EXEC_DECODE", "block", filename, 1, f"EXEC_DECODE in {filename}"))
    if context in {"python", "text"} and _EXEC_WORD.search(norm) and _NET_IMPORT.search(norm):
        if "EXEC_NETWORK" not in seen:
            found.append(_finding("EXEC_NETWORK", "block", filename, 1, f"EXEC_NETWORK in {filename}"))
    return found


def scan_command(command: str) -> list[dict]:
    if not isinstance(command, str):
        return [_finding("UNSAFE_NAME", "block", "<command>", None, "command must be text")]
    return scan_text(command, filename="<command>", context="command")


def _leading_columns(line: str) -> int:
    """Width of a leading run of spaces and tabs. A tab advances to the next multiple of 4."""
    column = 0
    for char in line:
        if char == " ":
            column += 1
        elif char == "\t":
            column += 4 - (column % 4)
        else:
            break
    return column


def _indented_blocks(text: str) -> list[str]:
    """CommonMark indented code.

    A line is code when its first character sits at column 4 or later. One to
    three spaces followed by a tab reaches that column. Zero-width characters
    are removed first so they cannot hide the indent. Prose that is not indented
    this way is not extracted.
    """
    text = normalize_text(text)
    blocks: list[str] = []
    current: list[str] = []
    for line in text.splitlines():
        if line.strip(" \t") == "":
            if current:
                current.append("")
            continue
        if _leading_columns(line) >= 4:
            current.append(line.lstrip(" \t"))
            continue
        if current:
            blocks.append("\n".join(current))
            current = []
    if current:
        blocks.append("\n".join(current))
    return blocks


def scan_note_commands(text: str, *, filename: str) -> list[dict]:
    """Apply shell command rules to fenced blocks, inline spans, and a whole SKILL.md.

    Prose around those spans stays on the text rules. A skill note is what an
    agent will follow, so the command rules cover the whole file. Indented code
    uses CommonMark tab stops, after zero-width characters are stripped.
    """
    text = normalize_text(text)
    chunks: list[str] = []
    chunks.extend(match.group(1) for match in _FENCE.finditer(text))
    chunks.extend(match.group(1) for match in _SPAN.finditer(text))
    chunks.extend(_indented_blocks(text))
    base = filename.replace("\\", "/").split("/")[-1].lower()
    # SKILL.md is the instruction the agent follows, including its prose.
    # Other notes are only scanned in code spans and blocks. Prose outside
    # those blocks is not fully covered.
    if base == "skill.md":
        chunks.append(text)
    found: list[dict] = []
    seen: set[str] = set()
    for chunk in chunks:
        for item in scan_text(chunk, filename=filename, context="command"):
            code = str(item.get("code"))
            if code in seen:
                continue
            seen.add(code)
            found.append(item)
            if len(found) >= MAX_FINDINGS:
                return found
    return found


def scan_bytes(data: bytes, *, filename: str) -> list[dict]:
    """Scan file bytes. Archives and binaries are not regex-scanned as if they were source."""
    kind = sniff_kind(data, filename)
    if kind in {"archive", "binary", "unsupported-archive"}:
        return _scan_binary_needles(data, filename=filename)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", "replace")
    context = "python" if kind == "python" else "shell" if kind == "shell" else "text"
    findings = scan_text(text, filename=filename, context=context)
    if context == "text":
        findings.extend(scan_note_commands(text, filename=filename))
    if filename.replace("\\", "/").endswith(".json"):
        findings.extend(scan_json_text(text, filename=filename))
    return findings[:MAX_FINDINGS]


def _scan_binary_needles(data: bytes, *, filename: str) -> list[dict]:
    """Look for a few ASCII needles without treating compressed bytes as source code."""
    window = data[:65536]
    lowered = window.lower()
    found: list[dict] = []
    if b"curl" in lowered and (b"| sh" in lowered or b"|bash" in lowered or b"| bash" in lowered):
        found.append(_finding("PIPE_TO_SHELL", "block", filename, None, f"PIPE_TO_SHELL in {filename}"))
    if b"begin openssh private key" in lowered or b"begin rsa private key" in lowered:
        found.append(_finding("SECRET_MATERIAL", "block", filename, None, f"SECRET_MATERIAL in {filename}"))
    return found


def scan_json_text(text: str, *, filename: str) -> list[dict]:
    base = filename.replace("\\", "/").split("/")[-1]
    try:
        parsed = loads_strict(text)
    except InputError:
        if base == "package.json":
            return [_finding("NPM_PARSE", "block", filename, None, "package.json is not valid JSON")]
        return []
    if not isinstance(parsed, dict):
        return []
    scripts = parsed.get("scripts")
    if not isinstance(scripts, dict):
        return []
    found = []
    for key in _LIFECYCLE_KEYS:
        value = scripts.get(key)
        if isinstance(value, str) and value.strip():
            found.append(
                _finding("NPM_LIFECYCLE", "block", filename, None, f"npm lifecycle scripts.{key} is not empty")
            )
    return found


def sniff_kind(data: bytes, filename: str) -> str:
    """Classify bytes. Magic wins over a lying extension, so a zip renamed to ``.py`` stays an archive."""
    lower = filename.replace("\\", "/").split("/")[-1].lower()
    if lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar", ".7z")):
        return "unsupported-archive"
    if data.startswith(b"\x1f\x8b") or data.startswith(b"BZh") or data.startswith(b"7z\xbc\xaf'\x1c"):
        return "unsupported-archive"
    if data.startswith(b"PK\x03\x04") or lower.endswith((".zip", ".whl")):
        return "archive"
    if (
        data.startswith(b"\x7fELF")
        or data.startswith(b"MZ")
        or data.startswith(b"\xcf\xfa\xed\xfe")
        or data.startswith(b"\xfe\xed\xfa\xcf")
        or data.startswith(b"\xfe\xed\xfa\xce")
    ):
        return "binary"
    if b"\x00" in data[:8192]:
        return "binary"
    if lower.endswith((".exe", ".dll", ".so", ".dylib", ".bin", ".msi", ".dmg")):
        return "binary"
    head = data.split(b"\n", 1)[0][:200].decode("utf-8", "replace").lower() if data else ""
    if head.startswith("#!"):
        if "python" in head:
            return "python"
        return "shell"
    if lower.endswith(".py"):
        return "python"
    if lower.endswith((".sh", ".bash", ".zsh", ".command")):
        return "shell"
    return "text"


def bad_zip_name(name: str) -> bool:
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name:
        return True
    if name.startswith("/") or name.startswith("~"):
        return True
    if re.match(r"^[A-Za-z]:", name):
        return True
    parts = [part for part in name.split("/") if part != ""]
    if not parts:
        return True
    if any(part in {".", ".."} for part in parts):
        return True
    if any(len(part) > 180 or part.startswith("-") for part in parts):
        return True
    return False


def scan_zip(path: str | Path) -> list[dict]:
    """Read a zip/wheel in memory. Members are never extracted onto the host."""
    found: list[dict] = []
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return [_finding("ARCHIVE_UNREADABLE", "block", Path(path).name, None, "zip/wheel could not be read")]
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            return [_finding("TOO_MANY_FILES", "block", Path(path).name, None, "archive has too many members")]
        total = 0
        for info in infos:
            if info.flag_bits & 0x1:
                found.append(_finding("ENCRYPTED_ARCHIVE", "block", info.filename, None, "encrypted zip member"))
                continue
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                found.append(_finding("SYMLINK_REFUSED", "block", info.filename, None, "zip member is a symlink"))
                continue
            if bad_zip_name(info.filename):
                found.append(_finding("PATH_TRAVERSAL", "block", "archive", None, "zip member path is unsafe"))
                continue
            if info.is_dir():
                continue
            if info.file_size > MAX_MEMBER_BYTES or total + info.file_size > MAX_TREE_BYTES:
                found.append(_finding("TOO_LARGE", "block", info.filename, None, "zip member is too large"))
                break
            try:
                with zf.open(info, "r") as handle:
                    data = handle.read(MAX_MEMBER_BYTES + 1)
            except (zipfile.BadZipFile, RuntimeError, zlib.error):
                found.append(_finding("ARCHIVE_UNREADABLE", "block", info.filename, None, "zip member could not be read"))
                break
            if len(data) > MAX_MEMBER_BYTES:
                found.append(_finding("TOO_LARGE", "block", info.filename, None, "zip member expanded too far"))
                break
            total += len(data)
            member = info.filename
            found.extend(scan_bytes(data, filename=member))
            if len(found) >= MAX_FINDINGS:
                break
    return found[:MAX_FINDINGS]


def has_block(findings: list[dict]) -> bool:
    return any(item.get("severity") == "block" for item in findings)


def primary_block(findings: list[dict]) -> dict | None:
    blocks = [item for item in findings if item.get("severity") == "block"]
    if not blocks:
        return None
    order = [
        "PATH_TRAVERSAL",
        "AGENT_CONFIG",
        "PACKAGE_CONFIG",
        "INSTALLER_FILE",
        "EXEC_NETWORK",
        "MULTIPLE_PYTHON",
        "SYMLINK_REFUSED",
        "HARDLINK_REFUSED",
        "PIPE_TO_SHELL",
        "BASE64_PIPE",
        "PROCESS_SUBSTITUTION",
        "EXEC_DECODE",
        "POWERSHELL_ENCODED",
        "REVERSE_SHELL",
        "INLINE_CODE",
        "OS_SYSTEM",
        "NPM_LIFECYCLE",
        "NPM_PARSE",
        "PRIVILEGE_ESCALATION",
        "PERSISTENCE",
        "SECRET_MATERIAL",
        "NETWORK_COMMAND",
        "UNSUPPORTED_ARCHIVE",
        "UNSUPPORTED_BINARY",
        "UNKNOWN_CONTENT",
        "MIXED_EXECUTABLES",
        "ENTRYPOINT_AMBIGUOUS",
        "ENCRYPTED_ARCHIVE",
        "ARCHIVE_UNREADABLE",
        "TOO_LARGE",
        "TOO_MANY_FILES",
        "UNSAFE_NAME",
        "UNSAFE_FILE_TYPE",
        "HASH_MISMATCH",
    ]
    rank = {code: index for index, code in enumerate(order)}
    return min(blocks, key=lambda item: rank.get(str(item.get("code")), len(order)))
