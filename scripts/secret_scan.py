"""Repository hygiene scanner checking for committed secrets, non-empty .env.example, and absolute paths."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent

SKIP_DIRS = frozenset({".git", ".venv", "__pycache__", ".pytest_cache", "reviews", ".generated"})
SKIP_FILES = frozenset({"uv.lock", ".env"})
BINARY_SUFFIXES = frozenset({".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2"})
STRUCTURED_CONFIG_SUFFIXES = frozenset({".json", ".yaml", ".yml"})

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,})\b"
)
JWT_LITERAL_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
ABS_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]+Users[\\/]+[A-Za-z0-9._-]+|/(?:Users|home)/[A-Za-z0-9._-]+/)")
ENV_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
SECRET_KEY_NAMES = (
    "client_secret",
    "secret",
    "password",
    "token",
    "api_key",
    "secret_id",
    "private_key",
    "access_token",
    "refresh_token",
    "root_token",
)
_SECRET_KEYS_ALT = "|".join(SECRET_KEY_NAMES)
_SECRET_KEY_SET = frozenset(SECRET_KEY_NAMES)
JSON_INLINE_SECRET_RE = re.compile(
    rf'"({_SECRET_KEYS_ALT})"\s*:\s*"([^"]*)"'
)
YAML_SECRET_RE = re.compile(
    rf'^\s*(?:"({_SECRET_KEYS_ALT})"|({_SECRET_KEYS_ALT}))\s*:\s*(.+?)\s*$'
)
ALLOWED_SECRET_PLACEHOLDERS = frozenset({"unused-bearer-only-jwks", "null", "~", "''", '""'})

CONTENT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY", PRIVATE_KEY_RE),
    ("API_KEY_LITERAL", API_KEY_RE),
    ("JWT_LITERAL", JWT_LITERAL_RE),
    ("ABSOLUTE_PATH", ABS_PATH_RE),
)


@dataclass(frozen=True, slots=True)
class ScanFinding:
    relpath: str
    line: int
    rule: str
    snippet: str

    def format(self) -> str:
        return f"{self.relpath}:{self.line}:{self.rule}: {self.snippet}"


def _should_skip(path: Path, root: Path) -> bool:
    rel_parts = path.relative_to(root).parts
    if any(part in SKIP_DIRS for part in rel_parts):
        return True
    if path.name in SKIP_FILES:
        return True
    if path.suffix.lower() in BINARY_SUFFIXES:
        return True
    return False


def _iter_candidate_files(root: Path) -> list[Path]:
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files", "-co", "--exclude-standard", "-z"],
            cwd=root,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            files: list[Path] = []
            for raw_rel in proc.stdout.decode("utf-8", errors="replace").split("\0"):
                if not raw_rel:
                    continue
                p = root / raw_rel
                if p.is_file() and not _should_skip(p, root):
                    files.append(p)
            return sorted(files)
    return sorted(p for p in root.rglob("*") if p.is_file() and not _should_skip(p, root))


def _is_safe_secret_value(raw_val: Any) -> bool:
    if raw_val is None:
        return True
    if not isinstance(raw_val, str):
        return False
    val = raw_val.strip().strip('"').strip("'")
    if not val or val in ALLOWED_SECRET_PLACEHOLDERS:
        return True
    if val.startswith("$ENV://") or (val.startswith("${") and val.endswith("}")):
        return True
    return False


def _walk_structured_secrets(node: Any, in_credentials: bool = False) -> list[tuple[str, str]]:
    leaks: list[tuple[str, str]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            key_lower = key_str.lower()
            if key_lower in _SECRET_KEY_SET and isinstance(v, str) and not _is_safe_secret_value(v):
                leaks.append((key_str, v))
            elif in_credentials and key_lower == "value" and isinstance(v, str) and not _is_safe_secret_value(v):
                leaks.append(("credentials.value", v))
            elif key_lower == "credentials" and isinstance(v, list):
                leaks.extend(_walk_structured_secrets(v, in_credentials=True))
            else:
                leaks.extend(_walk_structured_secrets(v, in_credentials=False))
    elif isinstance(node, list):
        for item in node:
            leaks.extend(_walk_structured_secrets(item, in_credentials=in_credentials))
    return leaks


def _scan_structured_tree(path: Path, text: str, relpath: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    docs: list[Any] = []
    try:
        if path.suffix.lower() == ".json":
            docs = [json.loads(text)]
        else:
            docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except Exception:
        return findings

    lines = text.splitlines()
    for doc in docs:
        for key_name, secret_val in _walk_structured_secrets(doc):
            lineno = 1
            for idx, line in enumerate(lines, start=1):
                if secret_val in line and "secret-scan: ignore" not in line:
                    lineno = idx
                    break
            if "secret-scan: ignore" in (lines[lineno - 1] if lines else ""):
                continue
            findings.append(
                ScanFinding(
                    relpath,
                    lineno,
                    "CONFIG_SECRET_LITERAL",
                    f"{key_name}=<redacted>",
                )
            )
    return findings


def _is_structured_line_leak(line: str, is_json: bool) -> bool:
    if is_json:
        for match in JSON_INLINE_SECRET_RE.finditer(line):
            if not _is_safe_secret_value(match.group(2)):
                return True
        return False
    match = YAML_SECRET_RE.match(line)
    if not match:
        return False
    return not _is_safe_secret_value(match.group(3))


def _check_gitignore_and_env(root: Path) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    gitignore = root / ".gitignore"
    if not gitignore.exists():
        findings.append(ScanFinding(".gitignore", 1, "MISSING_GITIGNORE", ".gitignore file is missing"))
    else:
        lines = {line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()}
        if ".env" not in lines:
            findings.append(ScanFinding(".gitignore", 1, "ENV_NOT_IGNORED", ".gitignore must exclude .env"))

    if (root / ".git").exists():
        tracked = subprocess.run(
            ["git", "ls-files", ".env"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if tracked.returncode == 0 and tracked.stdout.strip():
            findings.append(ScanFinding(".env", 1, "TRACKED_ENV_FILE", ".env is tracked in git"))

    env_example = root / ".env.example"
    if env_example.exists():
        for lineno, raw_line in enumerate(env_example.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = ENV_ASSIGN_RE.match(stripped)
            if match and match.group(2).strip():
                findings.append(
                    ScanFinding(
                        ".env.example",
                        lineno,
                        "NON_EMPTY_ENV_EXAMPLE",
                        f"{match.group(1)} must have an empty placeholder value",
                    )
                )
    return findings


def scan_repository(root: Path = ROOT_DIR) -> list[ScanFinding]:
    """Scan repository files for committed secrets, non-empty .env.example, and absolute paths."""
    findings = _check_gitignore_and_env(root)
    for path in _iter_candidate_files(root):
        relpath = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        suffix = path.suffix.lower()
        is_structured = suffix in STRUCTURED_CONFIG_SUFFIXES
        is_json = suffix == ".json"
        flagged_lines: set[int] = set()
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "secret-scan: ignore" in line:
                continue
            for rule_name, pattern in CONTENT_RULES:
                if pattern.search(line):
                    findings.append(ScanFinding(relpath, lineno, rule_name, line.strip()[:120]))
            if is_structured and _is_structured_line_leak(line, is_json=is_json):
                flagged_lines.add(lineno)
                findings.append(ScanFinding(relpath, lineno, "CONFIG_SECRET_LITERAL", line.strip()[:120]))
        if is_structured:
            for tree_finding in _scan_structured_tree(path, text, relpath):
                if tree_finding.line not in flagged_lines:
                    findings.append(tree_finding)
    return findings


def main() -> int:
    findings = scan_repository(ROOT_DIR)
    if findings:
        for f in findings:
            print(f.format(), file=sys.stderr)
        print(f"secret_scan failed with {len(findings)} finding(s).", file=sys.stderr)
        return 1
    print("secret_scan passed: 0 secrets, 0 non-empty .env.example values, 0 absolute paths.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
