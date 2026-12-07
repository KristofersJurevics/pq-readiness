"""Scan a folder line by line with the rules."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from .rules import Rule

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "bin", "obj", ".idea"}
MAX_BYTES = 1_000_000


@dataclass(frozen=True)
class Finding:
    rule: Rule
    path: str
    line: int
    snippet: str


def files(root: Path, binary: bool = False, *, exclude: Sequence[str] = ()) -> Iterator[Path]:
    """Files under root, skipping dependency and build folders, very large files and (unless asked) binaries."""
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts) or not path.is_file():
            continue
        if any(path.relative_to(root).match(pattern) for pattern in exclude):
            continue
        if path.stat().st_size > MAX_BYTES:
            continue
        if not binary:
            with path.open("rb") as f:
                if b"\0" in f.read(8192):
                    continue
        yield path


def scan(root: Path, rules: list[Rule], *, exclude: Sequence[str] = ()) -> list[Finding]:
    findings: list[Finding] = []
    for path in files(root, exclude=exclude):
        active = [r for r in rules if r.applies_to(path)]
        if not active:
            continue
        rel = path.relative_to(root).as_posix()
        for number, text in enumerate(path.read_text(errors="replace").splitlines(), 1):
            for rule in active:
                if any(p.search(text) for p in rule.patterns):
                    findings.append(Finding(rule, rel, number, text.strip()[:160]))
    return findings


# Most urgent first: data in transit can be recorded today and decrypted later ("harvest now, decrypt later");
# long-lived keys and certificates come next; signatures can only be forged once a quantum computer exists.
URGENCY = ("key-exchange", "key", "certificate", "signature", "protocol")
URGENCY_LABEL = {
    "key-exchange": "1. Key exchange: recorded traffic can be decrypted later",
    "key": "2. Long-lived keys",
    "certificate": "3. Certificates",
    "signature": "4. Signatures",
    "protocol": "5. Protocol settings",
}
_SEVERITY = {"high": 0, "medium": 1, "low": 2}


def rank(findings: list[Finding]) -> list[Finding]:
    """Findings ordered by urgency category, then severity, then location."""
    return sorted(findings, key=lambda f: (URGENCY.index(f.rule.category), _SEVERITY[f.rule.severity], f.path, f.line))
