from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from pq_readiness.cli import main
from pq_readiness.rules import parse_rules
from pq_readiness.scanner import scan

RULES = parse_rules(
    "- {id: rsa, title: RSA, algorithm: RSA, category: key, severity: high, files: ['*.py'], patterns: [RSA], fix: x}",
    "t.yaml",
)


def test_scan_finds_lines_and_skips_noise(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("ok\nkey = RSA.generate()\n")
    (tmp_path / "notes.txt").write_text("RSA")  # rule only applies to *.py
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.py").write_text("RSA")
    (tmp_path / "blob.py").write_bytes(b"RSA\0binary")
    [finding] = scan(tmp_path, RULES)
    assert (finding.path, finding.line, finding.snippet) == ("app.py", 2, "key = RSA.generate()")


def test_rank_puts_key_exchange_first() -> None:
    from pq_readiness.scanner import Finding, rank

    def finding(category: str, severity: str, path: str) -> Finding:
        [rule] = parse_rules(
            f"- {{id: r, title: t, algorithm: a, category: {category}, severity: {severity}, patterns: [x], fix: f}}",
            "t",
        )
        return Finding(rule, path, 1, "")

    ranked = rank(
        [finding("signature", "high", "a"), finding("key-exchange", "medium", "b"), finding("key", "high", "c")]
    )
    assert [f.path for f in ranked] == ["b", "c", "a"]


@pytest.mark.parametrize("binary", [False, True])
def test_files_exclude_relative_globs(tmp_path: Path, binary: bool) -> None:
    from pq_readiness.scanner import files

    for name in ("fixtures/skip.py", "vendor/skip.py", "keep.py", "fixtures-other/keep.py"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("example")
    assert len(list(files(tmp_path, binary=binary))) == 4
    assert [
        p.relative_to(tmp_path).as_posix() for p in files(tmp_path, binary=binary, exclude=("fixtures/*", "vendor/*"))
    ] == ["fixtures-other/keep.py", "keep.py"]


@pytest.mark.parametrize("excluded", [[], ["fixtures/*"], ["fixtures/*", "vendor/*"]])
def test_repo_excludes_all_scan_types(tmp_path: Path, capsys: pytest.CaptureFixture[str], excluded: list[str]) -> None:
    root = tmp_path / "app"
    public_key = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    for index, folder in enumerate(("fixtures", "vendor", "keep")):
        target = root / folder
        target.mkdir(parents=True)
        (target / "auth.py").write_text('jwt.encode(p, k, algorithm="RS256")\n')
        (target / "requirements.txt").write_text(f"cryptography==41.0.{index}\n")
        (target / "Dockerfile").write_text("FROM node:18\n")
        (target / "key.der").write_bytes(public_key)
    argv = ["repo", str(root)]
    for pattern in excluded:
        argv.extend(["--exclude", pattern])
    assert main(argv) == 1
    output = capsys.readouterr().out
    for folder in ("fixtures", "vendor", "keep"):
        for name in ("auth.py", "requirements.txt", "Dockerfile", "key.der"):
            assert (f"{folder}/{name}" in output) == (f"{folder}/*" not in excluded)


def test_repo_rejects_empty_exclude(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(["repo", "--exclude", ""])
    assert error.value.code == 2
    assert "exclude pattern must not be empty" in capsys.readouterr().err
