"""Runtime and platform versions a codebase pins, compared with the first version that has ML-KEM / ML-DSA.

Read from `go.mod`, `.nvmrc` / `.node-version` / `engines.node`, `.java-version`, `.sdkmanrc`, Maven and Gradle
settings, `.csproj` target frameworks, `global.json`, `.tool-versions` and Dockerfile `FROM` lines. A range such as
`>=18` counts by its lower bound: that is the oldest runtime the project still allows.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .scanner import files


@dataclass(frozen=True)
class Runtime:
    name: str  # go | node | java | dotnet | openssl
    version: str
    file: str
    status: str  # ready | upgrade
    target: str
    note: str
    source: str

    @property
    def needs_action(self) -> bool:
        return self.status == "upgrade"

    @property
    def label(self) -> str:
        return str(table()[self.name]["label"])

    @property
    def action(self) -> str:
        return f"Upgrade {self.label} to {self.target} or newer: {self.note}." if self.needs_action else ""


def table() -> dict[str, dict[str, Any]]:
    data = yaml.safe_load(resources.files("pq_readiness").joinpath("runtimes.yaml").read_text())
    return dict(data["runtimes"])


def _numbers(version: str) -> tuple[int, ...]:
    numbers = tuple(int(n) for n in re.findall(r"\d+", version)[:3])
    if numbers[:1] == (1,) and len(numbers) > 1 and numbers[1] <= 8:  # Java 1.8 is Java 8
        numbers = numbers[1:]
    return numbers + (0,) * (3 - len(numbers))  # 24.7 == 24.7.0


_JAVA_IMAGES = (
    r"(?:eclipse-temurin|openjdk|amazoncorretto|ibm-semeru-runtimes|(?:azul/)?zulu-openjdk|sapmachine"
    r"|bellsoft/liberica-[\w-]+)"
)
_IMAGES = [
    ("go", re.compile(r"^(?:docker\.io/)?(?:library/)?golang:(\d+\.\d+)")),
    ("node", re.compile(r"^(?:docker\.io/)?(?:library/)?node:(\d+(?:\.\d+)*)")),
    ("java", re.compile(rf"^(?:docker\.io/)?(?:library/)?{_JAVA_IMAGES}:(\d+)")),
    ("dotnet", re.compile(r"^mcr\.microsoft\.com/dotnet/(?:sdk|aspnet|runtime|runtime-deps):(\d+\.\d+)")),
]
_TOOL_VERSIONS = {"golang": "go", "go": "go", "nodejs": "node", "node": "node", "java": "java", "dotnet": "dotnet"}


def _versions(path: Path, text: str) -> Iterator[tuple[str, str]]:
    """(runtime, version) pairs one file pins."""
    name = path.name
    if name == "go.mod":
        go = re.search(r"^go\s+(\d+\.\d+(?:\.\d+)?)", text, re.M)
        toolchain = re.search(r"^toolchain\s+go(\d+\.\d+(?:\.\d+)?)", text, re.M)
        versions = [m[1] for m in (go, toolchain) if m]
        if versions:
            yield "go", max(versions, key=_numbers)
    elif name in (".nvmrc", ".node-version"):
        if match := re.match(r"\s*v?(\d+(?:\.\d+)*)", text):
            yield "node", match[1]
    elif name == "package.json":
        engines = json.loads(text).get("engines") or {}
        if isinstance(engines, dict) and isinstance(engines.get("node"), str):
            found = re.findall(r"\d+(?:\.\d+)*", engines["node"])
            if found:
                yield "node", min(found, key=_numbers)
    elif name == ".java-version":
        if match := re.match(r"\s*(?:\w+-)?(\d+(?:\.\d+)*)", text):
            yield "java", match[1]
    elif name == ".sdkmanrc":
        if match := re.search(r"^java=(\d+(?:\.\d+)*)", text, re.M):
            yield "java", match[1]
    elif name == "pom.xml":
        tags = r"maven\.compiler\.release|maven\.compiler\.source|maven\.compiler\.target|java\.version|release"
        found = re.findall(rf"<({tags})>\s*(\d+(?:\.\d+)?)\s*</\1>", text)
        if found:
            yield "java", min((v for _, v in found), key=_numbers)
    elif name in ("build.gradle", "build.gradle.kts"):
        settings = (
            r"(?:JavaLanguageVersion\.of\(\s*|jvmToolchain\(\s*|JavaVersion\.VERSION_"
            r"|(?:source|target)Compatibility\s*=\s*['\"]?)(\d+(?:[._]\d+)?)"
        )
        found = re.findall(settings, text)
        if found:
            yield "java", min((v.replace("_", ".") for v in found), key=_numbers)
    elif name.endswith((".csproj", ".fsproj", ".vbproj")) or name == "Directory.Build.props":
        for frameworks in re.findall(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", text):
            for tfm in frameworks.split(";"):
                if match := re.fullmatch(r"\s*net(\d+\.\d+)(?:-\w+)?\s*", tfm):
                    yield "dotnet", match[1]
                elif re.fullmatch(r"\s*net(?:4\d+|coreapp\d\.\d)\s*", tfm):
                    yield "dotnet", tfm.strip()  # .NET Framework and .NET Core: no ML-KEM
    elif name == "global.json":
        sdk = (json.loads(text).get("sdk") or {}).get("version")
        if isinstance(sdk, str) and (match := re.match(r"(\d+\.\d+)", sdk)):
            yield "dotnet", match[1]
    elif name == ".tool-versions":
        for tool, version in re.findall(r"^(\S+)\s+(\S+)", text, re.M):
            runtime = _TOOL_VERSIONS.get(tool)
            if runtime and (match := re.search(r"(\d+(?:\.\d+)*)", version)):
                yield runtime, match[1]
    elif name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
        for image in re.findall(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", text, re.M | re.I):
            for runtime, pattern in _IMAGES:
                if match := pattern.match(image):
                    yield runtime, match[1]
        for version in re.findall(r"openssl-(\d+\.\d+\.\d+)\.tar\.gz|OPENSSL_VERSION[=\s]+\"?(\d+\.\d+\.\d+)", text):
            yield "openssl", next(v for v in version if v)


def _status(runtime: str, version: str) -> tuple[str, dict[str, Any]]:
    info = table()[runtime]
    if runtime == "dotnet" and not re.fullmatch(r"\d+\.\d+", version):
        return "upgrade", info
    ready = _numbers(version) >= _numbers(str(info["version"]))
    return ("ready" if ready else "upgrade"), info


def find_runtimes(root: Path, *, exclude: Sequence[str] = ()) -> list[Runtime]:
    """Each runtime version the codebase pins, once per file, with whether it has ML-KEM / ML-DSA."""
    found: dict[tuple[str, str, str], Runtime] = {}
    for path in files(root, exclude=exclude):
        try:
            pairs = list(_versions(path, path.read_text(errors="replace")))
        except ValueError, AttributeError:
            continue  # a file we can't read; the rest of the scan continues
        rel = path.relative_to(root).as_posix()
        for runtime, version in pairs:
            status, info = _status(runtime, version)
            item = Runtime(runtime, version, rel, status, str(info["version"]), str(info["note"]), str(info["source"]))
            found.setdefault((runtime, version, rel), item)
    return sorted(found.values(), key=lambda r: (r.name, r.file, _numbers(r.version)))
