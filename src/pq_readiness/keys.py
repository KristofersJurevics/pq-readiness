"""Inventory of keys and certificates stored in a codebase: what each one is, never what it contains.

Finds PEM blocks, DER files, OpenSSH public keys and JWK / JWKS documents and reads their algorithm, size or curve
and, for certificates, the expiry. A private key in a repository is a leak and is reported as one. Only metadata is
kept: no key bytes, no fingerprints.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from .certs import QUANTUM_VULNERABLE, describe_key, display_name
from .scanner import files

PRIVATE = "private key"
PUBLIC = "public key"
CERTIFICATE = "certificate"

_DER_SUFFIXES = {".der", ".cer", ".crt", ".key", ".p8", ".pk8", ".pub"}
_JWK_SUFFIXES = {".json", ".jwk", ".jwks"}
_PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n([A-Za-z0-9+/=\s:,\-]+?)-----END \1-----")
# An OpenSSH public key line, optionally after authorized_keys options; the base64 body must look real.
_SSH_PUBLIC = re.compile(
    rb"^(?:[^\s#]\S*\s+)?((?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+|sk-\S+)\s+AAAA[A-Za-z0-9+/]{40,}={0,2})(?:\s|$)",
    re.M,
)
_JWK_CURVES = {"P-256": "P-256", "P-384": "P-384", "P-521": "P-521", "secp256k1": "secp256k1"}


@dataclass(frozen=True)
class KeyItem:
    path: str
    kind: str  # private key | public key | certificate
    algorithm: str  # RSA, ECDSA, Ed25519, …, or "unknown" when it can't be read
    detail: str  # "2048 bits", "P-256", "encrypted", …
    expires: date | None = None
    subject: str = ""
    readable: bool = True

    @property
    def leak(self) -> bool:
        return self.kind == PRIVATE

    @property
    def quantum_vulnerable(self) -> bool:
        return self.algorithm in QUANTUM_VULNERABLE

    @property
    def severity(self) -> str:
        return "high" if self.leak else "low"

    @property
    def key(self) -> str:
        return f"{self.algorithm} {self.detail}".strip()

    @property
    def label(self) -> str:
        """One line for reports: kind, key, subject and expiry; never key material."""
        parts = [self.kind, self.key]
        if self.subject:
            parts.append(self.subject)
        if self.expires:
            parts.append(f"expires {self.expires.isoformat()}")
        return "  ".join(parts)


LEAK_FIX = "A private key in a repository is a leak: remove it from the code and the history, then rotate it."


def _from_object(path: str, kind: str, key: object) -> KeyItem:
    algorithm, detail = describe_key(key)
    return KeyItem(path, kind, algorithm, detail)


def _from_certificate(path: str, cert: x509.Certificate) -> KeyItem:
    algorithm, detail = describe_key(cert.public_key())
    return KeyItem(path, CERTIFICATE, algorithm, detail, cert.not_valid_after_utc.date(), display_name(cert.subject))


def _pem_block(path: str, label: str, block: bytes) -> KeyItem | None:
    if label == "CERTIFICATE":
        return _from_certificate(path, x509.load_pem_x509_certificate(block))
    if label.endswith("PRIVATE KEY"):
        if label == "ENCRYPTED PRIVATE KEY" or b"Proc-Type: 4,ENCRYPTED" in block:
            return KeyItem(path, PRIVATE, "unknown", "encrypted", readable=False)
        if label == "OPENSSH PRIVATE KEY":
            return _from_object(path, PRIVATE, serialization.load_ssh_private_key(block, password=None))
        return _from_object(path, PRIVATE, serialization.load_pem_private_key(block, password=None))
    if label.endswith("PUBLIC KEY"):
        return _from_object(path, PUBLIC, serialization.load_pem_public_key(block))
    return None  # parameters, CSRs and other blocks are not keys


def _pem(path: str, data: bytes) -> Iterator[KeyItem]:
    for match in _PEM.finditer(data):
        label = match[1].decode()
        try:
            item = _pem_block(path, label, match[0])
        except TypeError:  # a password is needed
            item = KeyItem(path, PRIVATE, "unknown", "encrypted", readable=False)
        except ValueError, UnsupportedAlgorithm:
            kind = PRIVATE if "PRIVATE" in label else CERTIFICATE if label == "CERTIFICATE" else PUBLIC
            item = KeyItem(path, kind, "unknown", "unreadable", readable=False)
        if item:
            yield item


def _ssh_public(path: str, data: bytes) -> Iterator[KeyItem]:
    for match in _SSH_PUBLIC.finditer(data):
        try:
            yield _from_object(path, PUBLIC, serialization.load_ssh_public_key(match[1]))
        except ValueError, UnsupportedAlgorithm:
            kind = match[1].split()[0].decode()
            yield KeyItem(path, PUBLIC, "unknown", kind, readable=False)


def _der(path: str, data: bytes) -> Iterator[KeyItem]:
    try:
        yield _from_certificate(path, x509.load_der_x509_certificate(data))
        return
    except ValueError:
        pass
    for kind, load in (
        (PRIVATE, lambda: serialization.load_der_private_key(data, password=None)),
        (PUBLIC, lambda: serialization.load_der_public_key(data)),
    ):
        try:
            yield _from_object(path, kind, load())
            return
        except TypeError:  # encrypted private key
            yield KeyItem(path, PRIVATE, "unknown", "encrypted", readable=False)
            return
        except ValueError, UnsupportedAlgorithm:
            continue


def _b64_bits(value: str) -> int:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return len(raw.lstrip(b"\0")) * 8


def _jwk(path: str, jwk: dict[str, Any]) -> KeyItem | None:
    kty = jwk.get("kty")
    kind = PRIVATE if "d" in jwk or "p" in jwk else PUBLIC
    if kty == "RSA" and isinstance(jwk.get("n"), str):
        bits = _b64_bits(jwk["n"])
        return KeyItem(path, kind, "RSA", f"{(bits + 7) // 8 * 8} bits")
    if kty == "EC":
        return KeyItem(path, kind, "ECDSA", _JWK_CURVES.get(str(jwk.get("crv")), str(jwk.get("crv", "?"))))
    if kty == "OKP":
        crv = str(jwk.get("crv", "?"))
        return KeyItem(path, kind, crv, {"Ed25519": "255 bits", "X25519": "255 bits"}.get(crv, "448 bits"))
    if kty in ("AKP", "ML-DSA", "ML-KEM") or str(jwk.get("alg", "")).startswith(("ML-DSA", "ML-KEM")):
        return KeyItem(path, kind, str(jwk.get("alg") or kty), "")
    return None  # symmetric ("oct") keys and anything unknown


def _jwks(path: str, data: bytes) -> Iterator[KeyItem]:
    if b'"kty"' not in data:
        return
    try:
        document = json.loads(data)
    except ValueError:
        return
    keys = document.get("keys") if isinstance(document, dict) and "keys" in document else [document]
    for jwk in keys if isinstance(keys, list) else []:
        if isinstance(jwk, dict) and (item := _jwk(path, jwk)):
            yield item


def _items(path: Path, rel: str) -> Iterator[KeyItem]:
    data = path.read_bytes()
    suffix = path.suffix.lower()
    if b"-----BEGIN " in data:
        yield from _pem(rel, data)
    elif suffix in _JWK_SUFFIXES:
        yield from _jwks(rel, data)
    elif b"\0" in data[:8192] or (suffix in _DER_SUFFIXES and data[:1] == b"\x30"):
        if suffix in _DER_SUFFIXES:
            yield from _der(rel, data)
    else:
        yield from _ssh_public(rel, data)


def find_keys(root: Path, *, exclude: Sequence[str] = ()) -> list[KeyItem]:
    """Every key and certificate stored under root, sorted by path."""
    found: list[KeyItem] = []
    for path in files(root, binary=True, exclude=exclude):
        try:
            found += _items(path, path.relative_to(root).as_posix())
        except OSError:
            continue
    return found
