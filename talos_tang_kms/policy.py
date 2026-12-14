"""Check the endpoint and the public part of a Clevis binding before using it."""

import base64
import json
from urllib.parse import urlsplit


def endpoint(value: str) -> str:
    """Match Go v0.2.1 by lowercasing the scheme and removing one trailing slash."""
    if not value.isascii() or any(c <= " " or c in "?#%\\\x7f" for c in value):
        raise ValueError("invalid character in Tang URL")
    url = urlsplit(value)
    if url.scheme not in {"http", "https"} or not url.hostname or url.username is not None:
        raise ValueError("expected an absolute HTTP(S) Tang URL without credentials")
    if url.netloc.endswith(":") or url.port == 0:  # .port also checks syntax and range
        raise ValueError("invalid Tang port")
    path = url.path.removesuffix("/")
    if path and any(part in {"", ".", ".."} for part in path.split("/")[1:]):
        raise ValueError("invalid Tang URL path")
    return url.geturl().removesuffix("/")


def _decode(field: bytes) -> bytes:
    raw = base64.urlsafe_b64decode(field + b"=" * (-len(field) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=") != field:
        raise ValueError("expected canonical, unpadded base64url")
    return raw


def check_thumbprint(value: str) -> None:
    if not isinstance(value, str) or len(value) != 43 or len(_decode(value.encode())) != 32:
        raise ValueError("expected a SHA-256 JWK thumbprint")


def _unique(pairs: list[tuple]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON key")
    return fields


def _reject_constant(_: str) -> None:
    raise ValueError("nonfinite JSON number")


def json_object(raw: bytes) -> dict:
    obj = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_reject_constant
    )
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj


def check_binding(token: bytes, url: str) -> None:
    """Constrain Clevis's pin, options and destination. Clevis authenticates the JWE."""
    header, wrapped, iv, ciphertext, tag = token.split(b".")
    if wrapped or not ciphertext or len(_decode(iv)) != 12 or len(_decode(tag)) != 16:
        raise ValueError("invalid direct-encryption JWE")
    _decode(ciphertext)

    # Match only the embedded-advertisement profile emitted by v0.2.1.
    protected = json_object(_decode(header))
    match protected:
        case {
            "alg": "ECDH-ES",
            "enc": "A256GCM",
            "kid": kid,
            "epk": dict(),
            "clevis": {"pin": "tang", "tang": {"url": target, "adv": dict(), **options}, **pins},
            **extra,
        } if not (extra or pins or options) and target == url:
            check_thumbprint(kid)
        case _:
            raise ValueError("unexpected Tang binding")
