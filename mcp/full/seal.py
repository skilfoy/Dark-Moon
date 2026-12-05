"""Seal small secrets at rest. Stdlib only. Not a license mechanism."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path


def _key_bytes() -> bytes:
    raw = os.environ.get("DARKMOON_SECRET_KEY", "").strip()
    if raw:
        return hashlib.sha256(raw.encode("utf-8")).digest()
    path = Path(os.environ.get("DARKMOON_SECRET_FILE", "")).expanduser() if os.environ.get("DARKMOON_SECRET_FILE") else None
    if path is None:
        from api import json_storage
        path = json_storage.DATA_DIR / "full" / "secret.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        data = path.read_bytes().strip()
        if len(data) < 16:
            raise RuntimeError("secret key file is too short")
        return hashlib.sha256(data).digest()
    key = secrets.token_hex(32).encode("ascii")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key + b"\n")
    finally:
        os.close(fd)
    return hashlib.sha256(key).digest()


def _stream(key: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        block = hmac.new(key, b"stream" + nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:n])


def seal(plaintext: str) -> str:
    key = _key_bytes()
    nonce = secrets.token_bytes(16)
    raw = plaintext.encode("utf-8")
    stream = _stream(key, nonce, len(raw))
    cipher = bytes(a ^ b for a, b in zip(raw, stream))
    mac = hmac.new(key, b"mac" + nonce + cipher, hashlib.sha256).digest()
    blob = {"v": 1, "n": nonce.hex(), "c": cipher.hex(), "m": mac.hex()}
    return json.dumps(blob, separators=(",", ":"))


def open_seal(blob: str) -> str:
    key = _key_bytes()
    data = json.loads(blob)
    nonce = bytes.fromhex(data["n"])
    cipher = bytes.fromhex(data["c"])
    mac = bytes.fromhex(data["m"])
    expect = hmac.new(key, b"mac" + nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expect):
        raise ValueError("seal failed")
    stream = _stream(key, nonce, len(cipher))
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")
