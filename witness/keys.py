"""Ed25519 keys and detached signatures, encoded as lowercase hex on the wire."""

import os
from pathlib import Path
import re
import stat
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _read(path: Path) -> Ed25519PrivateKey:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
        ):
            raise PermissionError("Expected a private, owner-only file (0600 or 0400)")
        # Read at most one extra byte so oversized or truncated files fail closed.
        return Ed25519PrivateKey.from_private_bytes(os.read(fd, 33))
    finally:
        os.close(fd)


def load_or_create(path: Path) -> Ed25519PrivateKey:
    """Persist a 32-byte secret seed. Never replace an existing signing identity."""
    path = Path(path)
    try:
        return _read(path)
    except FileNotFoundError:
        pass

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Publish a complete key atomically. Only one concurrent creator can win.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".witness-") as tmp:
        os.fchmod(tmp.fileno(), 0o600)
        tmp.write(Ed25519PrivateKey.generate().private_bytes_raw())
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            pass
    return _read(path)


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


def sign(key: Ed25519PrivateKey, data: bytes) -> str:
    return key.sign(data).hex()


def verify(public_hex: str, data: bytes, signature_hex: str) -> bool:
    if (
        not isinstance(public_hex, str)
        or not re.fullmatch(r"[0-9a-f]{64}", public_hex)
        or not isinstance(signature_hex, str)
        or not re.fullmatch(r"[0-9a-f]{128}", signature_hex)
    ):
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        key.verify(bytes.fromhex(signature_hex), data)
    except (InvalidSignature, ValueError):
        return False
    return True
