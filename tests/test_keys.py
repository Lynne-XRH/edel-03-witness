import stat
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witness import keys


def test_rfc8032_ed25519_vector_1():
    # Published interoperability vector for the empty message, RFC 8032 §7.1.
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    ))
    pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    signature = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert keys.public_hex(key) == pk
    assert keys.sign(key, b"") == signature
    assert keys.verify(pk, b"", signature)
    assert not keys.verify(pk, b"changed", signature)
    assert not keys.verify(pk, b"", keys.sign(Ed25519PrivateKey.generate(), b""))
    assert not keys.verify(pk, b"", signature.upper())
    assert not keys.verify(pk + " ", b"", signature)
    assert not keys.verify(pk, b"", None)


def test_one_private_identity_when_started_concurrently(tmp_path):
    path = tmp_path / "state" / "key"
    with ThreadPoolExecutor(max_workers=4) as pool:
        identities = [keys.public_hex(k) for k in pool.map(keys.load_or_create, [path] * 10)]
    assert set(identities) == {keys.public_hex(keys.load_or_create(path))}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.stat().st_size == 32
    assert list(path.parent.iterdir()) == [path]


def test_unsafe_key_file_is_never_replaced(tmp_path):
    path = tmp_path / "key"
    keys.load_or_create(path)
    seed = path.read_bytes()
    path.chmod(0o644)
    with pytest.raises(PermissionError):
        keys.load_or_create(path)
    assert path.read_bytes() == seed
    path.chmod(0o600)
    link = tmp_path / "alias"
    link.symlink_to(path)
    with pytest.raises(OSError):
        keys.load_or_create(link)
    path.write_bytes(seed + b"!")
    with pytest.raises(ValueError):
        keys.load_or_create(path)
    assert path.read_bytes() == seed + b"!"
