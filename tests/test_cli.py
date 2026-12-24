import json
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witness.engine import Session
from witness.keys import public_hex


def cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "witness", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True, encoding="utf-8", timeout=15,
    )


@pytest.fixture
def signed_files(tmp_path):
    key = Ed25519PrivateKey.generate()
    session = Session()
    text = "笔记\n第二行。"
    session.apply([
        {"op": "type", "start": i, "end": i, "text": ch, "at_ms": i * (i + 70)}
        for i, ch in enumerate(text)
    ])
    proof = tmp_path / "笔记.witness.json"
    proof.write_text(json.dumps(session.issue(key)), encoding="utf-8")
    body = tmp_path / "笔记.txt"
    body.write_bytes(text.encode("utf-8"))
    return proof, body, public_hex(key)


def test_inspect_discloses_missing_body_and_unpinned_identity(signed_files):
    proof, _, _ = signed_files
    inspected = cli("inspect", proof)
    assert inspected.returncode == 0, inspected.stderr
    assert "正文未检验" in inspected.stdout and "身份未核对" in inspected.stdout
    assert "SIMULATED_BEACON" in inspected.stdout


def test_verify_pins_identity_and_preserves_line_endings(signed_files):
    proof, body, pub = signed_files
    checked = cli("verify", proof, body, "--public-key", pub.upper(), "--json")
    assert checked.returncode == 0, checked.stderr
    report = json.loads(checked.stdout)
    assert report["valid"] and report["checks"]["body"] and report["checks"]["public_key"]
    body.write_bytes(body.read_bytes().replace(b"\n", b"\r\n"))
    changed = cli("verify", proof, body, "--json")
    assert changed.returncode == 1
    result = json.loads(changed.stdout)
    assert result["verdict"] == "TAMPERED" and result["checks"]["body"] is False


@pytest.mark.parametrize("option", ["--public-key", "--beacon-hash"])
def test_mismatched_external_value_fails(signed_files, option):
    proof, body, _ = signed_files
    result = cli("verify", proof, body, option, "01" * 32)
    assert result.returncode == 1 and "TAMPERED" in result.stdout


def test_matching_external_pin_keeps_replay_warning(tmp_path):
    beacon = {"kind": "DRAND_RANDOMNESS", "reference": "53", "hash": "ab" * 32}
    session = Session(beacon, source="REPLAY")
    session.apply([{"op": "paste", "start": 0, "end": 0, "text": "甲", "at_ms": 0}])
    proof = tmp_path / "replay.witness.json"
    proof.write_text(json.dumps(session.issue(Ed25519PrivateKey.generate())), encoding="utf-8")
    result = cli("inspect", proof, "--beacon-hash", beacon["hash"], "--json")
    report = json.loads(result.stdout)
    assert result.returncode == 0 and report["checks"]["beacon"]
    assert report["checks"]["body"] is None and report["source"] == "REPLAY"
    assert any("演示回放" in note for note in report["notes"])


def test_bad_credential_is_not_echoed(tmp_path):
    bad = tmp_path / "invalid.witness.json"
    bad.write_bytes(b'{"body":"SENSITIVE",')
    result = cli("inspect", bad, "--json")
    assert result.returncode == 1 and not json.loads(result.stdout)["valid"]
    assert "SENSITIVE" not in result.stdout + result.stderr


def test_bad_input_files_use_exit_two(signed_files):
    proof, body, _ = signed_files
    body.write_bytes(b"\xff")
    assert cli("verify", proof, body).returncode == 2
    with body.open("wb") as file:
        file.truncate(4 * 1024 * 1024 + 1)
    assert cli("verify", proof, body).returncode == 2
    assert cli("inspect", proof.with_suffix(".missing")).returncode == 2
