"""Protocol invariants exercised through the recorder and offline verifier."""

import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witness import engine, keys


def edit(op, start, end, text, at_ms):
    return dict(op=op, start=start, end=end, text=text, at_ms=at_ms)


def written(text="那年，一封信写了三天。", beacon=None):
    session = engine.Session(beacon)
    session.apply([
        edit("type", i, i, ch, 150 * i + 13 * i**2)
        for i, ch in enumerate(text)
    ])
    return session


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


def resign(record, key):
    # A malformed record may carry a valid signature. Verify each layer separately.
    unsigned = {k: v for k, v in record.items() if k != "signature"}
    record["signature"] = keys.sign(key, engine.signature_input(unsigned))


@pytest.mark.parametrize("mutation", ["state", "order", "drop", "head", "summary", "source"])
def test_chain_audited_independently_of_signature(key, mutation):
    s = written()
    record = s.issue(key)
    steps = record["steps"]
    if mutation == "state":
        steps[2]["state"] = "00" * 32
    elif mutation == "order":
        steps[2], steps[3] = steps[3], steps[2]
    elif mutation == "drop":
        del steps[3]
    elif mutation == "head":
        record["head"] = steps[-2]["link"]
    elif mutation == "summary":
        record["summary"]["duration_ms"] += 1
    else:
        record["source"] = "REPLAY"
    assert engine.verify(record, s.text)["checks"]["signature"] is False
    resign(record, key)
    result = engine.verify(record, s.text)
    assert result["verdict"] == "TAMPERED" and not result["valid"]
    assert result["checks"]["signature"] and not result["checks"]["chain"]


@pytest.mark.parametrize("char", [
    "\u200b", "\u200c", "\u200d", "\ufeff", "\u2060",
    "\u202e", "\u202d", "\u202c", "\u2066", "\u2067", "\u2068", "\u2069",
])
def test_invisible_and_bidi_insertions_are_exact_body_mismatches(key, char):
    s = written()
    record = s.issue(key)
    altered = s.text[:2] + char + s.text[2:]
    result = engine.verify(record, altered)
    assert result["checks"]["signature"] and result["checks"]["chain"]
    assert not result["checks"]["body"] and result["verdict"] == "TAMPERED"
    # An explicitly signed format character should also verify without filtering.
    assert engine.verify(written(altered).issue(key), altered)["valid"]


def test_signed_final_digest_must_also_match_last_commitment(key):
    s = written()
    record = s.issue(key)
    substituted = s.text.replace("三", "四")
    record["body_sha256"] = hashlib.sha256(substituted.encode()).hexdigest()
    resign(record, key)
    result = engine.verify(record, substituted)
    assert result["checks"]["chain"] and result["checks"]["signature"]
    assert not result["checks"]["body"] and not result["valid"]


def test_unrelated_signature_and_key_pinning(key):
    s = written()
    record = s.issue(key)
    other = Ed25519PrivateKey.generate()
    resign(record, other)
    result = engine.verify(record, s.text)
    assert result["checks"]["body"] and result["checks"]["chain"]
    assert not result["checks"]["signature"] and result["verdict"] == "TAMPERED"
    other_record = s.issue(other)
    assert engine.verify(other_record, s.text)["valid"]
    pinned = engine.verify(other_record, s.text, public_key=keys.public_hex(key))
    assert pinned["checks"]["signature"] and not pinned["checks"]["public_key"]
    assert not pinned["valid"]


def test_deleted_draft_never_serialized(tmp_path, key):
    secret = "已删草稿_DRAFT_SENTINEL_4138"
    final = "公开稿_PUBLIC_SENTINEL"
    s = engine.Session()
    s.apply([edit("paste", 0, 0, secret, 0)])
    old_nonce = s.nonce
    s.apply([edit("delete", 0, len(secret), "", 420),
             edit("type", 0, 0, final, 900)])
    path = tmp_path / "privacy.witness.json"
    path.write_bytes(engine.canonical(s.issue(key)))
    raw = path.read_bytes()
    for value in (secret, final, old_nonce, hashlib.sha256(secret.encode()).hexdigest()):
        assert value.encode() not in raw
        assert json.dumps(value, ensure_ascii=True)[1:-1].encode() not in raw
    assert key.private_bytes_raw().hex().encode() not in raw
    record = engine.loads(raw)
    assert set(record["steps"][0]) == {
        "typed", "pasted", "deleted", "jump", "at_ms", "state", "link"
    }
    assert record["paste_ranges"] == []
    assert record["summary"]["pasted_chars"] == 0
    assert record["summary"]["deleted_chars"] == len(secret)
    assert engine.verify(record, final)["valid"]


def test_quote_ranges_track_surviving_unicode_codepoints(key):
    s = written()
    n = len(s.text)
    s.apply([edit("paste", n, n, "风🌊雨", 4000),
             edit("type", n + 1, n + 2, "和", 4200)])
    assert s.text.endswith("风和雨")
    record = s.issue(key)
    assert record["paste_ranges"] == [[n, n + 1], [n + 2, n + 3]]
    result = engine.verify(record, s.text)
    assert result["valid"] and result["verdict"] == "MIXED_WITH_QUOTES"
    assert result["summary"]["pasted_chars"] == 2
    assert result["summary"]["paste_bp"] == 20000 // len(s.text)
    assert f"{record['summary']['paste_bp'] / 100:.2f}%" in result["reasons"][0]
    record["paste_ranges"] = [[n, n + 2], [n + 1, n + 3]]
    resign(record, key)
    assert not engine.verify(record, s.text)["valid"]


@pytest.mark.parametrize("kind", ["DRAND_RANDOMNESS", "BITCOIN_BLOCK_HASH"])
def test_external_beacon_compares_independent_value_and_binds_genesis(key, kind):
    beacon = {"kind": kind, "reference": "3456", "hash": "75" * 32}
    s = written(beacon=beacon)
    record = s.issue(key)
    assert engine.verify(record, s.text)["checks"]["beacon"] is None
    checked = engine.verify(record, s.text, beacon_hash=beacon["hash"])
    assert checked["valid"] and checked["checks"]["beacon"]
    assert not engine.verify(record, s.text, beacon_hash="76" * 32)["valid"]
    record["beacon"]["reference"] = "3457"
    resign(record, key)
    assert not engine.verify(record, s.text)["checks"]["chain"]


def test_simulated_beacon_never_passes_as_external_evidence(key):
    s = written()
    record = s.issue(key)
    beacon = record["beacon"]
    assert beacon["kind"] == "SIMULATED_BEACON"
    assert beacon == engine.simulated_beacon()
    result = engine.verify(record, s.text, beacon_hash=beacon["hash"])
    assert not result["valid"] and not result["checks"]["beacon"]


@pytest.mark.parametrize("raw", [
    b'{"head":1,"head":2}', b'{"beacon":{"hash":1,"hash":2}}',
    b'{"at_ms":1.0}', b'{"at_ms":NaN}', b'{"at_ms":Infinity}', b'\xff',
])
def test_reject_ambiguous_json(raw):
    with pytest.raises(ValueError):
        engine.loads(raw)


@pytest.mark.parametrize("invalid", [
    edit("jump", 0, 1, "", 110), edit("type", 1, 1, "", 110),
    edit("delete", 0, 1, "x", 110), edit("type", 0, 0, "x", 99),
    edit("paste", 2, 2, "x", 110), edit("type", False, 0, "x", 110),
])
def test_invalid_batch_rolls_back(invalid):
    s = engine.Session()
    head = s.head
    with pytest.raises(ValueError):
        s.apply([edit("type", 0, 0, "字", 100), invalid])
    assert (s.head, s.steps, s.text, s.flags, s.nonce) == (head, [], "", b"", None)


def test_short_trace_and_snapshot_isolation(key):
    s = written("纸")
    record = s.issue(key)
    s.apply([edit("type", 1, 1, "船", 240)])
    checked = engine.verify(record, "纸")
    assert checked["valid"] and checked["verdict"] == "INSUFFICIENT_EVIDENCE"
    assert engine.verify(record)["checks"]["body"] is None
    assert not engine.verify(record, s.text)["valid"]
    record["verdict"] = "VERIFIED_INCREMENTAL"
    assert not engine.verify(record, "纸")["valid"]
