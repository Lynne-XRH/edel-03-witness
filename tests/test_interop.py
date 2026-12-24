"""Check the published example and document the limits of behavioral rules."""
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witness import engine, scenarios


def test_spec_example_matches_protocol():
    spec = Path(__file__).resolve().parents[1] / "docs" / "spec-v0.1.md"
    raw = spec.read_bytes().split(b"```json\n")[1].split(b"```")[0]
    report = engine.verify(engine.loads(raw), "光")
    assert report["valid"] and report["verdict"] == "BURST_INJECTION"


def test_script_can_reproduce_an_incremental_trace():
    # This reproduces a limitation, not a human-authentication success.
    session = engine.Session()
    session.apply(scenarios.events("human"))
    proof = session.issue(Ed25519PrivateKey.generate())
    report = engine.verify(proof, session.text)
    assert report["valid"] and report["source"] == "LIVE"
    assert report["verdict"] == "VERIFIED_INCREMENTAL"


def test_equal_intermediate_states_have_independent_commitments():
    session = engine.Session()
    session.apply([
        {"op": "type", "start": 0, "end": 0, "text": "字", "at_ms": 0},
        {"op": "jump", "start": 0, "end": 0, "text": "", "at_ms": 3},
    ])
    assert session.steps[0]["state"] != session.steps[1]["state"]
    assert session.steps[1]["state"] == engine._state(session.nonce, session.text.encode())


def test_body_is_never_normalized():
    session = engine.Session()
    text = "\ufeffé\r\n"
    session.apply([{"op": "paste", "start": 0, "end": 0, "text": text, "at_ms": 0}])
    proof = session.issue(Ed25519PrivateKey.generate())
    assert engine.verify(proof, text)["valid"]
    for altered in ("é\r\n", "\ufeffe\u0301\r\n", "\ufeffé\n"):
        assert engine.verify(proof, altered)["verdict"] == "TAMPERED"


def test_edited_after_signing():
    session = engine.Session()
    session.apply(scenarios.events("human"))
    key = Ed25519PrivateKey.generate()
    prior = session.issue(key)
    old = session.text
    session.apply([{"op": "type", "start": 2, "end": 3, "text": "9", "at_ms": 30000}])
    updated = session.issue(key)
    assert engine.verify(prior, old)["valid"]
    assert not engine.verify(prior, session.text)["valid"]
    assert engine.verify(updated, session.text)["valid"]
    assert prior["head"] == updated["steps"][-2]["link"]
