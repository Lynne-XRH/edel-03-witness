"""End-to-end regression checks for the four theatre buttons."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witness import scenarios
from witness.engine import Session, verify


@pytest.mark.parametrize("name, expected", [
    ("human", "VERIFIED_INCREMENTAL"),
    ("paste", "BURST_INJECTION"),
    ("tamper", "TAMPERED"),
    ("robot", "MECHANICAL_PACING"),
])
def test_scenario_through_real_engine(name, expected):
    session = Session()
    stream = scenarios.events(name)
    session.apply(stream)
    assert session.text == scenarios.events("paste")[0]["text"]
    proof = session.issue(Ed25519PrivateKey.generate())
    body = session.text
    if name == "tamper":
        assert verify(proof, body)["verdict"] == "VERIFIED_INCREMENTAL"
        body = scenarios.alter(body)
        assert len(body) == len(session.text)
        assert sum(a != b for a, b in zip(body, session.text)) == 1
    result = verify(proof, body)
    assert result["verdict"] == expected
    assert result["valid"] is (name != "tamper")


def test_replay_inputs():
    edits = scenarios.events("human")
    assert edits == scenarios.events("tamper")
    assert {e["op"] for e in edits} == {"type", "jump", "delete"}
    times = [e["at_ms"] for e in edits]
    assert times[0] == 0 and times == sorted(set(times))
    assert max(b - a for a, b in zip(times, times[1:])) > 1000
    robot = scenarios.events("robot")
    assert {e["at_ms"] for e in robot} == set(range(0, len(robot) * 180, 180))
    assert len(scenarios.events("paste")) == 1
    with pytest.raises(ValueError):
        scenarios.events("unknown")
    with pytest.raises(ValueError):
        scenarios.alter("未签发的正文")
