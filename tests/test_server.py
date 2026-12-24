"""Exercise the JSON application boundary in memory, without opening a socket."""

import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witness import server


@pytest.fixture
def lab():
    return server.Lab(Ed25519PrivateKey.generate())


def edit(text, index=0, at=0, op="type"):
    return {"op": op, "start": index, "end": index, "text": text, "at_ms": at}


def issue(lab, token, text, count=1):
    return lab.handle("/api/issue", {"token": token, "count": count, "text": text})["record"]


def verify(lab, record, text, **pins):
    return lab.handle("/api/verify", {"credential": json.dumps(record), "text": text, **pins})


def test_live_incremental_batches_can_be_verified_after_close(lab):
    start = lab.handle("/api/start", {})
    token = start["token"]
    assert start["beacon"]["kind"] == "SIMULATED_BEACON"
    text = "随手一记"
    events = [edit(ch, i, t) for i, (ch, t) in enumerate(zip(text, [0, 147, 720, 978]))]
    first = lab.handle("/api/edit", {"token": token, "count": 0, "events": events})
    second = lab.handle("/api/edit", {
        "token": token, "count": 4, "events": [edit("★", 4, 1200, "paste")],
    })
    assert start["head"] != first["head"] != second["head"]
    assert len(second["steps"]) == 1 and second["summary"]["paste_bp"] == 2000
    record = issue(lab, token, text + "★", count=5)
    assert record["steps"] == first["steps"] + second["steps"]
    assert record["head"] == second["head"] and record["paste_ranges"] == [[4, 5]]
    assert token not in json.dumps(record)
    lab.handle("/api/close", {"token": token})
    with pytest.raises(ValueError, match="过期"):
        issue(lab, token, text + "★", count=5)
    # A different instance, with neither the session nor the original signing key.
    independent = server.Lab(Ed25519PrivateKey.generate())
    report = verify(independent, record, text + "★", public_key=start["public_key"])
    assert report["valid"] and report["source"] == "LIVE"
    assert report["verdict"] == "MIXED_WITH_QUOTES"


def test_stale_edits_and_out_of_order_issue_do_not_mutate_session(lab):
    token = lab.handle("/api/start", {})["token"]
    payload = {"token": token, "count": 0, "events": [edit("甲")]}
    head = lab.handle("/api/edit", payload)["head"]
    with pytest.raises(ValueError, match="不同步"):
        lab.handle("/api/edit", payload)
    with pytest.raises(ValueError, match="不同步"):
        issue(lab, token, "甲", count=2)
    with pytest.raises(ValueError, match="正文"):
        issue(lab, token, "甲\u200b")
    assert issue(lab, token, "甲")["head"] == head


def test_tokens_isolate_parallel_tabs(lab):
    a, b = (lab.handle("/api/start", {})["token"] for _ in range(2))
    assert a != b
    for token, text in [(a, "甲"), (b, "乙")]:
        lab.handle("/api/edit", {"token": token, "count": 0, "events": [edit(text)]})
    with pytest.raises(ValueError, match="正文"):
        issue(lab, b, "甲")
    lab.handle("/api/close", {"token": a})
    assert verify(lab, issue(lab, b, "乙"), "乙")["valid"]


def test_expiry_only_removes_idle_sessions(lab, monkeypatch):
    now = 1000
    monkeypatch.setattr(server, "time", SimpleNamespace(monotonic=lambda: now))
    stale, active = (lab.handle("/api/start", {})["token"] for _ in range(2))
    now += server.IDLE - 1
    lab.handle("/api/edit", {"token": active, "count": 0, "events": [edit("新")]})
    now += 2
    lab.expire()
    with pytest.raises(ValueError, match="过期"):
        lab.handle("/api/edit", {"token": stale, "count": 0, "events": [edit("旧")]})
    assert issue(lab, active, "新")["summary"]["chars"] == 1


@pytest.mark.parametrize("kind", ["BITCOIN_BLOCK_HASH", "DRAND_RANDOMNESS"])
def test_external_beacon_and_public_key_pins(lab, kind):
    anchor = {"kind": kind, "reference": "125", "hash": "ab" * 32}
    start = lab.handle("/api/start", {"beacon": anchor})
    token = start["token"]
    lab.handle("/api/edit", {"token": token, "count": 0, "events": [edit("稿")]})
    record = issue(lab, token, "稿")
    pins = {"public_key": start["public_key"], "beacon_hash": anchor["hash"]}
    result = verify(lab, record, "稿", **pins)
    assert result["valid"] and result["beacon"] == anchor and all(result["checks"].values())
    for key in pins:
        bad = verify(lab, record, "稿", **{**pins, key: "ad" * 32})
        assert not bad["valid"] and bad["verdict"] == "TAMPERED"


def test_scene_alteration_and_broken_link_are_distinguishable(lab):
    scene = lab.handle("/api/scene", {"name": "tamper"})
    record = scene["record"]
    assert record["source"] == "REPLAY"
    result = verify(lab, record, scene["text"])
    assert result["verdict"] == "TAMPERED" and not result["checks"]["body"]
    assert result["checks"]["chain"] and result["checks"]["signature"]
    record["steps"][1]["at_ms"] += 1
    result = verify(lab, record, scene["text"])
    assert not result["checks"]["chain"] and not result["checks"]["signature"]


def test_nested_credential_must_survive_strict_json_parsing(lab):
    scene = lab.handle("/api/scene", {"name": "paste"})
    record = scene["record"]
    raw = json.dumps(record, indent=2)
    # Whitespace is harmless. Duplicate keys must fail even if values agree.
    assert lab.handle("/api/verify", {"credential": raw, "text": scene["text"]})["valid"]
    for malformed in (
        '{"head":' + json.dumps(record["head"]) + "," + raw[1:],
        raw.replace('"at_ms": 0', '"at_ms": 0.0'),
        raw.replace('"at_ms": 0', '"at_ms": NaN'),
        raw[:-1],
    ):
        result = lab.handle("/api/verify", {"credential": malformed, "text": scene["text"]})
        assert not result["valid"] and result["verdict"] == "TAMPERED"
        assert "record" not in result
