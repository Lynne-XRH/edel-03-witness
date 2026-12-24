"""Creation and independent verification of edel-03-witness v0.1 records."""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from copy import deepcopy

from . import keys

VERSION = "edel-03-witness/0.1"
MAX_BYTES = 4 * 1024 * 1024
MAX_JSON = 16 * 1024 * 1024
MAX_STEPS = 30000
MAX_MS = 2**31 - 1
PREFIX = VERSION.encode() + b"\x00"
KINDS = {"BITCOIN_BLOCK_HASH", "DRAND_RANDOMNESS"}
HEADER = {"protocol", "source", "session", "beacon"}
ENVELOPE = HEADER | {"steps", "head", "summary", "paste_ranges", "body_sha256",
                     "final_nonce", "public_key", "signature"}
POINT = {"at_ms", "typed", "pasted", "deleted", "jump", "state", "link"}


def require(ok, message="凭证结构或字段不合法"):
    if not ok:
        raise ValueError(message)


def _object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "JSON 含重复键")
    return obj


def _no_number(_):
    raise ValueError("只接受 JSON 整数")


def loads(raw: bytes, *, limit=MAX_JSON):
    require(len(raw) <= limit, "JSON 超出大小限制")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                          parse_float=_no_number, parse_constant=_no_number)
    except RecursionError:
        raise ValueError("JSON 嵌套过深") from None


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def _tag(tag):
    return PREFIX + tag.encode("ascii") + b"\x00"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _hex(value, size=64):
    return (type(value) is str and len(value) == size
            and re.fullmatch("[0-9a-f]+", value) is not None)


def _number(n, limit=MAX_BYTES):
    return type(n) is int and 0 <= n <= limit


def _fields(obj, names):
    return type(obj) is dict and obj.keys() == names


def simulated_beacon():
    return {"kind": "SIMULATED_BEACON", "reference": "local-v1",
            "hash": digest(_tag("beacon") + b"local-v1")}


def _validate_beacon(b):
    require(_fields(b, {"kind", "reference", "hash"}), "信标字段不完整")
    if b == simulated_beacon():
        return
    require(type(b["kind"]) is str and b["kind"] in KINDS and _hex(b["hash"]) and type(b["reference"]) is str
            and re.fullmatch(r"[0-9]{1,16}", b["reference"]), "外部信标格式无效")


def _genesis(header):
    return digest(_tag("genesis") + canonical(header))


def _link(head, point):
    return digest(_tag("step") + bytes.fromhex(head) + canonical(point))


def _state(nonce, raw):
    return digest(_tag("state") + bytes.fromhex(nonce) + raw)


def signature_input(unsigned):
    return _tag("signature") + canonical(unsigned)


def _ranges(flags):
    # One byte per code point, with no retained text or per-character identifiers.
    return [[m.start(), m.end()] for m in re.finditer(b"\x01+", flags)]


def summarize(steps, chars, pasted):
    times = [s["at_ms"] for s in steps if s["typed"]]
    gaps = [b - a for a, b in zip(times, times[1:])]
    total = sum(gaps)
    cv = None
    if gaps:
        # floor(10^4 * population standard deviation / mean), no floating point.
        variance_term = len(gaps) * sum(g*g for g in gaps) - total*total
        cv = math.isqrt(variance_term * 10**8) // total if total else 0
    return {
        "chars": chars, "checkpoints": len(steps),
        "duration_ms": steps[-1]["at_ms"] if steps else 0,
        "pasted_chars": pasted, "paste_bp": 10000*pasted // max(1, chars),
        "typed_chars": sum(s["typed"] for s in steps),
        "deleted_chars": sum(s["deleted"] for s in steps),
        "jumps": sum(s["jump"] for s in steps), "interval_cv_bp": cv,
    }


def classify(steps, summary):
    n = sum(s["typed"] > 0 for s in steps)
    p = summary["pasted_chars"]
    if p * 2 >= summary["chars"] or (n == 1 and summary["chars"] >= 32):
        return "BURST_INJECTION", "至少一半正文来自粘贴，或长段文字集中在一次输入。"
    if (n >= 12 and summary["deleted_chars"] == 0
            and summary["interval_cv_bp"] <= 500):
        return "MECHANICAL_PACING", "键入间隔变异系数 ≤ 5%，且全程没有回删。"
    if n < 4 or not summary["duration_ms"]:
        return "INSUFFICIENT_EVIDENCE", "可比较的键入记录不足，暂不判断增量模式。"
    if p:
        return "MIXED_WITH_QUOTES", f"主体逐步写成，{summary['paste_bp']/100:.2f}% 的正文字符来自粘贴。"
    return "VERIFIED_INCREMENTAL", "记录呈现多次增量输入，未触发集中注入或匀速规则。"


class Session:
    """Only the latest document, provenance bits and blinded commitments survive."""

    def __init__(self, beacon=None, *, source="LIVE"):
        b = simulated_beacon() if beacon is None else deepcopy(beacon)
        _validate_beacon(b)
        require(source in ("LIVE", "REPLAY"))
        self.header = {"protocol": VERSION, "source": source,
                       "session": secrets.token_hex(16), "beacon": b}
        self.head = _genesis(self.header)
        self.text = ""
        self.flags = b""
        self.steps = []
        self.nonce = None

    def apply(self, events):
        require(type(events) is list and 0 < len(events) <= MAX_STEPS
                and len(self.steps) + len(events) <= MAX_STEPS, "检查点数量超出范围")
        # Commit the batch atomically after validating every event.
        text, flags, head = self.text, self.flags, self.head
        last = self.steps[-1]["at_ms"] if self.steps else 0
        pending = []
        for event in events:
            require(_fields(event, {"op", "start", "end", "text", "at_ms"}), "编辑事件字段错误")
            op, a, b, value, at = (event[k] for k in ("op", "start", "end", "text", "at_ms"))
            require(op in ("type", "paste", "delete", "jump") and type(value) is str
                    and _number(a) and _number(b) and a <= b <= len(text)
                    and _number(at, MAX_MS) and at >= last, "编辑范围或时间无效")
            if op == "jump":
                require(a == b and not value)
            elif op == "delete":
                require(a < b and not value)
            else:
                require(bool(value))
            text = text[:a] + value + text[b:]
            raw = text.encode("utf-8")
            require(len(raw) <= MAX_BYTES, "正文超过 4 MiB")
            flags = flags[:a] + bytes([op == "paste"]) * len(value) + flags[b:]
            nonce = secrets.token_hex(32)
            point = {"at_ms": at, "typed": len(value) if op == "type" else 0,
                     "pasted": len(value) if op == "paste" else 0,
                     "deleted": b-a, "jump": int(op == "jump"),
                     "state": _state(nonce, raw)}
            head = _link(head, point)
            pending.append(dict(point, link=head))
            last = at
        self.text, self.flags, self.head, self.nonce = text, flags, head, nonce
        self.steps.extend(pending)

    def summary(self):
        return summarize(self.steps, len(self.text), self.flags.count(1))

    def issue(self, key):
        require(self.text, "请先输入正文")
        unsigned = dict(self.header, steps=self.steps, head=self.head,
                        summary=self.summary(), paste_ranges=_ranges(self.flags),
                        body_sha256=digest(self.text.encode()), final_nonce=self.nonce,
                        public_key=keys.public_hex(key))
        record = dict(unsigned, signature=keys.sign(key, signature_input(unsigned)))
        require(len(canonical(record)) <= MAX_JSON, "凭证过大，请缩短文档")
        return deepcopy(record)


def _audit(c):
    header = {k: c[k] for k in HEADER}
    require(header["protocol"] == VERSION and header["source"] in ("LIVE", "REPLAY")
            and _hex(header["session"], 32))
    _validate_beacon(header["beacon"])
    require(_hex(c["body_sha256"]) and _hex(c["final_nonce"]) and _hex(c["head"]))
    steps = c["steps"]
    require(type(steps) is list and 1 <= len(steps) <= MAX_STEPS)
    head = _genesis(header)
    chars = last = lo = hi = 0
    for s in steps:
        require(_fields(s, POINT) and _hex(s["state"]) and _hex(s["link"]))
        t, p, d, j, at = (s[k] for k in ("typed", "pasted", "deleted", "jump", "at_ms"))
        require(_number(t) and _number(p) and _number(d, chars) and _number(j, 1)
                and _number(at, MAX_MS) and at >= last and not (p and t)
                and (bool(j) != bool(t+p+d)), "检查点计数或时序不合法")
        chars += t + p - d
        require(chars <= MAX_BYTES)
        lo, hi = max(0, lo-d) + p, min(chars-t, hi+p)
        head = _link(head, {k: v for k, v in s.items() if k != "link"})
        require(head == s["link"], "检查点链路断裂")
        last = at
    require(head == c["head"] and chars, "链头或正文长度不匹配")
    require(type(c["paste_ranges"]) is list)
    end, pasted = -1, 0
    for pair in c["paste_ranges"]:
        require(type(pair) is list and len(pair) == 2 and all(_number(i, chars) for i in pair))
        a, b = pair
        require(end < a < b, "粘贴区间无效")
        end, pasted = b, pasted+b-a
    expected = summarize(steps, chars, pasted)
    require(lo <= pasted <= hi and canonical(expected) == canonical(c["summary"]), "统计摘要不一致")
    return expected


def verify(credential, text=None, *, public_key=None, beacon_hash=None):
    """All verdicts derive from the signed trace. Never trust an imported label."""
    c = credential
    checks = dict(signature=False, chain=False, body=None if text is None else False,
                  public_key=None if public_key is None else False,
                  beacon=None if beacon_hash is None else False)
    result = dict(valid=False, verdict="TAMPERED", reasons=[], checks=checks,
                  summary={}, public_key="", head="", beacon={}, source="")
    errors = result["reasons"]
    try:
        require(_fields(c, ENVELOPE), "凭证字段不完整或含未定义字段")
        require(_hex(c["public_key"]) and _hex(c["signature"], 128), "公钥或签名格式错误")
        unsigned = {k: v for k, v in c.items() if k != "signature"}
        checks["signature"] = keys.verify(c["public_key"], signature_input(unsigned), c["signature"])
        if not checks["signature"]:
            errors.append("Ed25519 签名无效")
        if public_key is not None:
            checks["public_key"] = c["public_key"] == public_key
            if not checks["public_key"]:
                errors.append("签名公钥与指定公钥不符")
        summary = _audit(c)
        checks["chain"] = True
        if beacon_hash is not None:
            checks["beacon"] = c["beacon"]["kind"] in KINDS and c["beacon"]["hash"] == beacon_hash
            if not checks["beacon"]:
                errors.append("外部信标值不匹配或为模拟信标")
        if text is not None:
            raw = text.encode("utf-8")
            checks["body"] = (len(raw) <= MAX_BYTES and len(text) == summary["chars"]
                              and digest(raw) == c["body_sha256"]
                              and _state(c["final_nonce"], raw) == c["steps"][-1]["state"])
            if not checks["body"]:
                errors.append("正文 SHA-256 或末节点承诺与签发记录不符")
        result.update(summary=summary, public_key=c["public_key"], head=c["head"],
                      beacon=c["beacon"], source=c["source"])
        if not errors:
            verdict, reason = classify(c["steps"], summary)
            result.update(valid=True, verdict=verdict, reasons=[reason])
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError) as exc:
        errors.append(str(exc) if type(exc) is ValueError else "凭证数据格式错误")
    return result
