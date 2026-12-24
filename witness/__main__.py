"""Offline command line for edel-03-witness."""

import argparse
import json
import re
import sys
from pathlib import Path


CHECKS = {
    "signature": "Ed25519 签名",
    "chain": "哈希链",
    "body": "正文",
    "public_key": "指定公钥",
    "beacon": "信标",
}


def _hex32(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("需要 64 位十六进制值")
    return value.lower()


def _parse(argv):
    parser = argparse.ArgumentParser(prog="python -m witness", description="edel-03-witness 离线验真台")
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve", help="启动本机实验室")
    server.add_argument("--port", type=int, default=8765, help="监听端口，默认 8765")
    for name, help_text in (("verify", "校验凭证与正文"), ("inspect", "只检查凭证自洽性")):
        command = commands.add_parser(name, help=help_text, description=help_text)
        command.add_argument("credential", type=Path, metavar="CREDENTIAL", help=".witness.json 凭证")
        if name == "verify":
            command.add_argument("text", type=Path, metavar="TEXT", help="UTF-8 正文，保留原始换行")
        command.add_argument("--public-key", type=_hex32, metavar="HEX", help="独立取得的签名公钥")
        command.add_argument("--beacon-hash", type=_hex32, metavar="HEX", help="独立取得的信标值")
        command.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)
    if args.command == "serve" and not 1 <= args.port <= 65535:
        server.error("端口须在 1 到 65535 之间")
    return args


def _read(path, name, limit):
    try:
        if not path.is_file():
            raise OSError
        with path.open("rb") as file:
            data = file.read(limit + 1)
    except OSError:
        raise ValueError(f"{name}文件读取失败") from None
    if len(data) > limit:
        raise ValueError(f"{name}超过 {limit // (1024 * 1024)} MiB 限制")
    return data


def _report(args):
    from .engine import MAX_BYTES, MAX_JSON, loads, verify

    raw = _read(args.credential, "凭证", MAX_JSON)
    body = None
    notes = []
    if args.command == "verify":
        # Don't use Path.read_text(), which silently converts CRLF to LF.
        try:
            body = _read(args.text, "正文", MAX_BYTES).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("正文必须是有效的 UTF-8") from None
    else:
        notes.append("仅检查凭证自洽性，正文未检验。")
    if args.public_key is None:
        notes.append("公钥取自凭证，签名者身份未核对。")
    try:
        credential = loads(raw)
        result = verify(credential, body, public_key=args.public_key, beacon_hash=args.beacon_hash)
    except (ValueError, RecursionError):
        result = {"valid": False, "checks": {}}
    if not result["valid"]:
        # Avoid echoing untrusted identifiers, metadata or exception strings.
        checks = {k: result["checks"].get(k) for k in CHECKS}
        reasons = [f"{label}校验失败" for k, label in CHECKS.items() if checks[k] is False]
        return {
            "valid": False, "verdict": "TAMPERED", "checks": checks,
            "reasons": reasons or ["凭证结构或数据无效"], "mode": args.command, "notes": notes,
        }

    if result["source"] == "REPLAY":
        notes.append("演示回放采用预设事件和时间，不能作为真人创作证据。")
    if result["beacon"]["kind"] == "SIMULATED_BEACON":
        notes.append("本地模拟信标，无外部授时或公证。")
    elif args.beacon_hash is None:
        notes.append("未与独立来源核对外部信标，不能证明创作时间。")
    else:
        notes.append("离线比对信标不能证明创作时间。")
    return {**result, "mode": args.command, "notes": notes,
            "body_sha256": credential["body_sha256"], "paste_ranges": credential["paste_ranges"]}


def _print_report(report):
    print(report["verdict"])
    for reason in report["reasons"]:
        print(reason)
    states = {True: "通过", False: "失败", None: "未检验"}
    print("  ·  ".join(f"{label} {states[report['checks'][key]]}" for key, label in CHECKS.items()))
    if report["valid"]:
        summary = report["summary"]
        print(f"{report['source']}  ·  {summary['chars']} 字符  ·  {summary['checkpoints']} 个检查点  ·  "
              f"{summary['duration_ms']} ms  ·  粘贴占比 {summary['paste_bp'] / 100:.2f}%")
        print(f"键入 {summary['typed_chars']} 字符  ·  删除 {summary['deleted_chars']} 字符  ·  "
              f"光标跳转 {summary['jumps']} 次")
        ranges = report["paste_ranges"]
        if ranges:
            preview = " ".join(f"[{a},{b})" for a, b in ranges[:10])
            print("粘贴区间", preview, "…" if len(ranges) > 10 else "")
        print("正文 SHA-256", report["body_sha256"])
        print("链头", report["head"])
        print("公钥", report["public_key"])
        beacon = report["beacon"]
        print("信标", beacon["kind"], ascii(beacon["reference"]), beacon["hash"])
    for note in report["notes"]:
        print(note)


def main(argv=None):
    args = _parse(argv)
    if args.command == "serve":
        from .server import serve

        try:
            serve(args.port)
        except (OSError, ValueError):
            print("无法启动本机实验室，请检查端口、密钥格式及文件权限。", file=sys.stderr)
            return 2
        return 0
    try:
        report = _report(args)
    except ValueError as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False) if args.json else error,
              file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        _print_report(report)
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
