"""Scripted demo inputs. Signing and classification belong to the normal engine."""

from random import Random


_OPENING = "第 7 页的纸角卷了起来。同一句话，我写了又划，蓝墨水慢慢洇成一小片"
_BRIDGE = "海。\n\n隔了半个月，我在那片海的边上添了一只"
_ENDING = "船。那天，我终于写完了这首诗。"
_TEXT = _OPENING + _BRIDGE + "纸" + _ENDING


def events(name: str) -> list[dict]:
    """Return fresh edits on a virtual millisecond clock, starting at zero."""
    if name == "paste":
        return [dict(op="paste", start=0, end=0, text=_TEXT, at_ms=0)]
    if name == "robot":
        return [
            dict(op="type", start=i, end=i, text=ch, at_ms=i * 180)
            for i, ch in enumerate(_TEXT)
        ]
    if name not in ("human", "tamper"):
        raise ValueError("未知回放场景")

    # The tamper case reuses the same recording. Only the supplied body changes.
    rng = Random(303)
    stream = []
    cursor = 0
    clock = 0

    def emit(op, start, end, text, delay):
        nonlocal clock, cursor
        clock += delay if stream else 0
        stream.append(dict(op=op, start=start, end=end, text=text, at_ms=clock))
        cursor = start + len(text)

    def write(chunk):
        for ch in chunk:
            delay = rng.randint(95, 350)
            if ch in "，。\n":
                delay += rng.randint(170, 640)
            emit("type", cursor, cursor, ch, delay)

    write(_OPENING + "湖水")
    emit("delete", cursor - 1, cursor, "", 1250)
    emit("delete", cursor - 1, cursor, "", 135)
    write(_BRIDGE)
    revision = cursor
    write("小" + _ENDING)
    emit("jump", revision + 1, revision + 1, "", 1440)
    emit("delete", cursor - 1, cursor, "", 275)
    write("纸")
    return stream


def alter(text: str) -> str:
    """Change the page number after issuance, preserving the original proof."""
    if "7" not in text:
        raise ValueError("正文中找不到示例页码")
    return text.replace("7", "9", 1)
