from __future__ import annotations

"""strings — multi-encoding string extraction with automatic classification."""

import re
from typing import Optional

from styx.tools.common import read_file_bytes

# ── Classification patterns ─────────────────────────────────────────────────

_CLASSIFIERS: list[tuple[str, re.Pattern[str]]] = [
    ("url", re.compile(r"https?://|ftp://|www\.", re.IGNORECASE)),
    ("path", re.compile(r"[/\\][\w./\\-]+\.\w{1,5}")),
    ("error", re.compile(
        r"error|fail|exception|fatal|abort|panic|critical",
        re.IGNORECASE,
    )),
    ("debug", re.compile(
        r"debug|trace|warn|info|log|print|dump|assert",
        re.IGNORECASE,
    )),
    ("flag", re.compile(r"flag\{[^}]+\}|FLAG\{[^}]+\}|CTF\{[^}]+\}")),
    ("format_string", re.compile(r"%[dsxXpfnl]{1,2}|%\d+\$")),
]


def _classify(text: str) -> Optional[str]:
    """Return the first matching category, or None."""
    for label, pattern in _CLASSIFIERS:
        if pattern.search(text):
            return label
    return None


# ── Extraction helpers ───────────────────────────────────────────────────────

def _extract_ascii(data: bytes, min_len: int) -> list[tuple[int, str]]:
    """Extract printable ASCII runs."""
    results: list[tuple[int, str]] = []
    current: list[int] = []
    start = 0
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7F:
            if not current:
                start = i
            current.append(b)
        else:
            if len(current) >= min_len:
                results.append((start, bytes(current).decode("ascii")))
            current = []
    if len(current) >= min_len:
        results.append((start, bytes(current).decode("ascii")))
    return results


def _extract_utf16le(data: bytes, min_len: int) -> list[tuple[int, str]]:
    """Extract printable UTF-16LE runs (even-byte printable, odd-byte 0x00)."""
    results: list[tuple[int, str]] = []
    current: list[int] = []
    start = 0
    i = 0
    while i + 1 < len(data):
        lo, hi = data[i], data[i + 1]
        if hi == 0x00 and 0x20 <= lo < 0x7F:
            if not current:
                start = i
            current.append(lo)
        else:
            if len(current) >= min_len:
                text = bytes(current).decode("ascii")
                results.append((start, text))
            current = []
        i += 2
    if len(current) >= min_len:
        text = bytes(current).decode("ascii")
        results.append((start, text))
    return results


def _extract_utf8(data: bytes, min_len: int) -> list[tuple[int, str]]:
    """Extract valid UTF-8 sequences with non-ASCII content (catches emoji, CJK, etc.)."""
    results: list[tuple[int, str]] = []
    current: bytearray = bytearray()
    start = 0
    has_multibyte = False
    i = 0
    while i < len(data):
        b = data[i]
        if b < 0x80:
            if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D):
                if not current:
                    start = i
                current.append(b)
            else:
                if len(current) >= min_len and has_multibyte:
                    try:
                        text = current.decode("utf-8")
                        results.append((start, text))
                    except UnicodeDecodeError:
                        pass
                current = bytearray()
                has_multibyte = False
        elif 0xC0 <= b < 0xE0 and i + 1 < len(data) and 0x80 <= data[i + 1] < 0xC0:
            if not current:
                start = i
            current.extend(data[i : i + 2])
            has_multibyte = True
            i += 1
        elif 0xE0 <= b < 0xF0 and i + 2 < len(data):
            seq = data[i : i + 3]
            if all(0x80 <= c < 0xC0 for c in seq[1:]):
                if not current:
                    start = i
                current.extend(seq)
                has_multibyte = True
                i += 2
            else:
                if len(current) >= min_len and has_multibyte:
                    try:
                        results.append((start, current.decode("utf-8")))
                    except UnicodeDecodeError:
                        pass
                current = bytearray()
                has_multibyte = False
        elif 0xF0 <= b < 0xF8 and i + 3 < len(data):
            seq = data[i : i + 4]
            if all(0x80 <= c < 0xC0 for c in seq[1:]):
                if not current:
                    start = i
                current.extend(seq)
                has_multibyte = True
                i += 3
            else:
                if len(current) >= min_len and has_multibyte:
                    try:
                        results.append((start, current.decode("utf-8")))
                    except UnicodeDecodeError:
                        pass
                current = bytearray()
                has_multibyte = False
        else:
            if len(current) >= min_len and has_multibyte:
                try:
                    results.append((start, current.decode("utf-8")))
                except UnicodeDecodeError:
                    pass
            current = bytearray()
            has_multibyte = False
        i += 1
    # Flush
    if len(current) >= min_len and has_multibyte:
        try:
            results.append((start, current.decode("utf-8")))
        except UnicodeDecodeError:
            pass
    return results


# ── Main entry point ────────────────────────────────────────────────────────

def strings(
    path: str,
    min_length: int = 4,
    encodings: Optional[list[str]] = None,
) -> dict:
    """Extract printable strings from a binary file with classification.

    Returns the standard Styx RE tool format:
      {success, error, output, discovered_nodes, discovered_edges, hypothesis_updates}
    """
    if encodings is None:
        encodings = ["ascii", "utf-16le", "utf-8"]

    try:
        data = read_file_bytes(path)
    except (FileNotFoundError, ValueError) as exc:
        return _fail(str(exc))

    extractors = {
        "ascii": _extract_ascii,
        "utf-16le": _extract_utf16le,
        "utf-8": _extract_utf8,
    }

    entries: list[dict] = []  # {addr, encoding, content, category}
    seen_content: set[str] = set()

    for enc in encodings:
        extractor = extractors.get(enc)
        if extractor is None:
            continue
        for addr, text in extractor(data, min_length):
            # Deduplicate identical content
            if text in seen_content:
                continue
            seen_content.add(text)
            entries.append({
                "addr": addr,
                "encoding": enc,
                "content": text,
                "category": _classify(text),
            })

    # Sort by address
    entries.sort(key=lambda e: e["addr"])

    # Build human-readable output
    output_lines: list[str] = []
    for e in entries:
        cat_tag = f" [{e['category']}]" if e["category"] else ""
        output_lines.append(
            f"0x{e['addr']:08x} ({e['encoding']}): \"{e['content']}\"{cat_tag}"
        )

    # Build discovered_nodes (aggregate by content — multiple addresses allowed)
    addr_map: dict[str, list[int]] = {}
    for e in entries:
        addr_map.setdefault(e["content"], []).append(e["addr"])

    enc_map: dict[str, str] = {e["content"]: e["encoding"] for e in entries}
    cat_map: dict[str, Optional[str]] = {e["content"]: e["category"] for e in entries}

    nodes = [
        {
            "type": "string",
            "content": content,
            "addrs": addrs,
            "encoding": enc_map[content],
            "category": cat_map[content],
        }
        for content, addrs in addr_map.items()
    ]

    return {
        "success": True,
        "error": None,
        "output": "\n".join(output_lines),
        "discovered_nodes": nodes,
        "discovered_edges": [],
        "hypothesis_updates": [],
    }


def _fail(msg: str) -> dict:
    return {
        "success": False,
        "error": msg,
        "output": "",
        "discovered_nodes": [],
        "discovered_edges": [],
        "hypothesis_updates": [],
    }
