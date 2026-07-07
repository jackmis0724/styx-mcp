from __future__ import annotations

"""hexdump — pure-Python hex dump with magic identification and entropy."""

import hashlib
from pathlib import Path

from styx.tools.common import detect_magic, read_file_bytes, shannon_entropy


def hexdump(path: str, max_bytes: int = 65536) -> dict:
    """Hexdump a binary file header with magic detection and entropy analysis.

    Returns the standard Styx RE tool format:
      {success, error, output, discovered_nodes, discovered_edges, hypothesis_updates}
    """
    try:
        data = read_file_bytes(path, max_bytes)
    except (FileNotFoundError, ValueError) as exc:
        return _fail(str(exc))

    lines: list[str] = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_part:<48s}  |{ascii_part}|")

    output = "\n".join(lines)

    # Magic detection
    magic_info = detect_magic(data)
    entropy = shannon_entropy(data)
    is_packed = entropy > 7.5

    # File hash (full file, not just header)
    try:
        full_data = Path(path).read_bytes()
        file_hash = hashlib.sha256(full_data).hexdigest()
    except OSError:
        file_hash = hashlib.sha256(data).hexdigest()

    # Build output summary
    summary_parts = [f"File: {path}", f"Size: {len(data)} bytes (header)"]
    if magic_info:
        summary_parts.append(
            f"Type: {magic_info['file_type']} ({magic_info.get('arch', 'unknown')})"
        )
    summary_parts.append(f"Entropy: {entropy:.2f} bits/byte")
    if is_packed:
        summary_parts.append("WARNING: High entropy (>7.5) — likely packed/encrypted")
    header_text = "\n".join(summary_parts)

    full_output = f"{header_text}\n{'=' * 60}\n{output}"

    # Build discovered_nodes
    nodes = []
    if magic_info:
        node = {
            "type": "binary",
            "arch": magic_info.get("arch", "unknown"),
            "file_type": magic_info["file_type"],
            "is_packed": is_packed,
            "hash": file_hash,
            "path": path,
        }
        if is_packed:
            node["packer_hint"] = "high entropy detected"
        nodes.append(node)
    else:
        nodes.append({
            "type": "binary",
            "arch": "unknown",
            "file_type": "unknown",
            "is_packed": is_packed,
            "hash": file_hash,
            "path": path,
        })

    return {
        "success": True,
        "error": None,
        "output": full_output,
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
