from __future__ import annotations

"""Shared utilities for Styx RE tools: magic detection, entropy, encoding."""

import math
import struct
from pathlib import Path
from typing import Optional


# ── Magic bytes signatures ──────────────────────────────────────────────────

_ELF_MAGIC = b"\x7fELF"
_PE_MAGIC = b"MZ"
_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "Mach-O 32-bit",
    b"\xfe\xed\xfa\xcf": "Mach-O 64-bit",
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit (LE)",
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit (LE)",
    b"\xca\xfe\xba\xbe": "Fat Mach-O / Java class",
}


def read_file_bytes(path: str, max_bytes: int = 65536) -> bytes:
    """Read up to *max_bytes* from *path*. Raises FileNotFoundError / ValueError."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"No such file: {path}")
    if not p.is_file():
        raise ValueError(f"Not a regular file: {path}")
    with open(p, "rb") as fh:
        return fh.read(max_bytes)


# ── Magic detection ─────────────────────────────────────────────────────────

def detect_magic(data: bytes) -> Optional[dict]:
    """Return file-type metadata from magic bytes, or None if unrecognised."""
    if data[:4] == _ELF_MAGIC:
        return _parse_elf_header(data)
    if data[:2] == _PE_MAGIC:
        return _parse_pe_header(data)
    for sig, label in _MACHO_MAGICS.items():
        if data[: len(sig)] == sig:
            return {"file_type": "Mach-O", "detail": label, "arch": "unknown"}
    return None


def _parse_elf_header(data: bytes) -> dict:
    """Extract arch from ELF e_ident + e_machine."""
    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]   # 1 = LE, 2 = BE
    bitness = 64 if ei_class == 2 else 32
    endian = "little" if ei_data == 1 else "big"

    arch = "unknown"
    if len(data) >= 20:
        # e_machine is at offset 18 in ELF header
        e_machine = struct.unpack_from(
            "<H" if endian == "little" else ">H", data, 18
        )[0]
        _ELF_MACHINE_MAP = {
            0x03: "x86",
            0x3E: "x86_64",
            0x28: "ARM",
            0xB7: "AArch64",
            0x08: "MIPS",
            0x14: "PowerPC",
            0x15: "PowerPC64",
            0xF3: "RISC-V",
            0x2B: "SPARC",
        }
        arch = _ELF_MACHINE_MAP.get(e_machine, f"unknown(0x{e_machine:x})")

    return {"file_type": "ELF", "arch": arch, "bitness": bitness, "endian": endian}


def _parse_pe_header(data: bytes) -> dict:
    """Extract arch from PE optional header magic."""
    arch = "unknown"
    if len(data) >= 0x44:
        # e_lfanew at offset 0x3C
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if len(data) >= pe_offset + 6:
            # PE signature (4) + Machine (2)
            machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
            _PE_MACHINE_MAP = {
                0x014C: "x86",
                0x8664: "x86_64",
                0x01C0: "ARM",
                0xAA64: "AArch64",
            }
            arch = _PE_MACHINE_MAP.get(machine, f"unknown(0x{machine:x})")
    return {"file_type": "PE", "arch": arch}


# ── Shannon entropy ─────────────────────────────────────────────────────────

def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (bits per byte) of *data*."""
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )


# ── Encoding detection ──────────────────────────────────────────────────────

_PRINTABLE_RANGES = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}  # space-print + tab/CR/LF


def detect_encoding(data: bytes) -> str:
    """Heuristic encoding detection: utf-16le → utf-8 → ascii → binary."""
    if len(data) >= 2:
        # UTF-16LE: even bytes printable-ish, odd bytes mostly 0x00
        sample = data[:256]
        null_positions = [i for i in range(1, len(sample), 2) if sample[i] == 0x00]
        if len(null_positions) > len(sample) // 4:
            return "utf-16le"
    try:
        data[:1024].decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        pass
    # ASCII heuristic: >90% printable
    sample = data[:4096]
    printable = sum(1 for b in sample if b in _PRINTABLE_RANGES)
    if len(sample) > 0 and printable / len(sample) > 0.9:
        return "ascii"
    return "binary"
