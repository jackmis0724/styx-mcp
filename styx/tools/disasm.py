from __future__ import annotations

"""disasm — capstone-based linear disassembly with function boundary detection."""

import struct
from typing import Optional

from styx.tools.common import detect_magic, read_file_bytes

# capstone is a declared dependency — import at module level so the error is loud.
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_OP_IMM
except ImportError as _exc:
    raise ImportError(
        "capstone is required: pip install capstone"
    ) from _exc


# ── Architecture resolution ─────────────────────────────────────────────────

_ARCH_MAP = {
    "x86": (CS_ARCH_X86, CS_MODE_32),
    "x86_64": (CS_ARCH_X86, CS_MODE_64),
}


def _resolve_arch(path: str, data: bytes, arch_hint: str) -> tuple[int, int]:
    """Return (cs_arch, cs_mode) from hint or auto-detected file header."""
    if arch_hint != "auto":
        key = arch_hint.lower().replace("-", "_")
        if key in _ARCH_MAP:
            return _ARCH_MAP[key]
        raise ValueError(f"Unsupported arch hint: {arch_hint}")

    magic = detect_magic(data)
    if magic is None:
        raise ValueError("Cannot detect architecture: unknown file format")

    arch = magic.get("arch", "unknown")
    if arch in _ARCH_MAP:
        return _ARCH_MAP[arch]

    raise ValueError(f"Cannot disassemble arch: {arch}")


# ── Function prologue patterns ──────────────────────────────────────────────

_X86_PROLOGUES: list[tuple[bytes, int]] = [
    # push rbp; mov rbp, rsp  (x86_64)
    (b"\x55\x48\x89\xe5", 2),
    # push ebp; mov ebp, esp  (x86_32)
    (b"\x55\x89\xe5", 2),
    # push rbp; push r12  (common callee-save prologue)
    (b"\x55\x41\x54", 2),
    # sub rsp, imm  (leaf function, frameless)
    (b"\x48\x83\xec", 1),
    # endbr64; push rbp  (CET-enabled)
    (b"\xf3\x0f\x1e\xfa\x55", 2),
]


def _detect_function_boundaries(
    code: bytes,
    base_addr: int,
    cs: Cs,
) -> list[dict]:
    """Linear-scan function boundary detection via prologue matching + call targets."""
    func_starts: dict[int, int] = {}  # addr → estimated size placeholder

    # Phase 1: prologue scan
    for pattern, min_size in _X86_PROLOGUES:
        idx = 0
        while True:
            pos = code.find(pattern, idx)
            if pos == -1:
                break
            func_starts[base_addr + pos] = min_size
            idx = pos + 1

    # Phase 2: call target extraction → those are also function entry points
    for insn in cs.disasm(code, base_addr):
        if insn.mnemonic == "call" and insn.operands:
            for op in insn.operands:
                if op.type == CS_OP_IMM:
                    target = op.imm
                    if base_addr <= target < base_addr + len(code):
                        func_starts.setdefault(target, 1)

    if not func_starts:
        # Fallback: treat the whole blob as one function
        return [{
            "name": f"sub_{base_addr:x}",
            "addr": base_addr,
            "size": len(code),
        }]

    # Sort by address and estimate sizes
    sorted_addrs = sorted(func_starts.keys())
    functions: list[dict] = []
    for i, addr in enumerate(sorted_addrs):
        if i + 1 < len(sorted_addrs):
            size = sorted_addrs[i + 1] - addr
        else:
            size = (base_addr + len(code)) - addr
        functions.append({
            "name": f"sub_{addr:x}",
            "addr": addr,
            "size": size,
        })

    return functions


def _extract_xrefs(code: bytes, base_addr: int, cs: Cs) -> list[dict]:
    """Extract call/jmp cross-references (from → to)."""
    edges: list[dict] = []
    for insn in cs.disasm(code, base_addr):
        if insn.mnemonic in ("call", "jmp") and insn.operands:
            for op in insn.operands:
                if op.type == CS_OP_IMM:
                    edges.append({
                        "from": insn.address,
                        "to": op.imm,
                        "rel_type": "calls" if insn.mnemonic == "call" else "jumps",
                    })
    return edges


# ── Main entry point ────────────────────────────────────────────────────────

def disasm(
    path: str,
    base_addr: int = 0,
    arch: str = "auto",
    max_funcs: int = 100,
) -> dict:
    """Disassemble a binary file with capstone.

    Returns the standard Styx RE tool format:
      {success, error, output, discovered_nodes, discovered_edges, hypothesis_updates}
    """
    try:
        data = read_file_bytes(path)
    except (FileNotFoundError, ValueError) as exc:
        return _fail(str(exc))

    try:
        cs_arch, cs_mode = _resolve_arch(path, data, arch)
    except ValueError as exc:
        return _fail(str(exc))

    cs = Cs(cs_arch, cs_mode)

    # If base_addr not given, try to extract from ELF
    if base_addr == 0:
        base_addr = _maybe_get_elf_entry(data)

    # Detect functions
    functions = _detect_function_boundaries(data, base_addr, cs)
    if len(functions) > max_funcs:
        functions = functions[:max_funcs]

    # Extract xrefs
    xrefs = _extract_xrefs(data, base_addr, cs)

    # Build human-readable output
    output_lines: list[str] = []
    for func in functions:
        addr = func["addr"]
        size = func["size"]
        name = func["name"]
        output_lines.append(f"\n{name} (0x{addr:x}, {size} bytes):")

        func_code = data[addr - base_addr : addr - base_addr + size]
        for insn in cs.disasm(func_code, addr):
            output_lines.append(f"  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")

    # Build discovered_nodes
    nodes = [
        {
            "type": "function",
            "name": f["name"],
            "addr": f["addr"],
            "size": f["size"],
        }
        for f in functions
    ]

    # Build discovered_edges (filter to in-range targets only)
    valid_edges = [
        e for e in xrefs
        if base_addr <= e["to"] < base_addr + len(data)
    ]

    return {
        "success": True,
        "error": None,
        "output": "\n".join(output_lines).strip(),
        "discovered_nodes": nodes,
        "discovered_edges": valid_edges,
        "hypothesis_updates": [],
    }


def _maybe_get_elf_entry(data: bytes) -> int:
    """Try to read e_entry from ELF header to use as base address."""
    if len(data) < 24 or data[:4] != b"\x7fELF":
        return 0
    ei_class = data[4]
    if ei_class == 2 and len(data) >= 0x20:
        # 64-bit ELF: e_entry at offset 0x18
        return struct.unpack_from("<Q", data, 0x18)[0]
    if ei_class == 1 and len(data) >= 0x18:
        # 32-bit ELF: e_entry at offset 0x18
        return struct.unpack_from("<I", data, 0x18)[0]
    return 0


def _fail(msg: str) -> dict:
    return {
        "success": False,
        "error": msg,
        "output": "",
        "discovered_nodes": [],
        "discovered_edges": [],
        "hypothesis_updates": [],
    }
