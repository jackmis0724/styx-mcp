from __future__ import annotations

"""xref — cross-reference analysis: call graph overview and per-address xrefs."""

from collections import defaultdict

from styx.tools.common import read_file_bytes
from styx.tools.disasm import (
    _detect_function_boundaries,
    _extract_xrefs,
    _maybe_get_elf_entry,
    _resolve_arch,
)

try:
    from capstone import Cs
except ImportError as _exc:
    raise ImportError("capstone is required: pip install capstone") from _exc


# ── Helper: find which function owns an address ────────────────────────────

def _addr_to_func(addr: int, functions: list[dict]) -> dict | None:
    """Return the function dict whose range covers *addr*, or None."""
    for func in functions:
        if func["addr"] <= addr < func["addr"] + func["size"]:
            return func
    return None


# ── Helper: extract string references near an address ──────────────────────

_PRINTABLE_RANGES = set(range(0x20, 0x7F))


def _find_string_refs(data: bytes, base_addr: int, func: dict, cs: Cs) -> list[dict]:
    """Scan for lea/mov instructions referencing ASCII strings inside *func*."""
    start = func["addr"] - base_addr
    end = start + func["size"]
    func_code = data[start:end]
    refs: list[dict] = []

    for insn in cs.disasm(func_code, func["addr"]):
        if insn.mnemonic not in ("lea", "mov"):
            continue
        # Check if any operand references a memory offset within our binary
        for op in insn.operands:
            # capstone exposes mem.disp for memory operands
            target = None
            if hasattr(op, "mem") and op.mem.disp:
                target = op.mem.disp
            elif hasattr(op, "imm") and op.imm:
                target = op.imm

            if target is None:
                continue
            if not (base_addr <= target < base_addr + len(data)):
                continue

            # Check if the target points to printable ASCII (min 4 chars)
            off = target - base_addr
            end_scan = min(off + 256, len(data))
            run = 0
            for i in range(off, end_scan):
                if data[i] in _PRINTABLE_RANGES:
                    run += 1
                else:
                    break
            if run >= 4:
                raw = data[off : off + run]
                try:
                    text = raw.decode("ascii", errors="replace")
                except Exception:
                    continue
                refs.append({
                    "from": insn.address,
                    "to": target,
                    "rel_type": "string_ref",
                    "text": text[:80],
                })

    return refs


# ── Main entry point ───────────────────────────────────────────────────────

def xref(binary_path: str, addr: int = 0, arch: str = "auto") -> dict:
    """Cross-reference analysis for a binary.

    addr=0  → overview: all functions and the call graph edges between them.
    addr≠0  → detail: callers, callees, and string refs for the function
              containing *addr*.

    Returns the standard Styx RE tool format:
      {success, error, output, discovered_nodes, discovered_edges, hypothesis_updates}
    """
    try:
        data = read_file_bytes(binary_path)
    except (FileNotFoundError, ValueError) as exc:
        return _fail(str(exc))

    try:
        cs_arch, cs_mode = _resolve_arch(binary_path, data, arch)
    except ValueError as exc:
        return _fail(str(exc))

    cs = Cs(cs_arch, cs_mode)
    cs.detail = True  # NOTE: required for operand access (lea/mov string refs)
    base_addr = _maybe_get_elf_entry(data) if addr == 0 else 0

    # Detect functions and raw xrefs
    functions = _detect_function_boundaries(data, base_addr, cs)
    raw_edges = _extract_xrefs(data, base_addr, cs)

    # Build addr→func lookup
    func_map: dict[int, dict] = {f["addr"]: f for f in functions}

    # Filter to in-range edges and label with function names
    edges: list[dict] = []
    for e in raw_edges:
        if not (base_addr <= e["to"] < base_addr + len(data)):
            continue
        caller = _addr_to_func(e["from"], functions)
        callee = _addr_to_func(e["to"], functions)
        edges.append({
            "from": e["from"],
            "to": e["to"],
            "rel_type": e["rel_type"],
            "caller_name": caller["name"] if caller else None,
            "callee_name": callee["name"] if callee else None,
        })

    # ── Overview mode (addr=0) ─────────────────────────────────────────────
    if addr == 0:
        return _overview(functions, edges)

    # ── Detail mode (addr≠0) ──────────────────────────────────────────────
    return _detail(binary_path, data, base_addr, cs, functions, edges, addr)


def _overview(functions: list[dict], edges: list[dict]) -> dict:
    """Return call-graph summary: nodes + edges + human-readable output."""
    nodes = [
        {"type": "function", "name": f["name"], "addr": f["addr"], "size": f["size"]}
        for f in functions
    ]

    # Build human-readable summary
    output_lines = [
        f"Call graph: {len(functions)} functions, {len(edges)} edges\n",
    ]
    # Group by caller
    callers: dict[str, list[str]] = defaultdict(list)
    for e in edges:
        if e["rel_type"] == "calls" and e["callee_name"]:
            callers[e["caller_name"] or f"0x{e['from']:x}"].append(e["callee_name"])

    for caller, callees in sorted(callers.items()):
        output_lines.append(f"  {caller} -> {', '.join(sorted(set(callees)))}")

    if not callers:
        output_lines.append("  (no call edges detected)")

    return {
        "success": True,
        "error": None,
        "output": "\n".join(output_lines),
        "discovered_nodes": nodes,
        "discovered_edges": edges,
        "hypothesis_updates": [],
    }


def _detail(
    binary_path: str,
    data: bytes,
    base_addr: int,
    cs: Cs,
    functions: list[dict],
    edges: list[dict],
    addr: int,
) -> dict:
    """Return xrefs for the function containing *addr*."""
    target_func = _addr_to_func(addr, functions)
    if target_func is None:
        return _fail(f"Address 0x{addr:x} not inside any detected function")

    func_name = target_func["name"]
    func_addr = target_func["addr"]

    # Callers: edges where 'to' is inside this function
    callers = [
        e for e in edges
        if e["rel_type"] == "calls"
        and func_addr <= e["to"] < func_addr + target_func["size"]
    ]

    # Callees: edges where 'from' is inside this function
    callees = [
        e for e in edges
        if e["rel_type"] == "calls"
        and func_addr <= e["from"] < func_addr + target_func["size"]
    ]

    # String references
    str_refs = _find_string_refs(data, base_addr, target_func, cs)

    # Build output
    output_lines = [f"Xrefs for {func_name} (0x{func_addr:x}):\n"]

    output_lines.append(f"Callers ({len(callers)}):")
    for c in callers:
        cn = c["caller_name"] or f"0x{c['from']:x}"
        output_lines.append(f"  {cn} @ 0x{c['from']:x}")

    output_lines.append(f"\nCallees ({len(callees)}):")
    for c in callees:
        cn = c["callee_name"] or f"0x{c['to']:x}"
        output_lines.append(f"  {cn} @ 0x{c['to']:x}")

    if str_refs:
        output_lines.append(f"\nString refs ({len(str_refs)}):")
        for sr in str_refs:
            output_lines.append(f"  0x{sr['from']:x} -> \"{sr['text']}\"")

    # Nodes: this function + all connected functions
    connected: list[dict] = [{"type": "function", "name": func_name, "addr": func_addr, "size": target_func["size"]}]
    for e in callers:
        if e["caller_name"]:
            connected.append({"type": "function", "name": e["caller_name"], "addr": e["from"], "size": 0})
    for e in callees:
        if e["callee_name"]:
            connected.append({"type": "function", "name": e["callee_name"], "addr": e["to"], "size": 0})

    # Edges: callers + callees
    detail_edges = callers + callees

    return {
        "success": True,
        "error": None,
        "output": "\n".join(output_lines),
        "discovered_nodes": connected,
        "discovered_edges": detail_edges,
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
