"""MCP stdio server — exposes hexdump / disasm / strings / xref to hermes-agent.

Launch:  python -m styx.mcp_server
Config:  mcp_servers.styx.command = ["python", "-m", "styx.mcp_server"]

Protocol: JSON-RPC 2.0 over stdin/stdout (MCP stdio transport).
"""

from __future__ import annotations

import json
import sys
from typing import Any

from styx.tools.disasm import disasm
from styx.tools.ghidra import ghidra_decompile, ghidra_available
from styx.tools.hexdump import hexdump
from styx.tools.strings import strings as strings_tool
from styx.tools.xref import xref

from styx.tools.deobfuscate import deobfuscate

try:
    from styx.tools.angr import angr_analyze
    _ANGR_AVAILABLE = True
except ImportError:
    _ANGR_AVAILABLE = False

# ── Tool definitions ────────────────────────────────────────────────────────

TOOLS: list[dict[str, Any]] = [
    {
        "name": "hexdump",
        "description": "Hex dump of a binary file header with magic detection and entropy analysis.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to the binary file."},
                "max_bytes": {"type": "integer", "description": "Max bytes to dump.", "default": 65536},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "disasm",
        "description": "Disassemble a binary file with capstone. Auto-detects architecture from file header.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to the binary file."},
                "arch": {"type": "string", "description": "Architecture hint (auto, x86, x86_64).", "default": "auto"},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "strings",
        "description": "Extract and classify printable strings (ASCII, UTF-16LE, UTF-8) from a binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to the binary file."},
                "min_length": {"type": "integer", "description": "Minimum string length.", "default": 4},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "xref",
        "description": "Cross-reference analysis. Without addr: call-graph overview. With addr: callers/callees/string refs for that function.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to the binary file."},
                "addr": {"type": "integer", "description": "Address to query (0 = overview mode).", "default": 0},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "ghidra",
        "description": "Decompile a binary using Ghidra headless (Java backend). Returns C pseudocode for all functions. Requires Ghidra installed (Arch: pacman -S ghidra).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to the binary file to decompile."},
                "func_addr": {"type": "integer", "description": "Specific function address to decompile (0 = all functions).", "default": 0},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "angr",
        "description": "Symbolic execution via angr. Find paths to a target address, extract CFG, or avoid specific addresses.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to the binary file."},
                "mode": {"type": "string", "description": "Analysis mode: cfg, explore, or avoid.", "default": "explore"},
                "target_addr": {"type": "integer", "description": "Target address (for explore/avoid mode).", "default": 0},
                "avoid_addr": {"type": "integer", "description": "Address to avoid (for avoid mode).", "default": 0},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "deobfuscate",
        "description": "Deobfuscate OLLVM control-flow flattening via PyGhidra headless. Automatically identifies the state variable, recovers original CFG, and patches conditional jumps into direct jumps. Outputs a patched binary stripped of the dispatch loop.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to the OLLVM-flattened binary."},
                "output_path": {"type": "string", "description": "Where to write the patched binary (default: <binary>-deobf)."},
            },
            "required": ["binary_path"],
        },
    },
]

# ── Tool dispatch ───────────────────────────────────────────────────────────

_HANDLERS = {
    "hexdump": lambda args: hexdump(args["binary_path"], max_bytes=args.get("max_bytes", 65536)),
    "disasm": lambda args: disasm(args["binary_path"], arch=args.get("arch", "auto")),
    "strings": lambda args: strings_tool(args["binary_path"], min_length=args.get("min_length", 4)),
    "xref": lambda args: xref(args["binary_path"], addr=args.get("addr", 0)),
    "ghidra": lambda args: ghidra_decompile(args["binary_path"], func_addr=args.get("func_addr", 0)),
    "angr": lambda args: _angr_handler(args),
    "deobfuscate": lambda args: deobfuscate(args["binary_path"], output_path=args.get("output_path")),
}


def _angr_handler(args: dict[str, Any]) -> dict[str, Any]:
    """Dispatch angr analysis by mode."""
    if not _ANGR_AVAILABLE:
        return {"success": False, "error": "angr not installed. pip install angr", "output": ""}
    mode = args.get("mode", "explore")
    return angr_analyze(
        args["binary_path"],
        mode=mode,
        target_addr=args.get("target_addr", 0),
        avoid_addr=args.get("avoid_addr", 0),
    )


def _handle_tools_call(params: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a tools/call request and return the MCP result payload."""
    name = params.get("name", "")
    args = params.get("arguments", {})
    handler = _HANDLERS.get(name)
    if handler is None:
        return {"content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool: {name}"})}], "isError": True}
    try:
        result = handler(args)
    except Exception as exc:
        return {"content": [{"type": "text", "text": json.dumps({"error": str(exc)})}], "isError": True}
    return {"content": [{"type": "text", "text": json.dumps(result, default=str)}]}


# ── JSON-RPC loop ───────────────────────────────────────────────────────────

_CAPABILITIES = {"tools": {"listChanged": False}}

_SERVER_INFO = {"name": "styx", "version": "0.1.0"}


def _make_response(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _make_error(req_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _dispatch(request: dict[str, Any]) -> dict[str, Any] | None:
    """Route a single JSON-RPC request. Returns None for notifications (no id)."""
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params", {})

    if method == "initialize":
        return _make_response(req_id, {
            "protocolVersion": "2024-11-05",
            "capabilities": _CAPABILITIES,
            "serverInfo": _SERVER_INFO,
        })

    if method == "notifications/initialized":
        return None  # notification — no response

    if method == "tools/list":
        return _make_response(req_id, {"tools": TOOLS})

    if method == "tools/call":
        return _make_response(req_id, _handle_tools_call(params))

    if req_id is not None:
        return _make_error(req_id, -32601, f"Method not found: {method}")
    return None


def main() -> None:
    """Run the MCP stdio server loop."""
    # Line-buffered stdout for responsive JSON-RPC
    stdout = sys.stdout.buffer

    for raw_line in sys.stdin.buffer:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            resp = _make_error(None, -32700, "Parse error")
            stdout.write(json.dumps(resp).encode() + b"\n")
            stdout.flush()
            continue

        response = _dispatch(request)
        if response is not None:
            stdout.write(json.dumps(response).encode() + b"\n")
            stdout.flush()


if __name__ == "__main__":
    main()
