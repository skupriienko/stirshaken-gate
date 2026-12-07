"""MCP 2026-07-28 stdio JSON-RPC 2.0 server for fcc-rmd-stir-shaken-gate."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .engine import (
    build_passport_jws,
    validate_e164,
    validate_pidf_lo_xml,
    validate_rmd_filing,
    verify_passport_jws,
)
from .models import RmdFiling

MCP_PROTOCOL_VERSION = "2026-07-28"
MAX_FRAME_BYTES = 4 * 1024 * 1024  # 4 MiB guard

TOOLS: list[dict[str, Any]] = [
    {
        "name": "validate_rmd_filing",
        "description": "Validate an FCC Robocall Mitigation Database (RMD) provider filing.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rmd_id": {"type": "string"},
                "frn": {"type": "string"},
                "status": {"type": "string"},
                "shaken_status": {"type": "string"},
                "has_mitigation_plan": {"type": "boolean"},
                "blocks_unverified_upstream": {"type": "boolean"},
            },
            "required": ["rmd_id", "frn", "status", "shaken_status", "has_mitigation_plan"],
        },
    },
    {
        "name": "verify_passport_jws",
        "description": "Validate a STIR/SHAKEN RFC 8225 PASSporT compact JWS (A/B/C).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "now_epoch": {"type": "integer"},
                "max_age_sec": {"type": "integer"},
                "hmac_secret": {"type": "string"},
            },
            "required": ["token"],
        },
    },
    {
        "name": "build_passport_jws",
        "description": "Build a compact RFC 8225 STIR/SHAKEN PASSporT JWS.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "attest": {"type": "string"},
                "orig_tn": {"type": "string"},
                "dest_tns": {"type": "array", "items": {"type": "string"}},
                "iat": {"type": "integer"},
                "origid": {"type": "string"},
                "x5u": {"type": "string"},
                "alg": {"type": "string"},
                "hmac_secret": {"type": "string"},
            },
            "required": ["attest", "orig_tn", "dest_tns", "iat", "origid", "x5u"],
        },
    },
    {
        "name": "validate_pidf_lo_xml",
        "description": "Validate NENA NG911 i3 PIDF-LO civic and geodetic XML location.",
        "inputSchema": {
            "type": "object",
            "properties": {"xml_text": {"type": "string"}},
            "required": ["xml_text"],
        },
    },
    {
        "name": "validate_e164",
        "description": "Check whether a telephone number conforms to E.164 format.",
        "inputSchema": {
            "type": "object",
            "properties": {"number": {"type": "string"}},
            "required": ["number"],
        },
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "validate_rmd_filing":
        filing = RmdFiling(
            rmd_id=str(args["rmd_id"]),
            frn=str(args["frn"]),
            status=str(args["status"]),
            shaken_status=str(args["shaken_status"]),
            has_mitigation_plan=bool(args["has_mitigation_plan"]),
            blocks_unverified_upstream=bool(args.get("blocks_unverified_upstream", True)),
        )
        return validate_rmd_filing(filing).to_dict()

    if name == "verify_passport_jws":
        now_epoch = int(args["now_epoch"]) if args.get("now_epoch") is not None else None
        hmac_sec = str(args["hmac_secret"]) if args.get("hmac_secret") is not None else None
        return verify_passport_jws(
            token=str(args["token"]),
            now_epoch=now_epoch,
            max_age_sec=int(args.get("max_age_sec", 60)),
            hmac_secret=hmac_sec,
        ).to_dict()

    if name == "build_passport_jws":
        dest_raw = args.get("dest_tns")
        if not isinstance(dest_raw, list):
            raise ValueError("'dest_tns' must be a list")
        token = build_passport_jws(
            attest=str(args["attest"]),
            orig_tn=str(args["orig_tn"]),
            dest_tns=[str(x) for x in dest_raw],
            iat=int(args["iat"]),
            origid=str(args["origid"]),
            x5u=str(args["x5u"]),
            alg=str(args.get("alg", "HS256")),
            hmac_secret=str(args.get("hmac_secret", "dev-shaken-secret")),
        )
        return {"token": token}

    if name == "validate_pidf_lo_xml":
        return validate_pidf_lo_xml(str(args["xml_text"])).to_dict()

    if name == "validate_e164":
        num = str(args["number"])
        return {"valid": validate_e164(num), "number": num}

    raise KeyError(f"Unknown tool: {name}")


def handle_request(raw_line: str) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request line."""
    if len(raw_line.encode("utf-8")) > MAX_FRAME_BYTES:
        return _jsonrpc_error(None, -32000, "Frame exceeds 4 MiB limit")

    try:
        msg = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc}")

    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")

    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "fcc-rmd-stir-shaken-gate-mcp",
                    "version": __version__,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        if not isinstance(params, dict) or "name" not in params:
            return _jsonrpc_error(req_id, -32602, "Missing tool name")
        tool_name = str(params["name"])
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Tool arguments must be an object")
        try:
            payload = _call_tool(tool_name, arguments)
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32601, str(exc))
        except (ValueError, TypeError) as exc:
            return _jsonrpc_error(req_id, -32602, f"Invalid arguments: {exc}")
        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "structuredContent": payload,
                "isError": False,
            },
        )

    if req_id is None:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    """Run MCP 2026-07-28 stdio loop until EOF."""
    while True:
        line = stdin.readline(MAX_FRAME_BYTES + 2)
        if not line:
            break
        stripped = line.rstrip("\r\n")
        if not stripped:
            continue
        response = handle_request(stripped)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
    return 0


def main() -> int:
    """Entrypoint for fcc-rmd-stir-shaken-gate-mcp."""
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
