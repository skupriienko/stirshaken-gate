"""Fuzz tests for malformed PASSporT JWS tokens, PIDF-LO XML, and MCP frames."""

from __future__ import annotations

import json

from fcc_rmd_stir_shaken_gate import validate_pidf_lo_xml, verify_passport_jws
from fcc_rmd_stir_shaken_gate.mcp_server import MAX_FRAME_BYTES, handle_request


def test_fuzz_malformed_jws_tokens_never_crash() -> None:
    for bad in ("", "a.b", "a.b.c.d", "!!!.@@@.###", "e30.e30.e30"):
        res = verify_passport_jws(bad)
        assert res.valid is False
        assert len(res.issues) >= 1


def test_fuzz_malformed_pidf_lo_xml() -> None:
    for sample in (
        "",
        "   ",
        "<broken",
        "<presence/>",
        "<presence><pos>not-a-number</pos></presence>",
        "<presence><pos>10.0</pos></presence>",
    ):
        res = validate_pidf_lo_xml(sample)
        assert res.valid is False
        assert len(res.issues) >= 1


def test_fuzz_mcp_frame_guard_and_invalid_json() -> None:
    oversized = "k" * (MAX_FRAME_BYTES + 1)
    err = handle_request(oversized)
    assert err is not None
    assert err["error"]["code"] == -32000

    bad_json = handle_request("{bad")
    assert bad_json is not None
    assert bad_json["error"]["code"] == -32700

    bad_rpc = handle_request(json.dumps({"jsonrpc": "1.0", "id": 1, "method": "ping"}))
    assert bad_rpc is not None
    assert bad_rpc["error"]["code"] == -32600
