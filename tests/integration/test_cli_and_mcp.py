"""Integration tests for CLI subcommands and MCP 2026-07-28 stdio server."""

from __future__ import annotations

import io
import json
from pathlib import Path

from fcc_rmd_stir_shaken_gate import build_passport_jws
from fcc_rmd_stir_shaken_gate.cli import main as cli_main
from fcc_rmd_stir_shaken_gate.mcp_server import MCP_PROTOCOL_VERSION, serve_stdio


def test_integration_cli_end_to_end(tmp_path: Path) -> None:
    assert (
        cli_main(
            [
                "check-rmd",
                "--rmd-id",
                "RMD0012345",
                "--frn",
                "0012345678",
                "--status",
                "Active",
                "--shaken",
                "Complete",
                "--mitigation-plan",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "check-rmd",
                "--rmd-id",
                "RMD0012345",
                "--frn",
                "0012345678",
                "--status",
                "Inactive",
                "--shaken",
                "None",
            ]
        )
        == 1
    )

    tok = build_passport_jws(
        attest="A",
        orig_tn="+12025550101",
        dest_tns=["+12025550199"],
        iat=1765119000,
        origid="orig-1",
        x5u="https://certs.example.com/cert.pem",
        alg="HS256",
        hmac_secret="cli-secret",
    )
    assert (
        cli_main(
            [
                "verify-passport",
                "--token",
                tok,
                "--now-epoch",
                "1765119010",
                "--hmac-secret",
                "cli-secret",
            ]
        )
        == 0
    )

    xml_path = tmp_path / "pidflo.xml"
    xml_path.write_text(
        "<presence><geopriv><location-info>"
        "<Point><pos>38.8977 -77.0365</pos></Point>"
        "</location-info></geopriv></presence>",
        encoding="utf-8",
    )
    assert cli_main(["validate-pidflo", "--xml-file", str(xml_path)]) == 0
    assert cli_main(["check-license"]) == 0


def test_integration_mcp_stdio_session() -> None:
    tok = build_passport_jws(
        attest="A",
        orig_tn="+12025550101",
        dest_tns=["+12025550199"],
        iat=1765119000,
        origid="orig-1",
        x5u="https://certs.example.com/cert.pem",
        alg="HS256",
        hmac_secret="mcp-secret",
    )
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "verify_passport_jws",
                "arguments": {
                    "token": tok,
                    "now_epoch": 1765119005,
                    "hmac_secret": "mcp-secret",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "validate_e164",
                "arguments": {"number": "+12025550101"},
            },
        },
    ]
    stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = io.StringIO()
    assert serve_stdio(stdin=stdin, stdout=stdout) == 0

    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 5
    assert lines[0]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert lines[1]["result"] == {}
    assert len(lines[2]["result"]["tools"]) >= 4
    assert lines[3]["result"]["structuredContent"]["valid"] is True
    assert lines[4]["result"]["structuredContent"]["valid"] is True
