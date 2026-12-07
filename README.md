# fcc-rmd-stir-shaken-gate

Deterministic **US FCC Robocall Mitigation Database (RMD), STIR/SHAKEN RFC 8225 PASSporT JWS, & NENA NG911 i3 PIDF-LO** Compliance Gate:
- **FCC RMD Filing Gate**: Validates RMD ID (`RMDxxxxxxx`), 10-digit FRN, active filing status, STIR/SHAKEN implementation status, and robocall mitigation plan attestation.
- **STIR/SHAKEN RFC 8225 PASSporT JWS Gate**: Parses compact JWS headers (`alg`, `typ=passport`, `ppt=shaken`, `https://` `x5u`) and payloads (`attest` A/B/C, E.164 `orig`/`dest`, `iat` freshness, `origid`), with optional HS256 verification.
- **NENA NG911 i3 PIDF-LO Location Gate**: Safe XML parser (rejects `DOCTYPE`/`ENTITY`) validating WGS84 geodetic coordinates (`Point`/`Circle`) and civic addresses (`country`, `A1`, `A3`, `RD`, `HNO`, `PC`).
- **MCP 2026-07-28 Stdio Server**: `fcc-rmd-stir-shaken-gate-mcp` exposing 5 JSON-RPC 2.0 tools with a 4 MiB frame guard.

## Quick Start

```bash
PYTHONPATH=src python -m fcc_rmd_stir_shaken_gate.cli check-rmd \
  --rmd-id RMD0012345 --frn 0012345678 --status Active --shaken Complete --mitigation-plan

PYTHONPATH=src pytest -W error
```
