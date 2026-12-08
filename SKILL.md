---
name: stirshaken-gate
description: Validate US FCC RMD filings, STIR/SHAKEN RFC 8225 PASSporT JWS (A/B/C), and NENA NG911 i3 PIDF-LO civic/geodetic XML.
---

# stirshaken-gate

Zero-dependency Python 3.11+ gate for FCC RMD, STIR/SHAKEN PASSporT JWS, and NENA NG911 i3 PIDF-LO.

## CLI Commands

- `stirshaken-gate check-rmd --rmd-id <RMDxxxxxxx> --frn <10-digits> --status <Active|Inactive|Removed> --shaken <Complete|Partial|None> [--mitigation-plan]`
- `stirshaken-gate verify-passport --token <JWS> [--now-epoch <INT>] [--max-age-sec <INT>] [--hmac-secret <STR>]`
- `stirshaken-gate validate-pidflo --xml-file <PATH>`
- `stirshaken-gate check-license [--token <TOKEN>]`

## MCP Server (`stirshaken-gate-mcp`)

Protocol: MCP `2026-07-28` stdio JSON-RPC 2.0 (4 MiB frame guard).
Tools: `validate_rmd_filing`, `verify_passport_jws`, `build_passport_jws`, `validate_pidf_lo_xml`, `validate_e164`.
