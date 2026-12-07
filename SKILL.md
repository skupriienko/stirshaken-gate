---
name: fcc-rmd-stir-shaken-gate
description: Validate US FCC RMD filings, STIR/SHAKEN RFC 8225 PASSporT JWS (A/B/C), and NENA NG911 i3 PIDF-LO civic/geodetic XML.
---

# fcc-rmd-stir-shaken-gate

Zero-dependency Python 3.11+ gate for FCC RMD, STIR/SHAKEN PASSporT JWS, and NENA NG911 i3 PIDF-LO.

## CLI Commands

- `fcc-rmd-stir-shaken-gate check-rmd --rmd-id <RMDxxxxxxx> --frn <10-digits> --status <Active|Inactive|Removed> --shaken <Complete|Partial|None> [--mitigation-plan]`
- `fcc-rmd-stir-shaken-gate verify-passport --token <JWS> [--now-epoch <INT>] [--max-age-sec <INT>] [--hmac-secret <STR>]`
- `fcc-rmd-stir-shaken-gate validate-pidflo --xml-file <PATH>`
- `fcc-rmd-stir-shaken-gate check-license [--token <TOKEN>]`

## MCP Server (`fcc-rmd-stir-shaken-gate-mcp`)

Protocol: MCP `2026-07-28` stdio JSON-RPC 2.0 (4 MiB frame guard).
Tools: `validate_rmd_filing`, `verify_passport_jws`, `build_passport_jws`, `validate_pidf_lo_xml`, `validate_e164`.
