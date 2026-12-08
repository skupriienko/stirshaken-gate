# `stirshaken-gate` Specification (v0.1.1)

## Overview

Stop carrier call-blocking and FCC RMD enforcement actions before deployment. Validates FCC Robocall Mitigation filings, RFC 8225 PASSporT JWS attestations (A/B/C), and NENA NG911 PIDF-LO XML.

## Problem Statement

Voice service providers face mandatory call blocking by downstream carriers and FCC enforcement fines when Robocall Mitigation Database filings are stale, PASSporT JWS tokens fail attestation checks, or NG911 PIDF-LO civic/geodetic XML is malformed.

## Public Python API (`stirshaken_gate`)

- `GateIssue`
- `LicenseStatus`
- `PassportValidationResult`
- `PidfLoResult`
- `RmdFiling`
- `RmdValidationResult`
- `VALID_ATTESTATIONS`
- `VALID_RMD_STATUSES`
- `VALID_SHAKEN_STATUSES`
- `build_passport_jws`
- `check_license`
- `validate_e164`
- `validate_pidf_lo_xml`
- `validate_rmd_filing`
- `verify_passport_jws`

## CLI Interface

Primary entrypoint: `stirshaken-gate`

Subcommands:

- `check-rmd`
- `verify-passport`
- `validate-pidflo`
- `check-license`

Exit codes:
- `0`: Validation passed or informational command succeeded.
- `1`: Validation failed (errors detected) or invalid arguments.

## MCP Server

Run `stirshaken-gate-mcp` for stdio Model Context Protocol integration.

## Security & Determinism

- Zero `#![forbid(unsafe_code)]` violations across Python and Rust sources.
- Zero hardcoded credentials or secret tokens.
- Offline-first deterministic validation by default.
