# `stirshaken-gate`

![Version](https://img.shields.io/badge/version-0.1.1-blue)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**FCC RMD, STIR/SHAKEN PASSporT & NG911 PIDF-LO Gate** — Stop carrier call-blocking and FCC RMD enforcement actions before deployment. Validates FCC Robocall Mitigation filings, RFC 8225 PASSporT JWS attestations (A/B/C), and NENA NG911 PIDF-LO XML.

## Why This Exists

Voice service providers face mandatory call blocking by downstream carriers and FCC enforcement fines when Robocall Mitigation Database filings are stale, PASSporT JWS tokens fail attestation checks, or NG911 PIDF-LO civic/geodetic XML is malformed.

## Quickstart & Verified Examples

Install editable or from source in Python 3.11+:

```bash
pip install -e .
stirshaken-gate check-license --json
python examples/quickstart.py
```

Key capabilities:

- **Zero Runtime Python Dependencies:** Runs on Python `>=3.11` standard library.
- **Deterministic Validation:** Repeatable pass/fail outputs suited for CI/CD gates and pre-flight audits.
- **MCP Server (`stirshaken-gate-mcp`):** Exposes deterministic validation tools over stdio MCP.

## Technical Architecture & Specialist Reference

See [docs/spec.md](docs/spec.md) for the full technical specification, schema rules, and exit codes.

- `src/stirshaken_gate/__init__.py`: Public Python API (15 exported symbols).
- `src/stirshaken_gate/cli.py`: CLI entrypoint supporting `check-rmd, verify-passport, validate-pidflo, check-license` subcommands.
- `src/stirshaken_gate/mcp_server.py`: Stdio MCP server entrypoint (`stirshaken-gate-mcp`).
- `examples/quickstart.py`: Runnable end-to-end verification script.
- `tests/`: Unit, integration, property, and mutation/fuzz test suites.

## When NOT to Use

- **Not an FCC Portal Filer or STI-CA:** Validates RMD records, JWS tokens, and PIDF-LO XML locally without issuing production STI certificates.
- **Not a Live SIP SBC/Proxy:** Built for CI/CD pre-flight checks, provisioning audits, and MCP verification rather than inline RTP/SIP switching.
- **Not Legal Counsel:** Technical validation does not replace regulatory review of FCC robocall mitigation plans.

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/