# Commercial License & Community Grant (`LICENSE-COMMERCIAL.md`)

**Copyright (c) 2026 Serhii Kupriienko (`fcc-rmd-stir-shaken-gate`). All rights reserved.**

This repository operates under an **Open-Core Dual-Contour Model** combining an open-source core (**`Apache-2.0`**, [`LICENSE`](LICENSE)) with a commercial **Common Paper Software License Agreement (Version 1.0)** Cover Page for carrier-grade telecom and multi-tenant SaaS deployments.

## 1. Permanently Open-Source Core (`Apache-2.0`)

The following components remain permanently free and open-source under the **Apache License, Version 2.0**:
- Local CLI (`fcc-rmd-stir-shaken-gate`) for FCC RMD filing validation, STIR/SHAKEN RFC 8225 PASSporT JWS checks, and NENA NG911 i3 PIDF-LO XML validation.
- Pure-Python 3.11+ stdlib engine (`fcc_rmd_stir_shaken_gate.engine`).
- Local MCP stdio server (`fcc-rmd-stir-shaken-gate-mcp`).

## 2. Commercial Enterprise Tier (`$199.00/mo` per Workspace)

A commercial license (`FCC_RMD_GATE_LICENSE` token with `FCC_RMD_GATE_ENFORCE_LICENSE=1`) is required for:
1. Organizations with **200+ employees** or **`>= $10M USD`** annual gross revenue running production SIP/SBC call-authentication or NG911 emergency routing pipelines.
2. Multi-tenant hosted SaaS or CPaaS gateways embedding `fcc-rmd-stir-shaken-gate` for third-party carriers.

## 3. Community Seed Grant (`$0/mo`, `< 200` Employees)

Organizations with fewer than 200 employees and less than $10M USD annual gross revenue may self-host for internal telecom compliance at no cost (`FCC_RMD_GATE_ENFORCE_LICENSE=0`).
