"""CLI entrypoint for fcc-rmd-stir-shaken-gate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import (
    validate_pidf_lo_xml,
    validate_rmd_filing,
    verify_passport_jws,
)
from .license_guard import check_license
from .models import RmdFiling


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fcc-rmd-stir-shaken-gate",
        description="US FCC RMD, STIR/SHAKEN PASSporT JWS, and NENA NG911 i3 PIDF-LO Gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_rmd = sub.add_parser("check-rmd", help="Validate an FCC RMD provider filing")
    p_rmd.add_argument("--rmd-id", required=True)
    p_rmd.add_argument("--frn", required=True)
    p_rmd.add_argument("--status", required=True)
    p_rmd.add_argument("--shaken", required=True)
    p_rmd.add_argument("--mitigation-plan", action="store_true")
    p_rmd.add_argument("--allow-unverified-upstream", action="store_true")

    p_pass = sub.add_parser("verify-passport", help="Verify an RFC 8225 PASSporT JWS")
    p_pass.add_argument("--token", required=True)
    p_pass.add_argument("--now-epoch", type=int, default=None)
    p_pass.add_argument("--max-age-sec", type=int, default=60)
    p_pass.add_argument("--hmac-secret", default=None)

    p_pidf = sub.add_parser("validate-pidflo", help="Validate a NENA NG911 PIDF-LO XML file")
    p_pidf.add_argument("--xml-file", required=True, type=Path)

    p_lic = sub.add_parser("check-license", help="Check commercial license status")
    p_lic.add_argument("--token", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run CLI and return POSIX exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "check-rmd":
        filing = RmdFiling(
            rmd_id=args.rmd_id,
            frn=args.frn,
            status=args.status,
            shaken_status=args.shaken,
            has_mitigation_plan=args.mitigation_plan,
            blocks_unverified_upstream=not args.allow_unverified_upstream,
        )
        rmd_res = validate_rmd_filing(filing)
        print(json.dumps(rmd_res.to_dict(), indent=2))
        return 0 if rmd_res.valid else 1

    if args.command == "verify-passport":
        pass_res = verify_passport_jws(
            token=args.token,
            now_epoch=args.now_epoch,
            max_age_sec=args.max_age_sec,
            hmac_secret=args.hmac_secret,
        )
        print(json.dumps(pass_res.to_dict(), indent=2))
        return 0 if pass_res.valid else 1

    if args.command == "validate-pidflo":
        xml_text = args.xml_file.read_text(encoding="utf-8")
        pidf_res = validate_pidf_lo_xml(xml_text)
        print(json.dumps(pidf_res.to_dict(), indent=2))
        return 0 if pidf_res.valid else 1

    if args.command == "check-license":
        status = check_license(token=args.token)
        print(json.dumps(status.to_dict(), indent=2))
        return 0 if status.authorized else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
