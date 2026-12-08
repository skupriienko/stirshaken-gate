"""Quickstart example for stirshaken-gate."""

from stirshaken_gate import RmdFiling, validate_e164, validate_rmd_filing


def main() -> None:
    e164_ok = validate_e164("+12025550142")
    filing = RmdFiling(
        rmd_id="RMD0000123",
        frn="0001234567",
        status="Complete",
        shaken_status="Full",
        has_mitigation_plan=True,
    )
    res = validate_rmd_filing(filing)
    print(f"E164 valid: {e164_ok} | RMD valid: {res.valid}")


if __name__ == "__main__":
    main()
