"""US FCC RMD, STIR/SHAKEN RFC 8225 PASSporT JWS, and NENA NG911 i3 PIDF-LO Gate."""

from .engine import (
    VALID_ATTESTATIONS,
    VALID_RMD_STATUSES,
    VALID_SHAKEN_STATUSES,
    build_passport_jws,
    validate_e164,
    validate_pidf_lo_xml,
    validate_rmd_filing,
    verify_passport_jws,
)
from .license_guard import LicenseStatus, check_license
from .models import (
    GateIssue,
    PassportValidationResult,
    PidfLoResult,
    RmdFiling,
    RmdValidationResult,
)

__all__ = [
    "GateIssue",
    "LicenseStatus",
    "PassportValidationResult",
    "PidfLoResult",
    "RmdFiling",
    "RmdValidationResult",
    "VALID_ATTESTATIONS",
    "VALID_RMD_STATUSES",
    "VALID_SHAKEN_STATUSES",
    "build_passport_jws",
    "check_license",
    "validate_e164",
    "validate_pidf_lo_xml",
    "validate_rmd_filing",
    "verify_passport_jws",
]

__version__ = "0.1.2"
