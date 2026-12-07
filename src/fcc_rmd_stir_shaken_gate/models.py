"""Data models for FCC RMD, STIR/SHAKEN PASSporT JWS, and NENA NG911 PIDF-LO."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class GateIssue:
    """Single compliance or verification error."""

    code: str
    message: str
    field: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RmdFiling:
    """FCC Robocall Mitigation Database (RMD) provider filing record."""

    rmd_id: str
    frn: str
    status: str
    shaken_status: str
    has_mitigation_plan: bool
    blocks_unverified_upstream: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RmdValidationResult:
    """Result of validating an FCC RMD provider filing."""

    valid: bool
    rmd_id: str
    frn: str
    status: str
    issues: tuple[GateIssue, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "rmd_id": self.rmd_id,
            "frn": self.frn,
            "status": self.status,
            "issues": [i.to_dict() for i in self.issues],
        }


@dataclass(frozen=True, slots=True)
class PassportValidationResult:
    """Result of validating a STIR/SHAKEN RFC 8225 PASSporT JWS."""

    valid: bool
    alg: str
    attest: str
    orig_tn: str
    dest_tns: tuple[str, ...]
    iat: int | None
    x5u: str
    origid: str
    signature_verified: bool
    issues: tuple[GateIssue, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "alg": self.alg,
            "attest": self.attest,
            "orig_tn": self.orig_tn,
            "dest_tns": list(self.dest_tns),
            "iat": self.iat,
            "x5u": self.x5u,
            "origid": self.origid,
            "signature_verified": self.signature_verified,
            "issues": [i.to_dict() for i in self.issues],
        }


@dataclass(frozen=True, slots=True)
class PidfLoResult:
    """Result of validating a NENA NG911 i3 PIDF-LO XML location document."""

    valid: bool
    has_geodetic: bool
    has_civic: bool
    latitude: float | None
    longitude: float | None
    country: str
    location_digest: str
    issues: tuple[GateIssue, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "has_geodetic": self.has_geodetic,
            "has_civic": self.has_civic,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "country": self.country,
            "location_digest": self.location_digest,
            "issues": [i.to_dict() for i in self.issues],
        }
