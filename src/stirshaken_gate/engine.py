"""Core FCC RMD, STIR/SHAKEN RFC 8225 PASSporT JWS, and NENA NG911 PIDF-LO engine."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any

from .models import (
    GateIssue,
    PassportValidationResult,
    PidfLoResult,
    RmdFiling,
    RmdValidationResult,
)

VALID_RMD_STATUSES: frozenset[str] = frozenset({"ACTIVE", "INACTIVE", "DEFICIENT", "REMOVED"})
VALID_SHAKEN_STATUSES: frozenset[str] = frozenset({"COMPLETE", "PARTIAL", "NONE"})
VALID_ATTESTATIONS: frozenset[str] = frozenset({"A", "B", "C"})

_RMD_ID_RE = re.compile(r"^RMD\d{7}$")
_FRN_RE = re.compile(r"^\d{10}$")
_E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_UNSAFE_XML_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


def validate_e164(raw: str) -> bool:
    """Return True if raw string is a valid E.164 telephone number (+15551234567)."""
    return bool(_E164_RE.match(raw.strip()))


def validate_rmd_filing(filing: RmdFiling) -> RmdValidationResult:
    """Validate an FCC Robocall Mitigation Database provider filing."""
    rmd_id = filing.rmd_id.strip().upper()
    frn = filing.frn.strip()
    status = filing.status.strip().upper()
    shaken = filing.shaken_status.strip().upper()
    issues: list[GateIssue] = []

    if not _RMD_ID_RE.match(rmd_id):
        issues.append(
            GateIssue(
                code="INVALID_RMD_ID",
                message=f"RMD ID must match RMDxxxxxxx (7 digits), got {rmd_id!r}",
                field="rmd_id",
            )
        )

    if not _FRN_RE.match(frn):
        issues.append(
            GateIssue(
                code="INVALID_FRN",
                message=f"FCC FRN must be exactly 10 digits, got {frn!r}",
                field="frn",
            )
        )

    if status not in VALID_RMD_STATUSES:
        issues.append(
            GateIssue(
                code="UNKNOWN_RMD_STATUS",
                message=f"Unsupported RMD status {status!r}",
                field="status",
            )
        )
    elif status != "ACTIVE":
        issues.append(
            GateIssue(
                code="RMD_NOT_ACTIVE",
                message=f"Provider RMD status is {status}; traffic must be blocked",
                field="status",
            )
        )

    if shaken not in VALID_SHAKEN_STATUSES:
        issues.append(
            GateIssue(
                code="INVALID_SHAKEN_STATUS",
                message=f"Unsupported STIR/SHAKEN status {shaken!r}",
                field="shaken_status",
            )
        )

    if not filing.has_mitigation_plan:
        issues.append(
            GateIssue(
                code="MISSING_MITIGATION_PLAN",
                message="Robocall Mitigation Plan attestation is mandatory",
                field="has_mitigation_plan",
            )
        )

    if not filing.blocks_unverified_upstream:
        issues.append(
            GateIssue(
                code="UNVERIFIED_UPSTREAM_ALLOWED",
                message="Provider must block unverified/non-RMD upstream traffic",
                field="blocks_unverified_upstream",
            )
        )

    return RmdValidationResult(
        valid=len(issues) == 0,
        rmd_id=rmd_id,
        frn=frn,
        status=status,
        issues=tuple(issues),
    )


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(segment: str) -> bytes:
    pad_len = (-len(segment)) % 4
    padded = segment + ("=" * pad_len)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def build_passport_jws(
    attest: str,
    orig_tn: str,
    dest_tns: list[str],
    iat: int,
    origid: str,
    x5u: str,
    alg: str = "HS256",
    hmac_secret: str = "dev-shaken-secret",
) -> str:
    """Build a compact RFC 8225 STIR/SHAKEN PASSporT JWS for testing or signing."""
    header = {"alg": alg, "typ": "passport", "ppt": "shaken", "x5u": x5u}
    payload = {
        "attest": attest,
        "dest": {"tn": dest_tns},
        "iat": iat,
        "orig": {"tn": orig_tn},
        "origid": origid,
    }
    h_b64 = _b64u_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_b64 = _b64u_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    if alg == "HS256":
        sig = hmac.new(hmac_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    else:
        sig = hashlib.sha256(signing_input).digest()
    return f"{h_b64}.{p_b64}.{_b64u_encode(sig)}"


def _extract_tn_value(entry: Any) -> str:
    if isinstance(entry, dict):
        if "tn" in entry:
            return str(entry["tn"]).strip()
        if "uri" in entry:
            uri = str(entry["uri"]).strip()
            return uri.removeprefix("tel:")
    return ""


def verify_passport_jws(
    token: str,
    now_epoch: int | None = None,
    max_age_sec: int = 60,
    hmac_secret: str | None = None,
) -> PassportValidationResult:
    """Validate an RFC 8225 STIR/SHAKEN PASSporT compact JWS."""
    issues: list[GateIssue] = []
    parts = token.strip().split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return PassportValidationResult(
            valid=False,
            alg="",
            attest="",
            orig_tn="",
            dest_tns=(),
            iat=None,
            x5u="",
            origid="",
            signature_verified=False,
            issues=(GateIssue(code="MALFORMED_JWS", message="PASSporT must have 3 JWS parts"),),
        )

    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(_b64u_decode(h_b64).decode("utf-8"))
        payload = json.loads(_b64u_decode(p_b64).decode("utf-8"))
    except Exception as exc:
        return PassportValidationResult(
            valid=False,
            alg="",
            attest="",
            orig_tn="",
            dest_tns=(),
            iat=None,
            x5u="",
            origid="",
            signature_verified=False,
            issues=(GateIssue(code="DECODE_ERROR", message=f"JWS decode error: {exc}"),),
        )

    if not isinstance(header, dict) or not isinstance(payload, dict):
        return PassportValidationResult(
            valid=False,
            alg="",
            attest="",
            orig_tn="",
            dest_tns=(),
            iat=None,
            x5u="",
            origid="",
            signature_verified=False,
            issues=(GateIssue(code="INVALID_JWS_JSON", message="Header/payload must be objects"),),
        )

    alg = str(header.get("alg", "")).strip()
    typ = str(header.get("typ", "")).strip().lower()
    ppt = str(header.get("ppt", "")).strip().lower()
    x5u = str(header.get("x5u", "")).strip()

    allowed_algs = {"ES256", "EdDSA"}
    if hmac_secret is not None:
        allowed_algs.add("HS256")
    if alg not in allowed_algs:
        issues.append(
            GateIssue(code="INVALID_ALG", message=f"Unsupported PASSporT alg {alg!r}", field="alg")
        )
    if typ != "passport":
        issues.append(
            GateIssue(code="INVALID_TYP", message=f"Header typ must be 'passport', got {typ!r}")
        )
    if ppt != "shaken":
        issues.append(
            GateIssue(code="INVALID_PPT", message=f"Header ppt must be 'shaken', got {ppt!r}")
        )
    if not x5u.startswith("https://"):
        issues.append(
            GateIssue(code="INVALID_X5U", message="Header x5u must be an https:// URL", field="x5u")
        )

    attest = str(payload.get("attest", "")).strip().upper()
    if attest not in VALID_ATTESTATIONS:
        issues.append(
            GateIssue(
                code="INVALID_ATTESTATION",
                message=f"Attestation must be A, B, or C, got {attest!r}",
                field="attest",
            )
        )

    orig_tn = _extract_tn_value(payload.get("orig"))
    if not validate_e164(orig_tn):
        issues.append(
            GateIssue(
                code="INVALID_ORIG_TN",
                message=f"orig.tn must be valid E.164, got {orig_tn!r}",
                field="orig",
            )
        )

    dest_raw = payload.get("dest")
    dest_tns: list[str] = []
    if isinstance(dest_raw, dict) and isinstance(dest_raw.get("tn"), list):
        dest_tns = [str(x).strip() for x in dest_raw["tn"]]
    elif isinstance(dest_raw, dict) and isinstance(dest_raw.get("uri"), list):
        dest_tns = [str(x).strip().removeprefix("tel:") for x in dest_raw["uri"]]

    if not dest_tns or any(not validate_e164(tn) for tn in dest_tns):
        issues.append(
            GateIssue(
                code="INVALID_DEST_TN",
                message="dest.tn must be a non-empty list of valid E.164 numbers",
                field="dest",
            )
        )

    iat_raw = payload.get("iat")
    iat: int | None = None
    if isinstance(iat_raw, int) and not isinstance(iat_raw, bool):
        iat = iat_raw
        if now_epoch is not None and abs(now_epoch - iat) > max_age_sec:
            issues.append(
                GateIssue(
                    code="STALE_IAT",
                    message=f"PASSporT iat {iat} exceeds {max_age_sec}s window from {now_epoch}",
                    field="iat",
                )
            )
    else:
        issues.append(
            GateIssue(code="INVALID_IAT", message="Payload iat must be an integer", field="iat")
        )

    origid = str(payload.get("origid", "")).strip()
    if not origid:
        issues.append(
            GateIssue(code="MISSING_ORIGID", message="Payload origid is required", field="origid")
        )

    sig_verified = False
    if hmac_secret is not None and alg == "HS256":
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(
            hmac_secret.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        try:
            actual_sig = _b64u_decode(s_b64)
            sig_verified = hmac.compare_digest(actual_sig, expected_sig)
        except Exception:
            sig_verified = False
        if not sig_verified:
            issues.append(
                GateIssue(
                    code="SIGNATURE_MISMATCH",
                    message="PASSporT HS256 signature verification failed",
                    field="signature",
                )
            )

    return PassportValidationResult(
        valid=len(issues) == 0,
        alg=alg,
        attest=attest,
        orig_tn=orig_tn,
        dest_tns=tuple(dest_tns),
        iat=iat,
        x5u=x5u,
        origid=origid,
        signature_verified=sig_verified,
        issues=tuple(issues),
    )


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _find_text(root: ET.Element, local_name: str) -> str:
    for elem in root.iter():
        if _local_name(elem.tag) == local_name and elem.text is not None:
            return elem.text.strip()
    return ""


def validate_pidf_lo_xml(xml_text: str) -> PidfLoResult:
    """Safely parse and validate a NENA NG911 i3 PIDF-LO XML location payload."""
    if not xml_text.strip():
        return PidfLoResult(
            valid=False,
            has_geodetic=False,
            has_civic=False,
            latitude=None,
            longitude=None,
            country="",
            location_digest="",
            issues=(GateIssue(code="EMPTY_XML", message="Empty PIDF-LO XML payload"),),
        )

    if _UNSAFE_XML_RE.search(xml_text):
        return PidfLoResult(
            valid=False,
            has_geodetic=False,
            has_civic=False,
            latitude=None,
            longitude=None,
            country="",
            location_digest="",
            issues=(
                GateIssue(
                    code="UNSAFE_XML_ENTITY",
                    message="XML DOCTYPE/ENTITY declarations are forbidden",
                ),
            ),
        )

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return PidfLoResult(
            valid=False,
            has_geodetic=False,
            has_civic=False,
            latitude=None,
            longitude=None,
            country="",
            location_digest="",
            issues=(GateIssue(code="XML_PARSE_ERROR", message=f"XML parse error: {exc}"),),
        )

    issues: list[GateIssue] = []
    pos_text = _find_text(root, "pos")
    civic_node = next((e for e in root.iter() if _local_name(e.tag) == "civicAddress"), None)

    has_geodetic = False
    lat: float | None = None
    lon: float | None = None
    if pos_text:
        has_geodetic = True
        coords = pos_text.split()
        if len(coords) != 2:
            issues.append(
                GateIssue(
                    code="INVALID_POS_FORMAT",
                    message=f"GML <pos> must contain 'lat lon', got {pos_text!r}",
                    field="pos",
                )
            )
        else:
            try:
                lat = float(coords[0])
                lon = float(coords[1])
                if not math.isfinite(lat) or lat < -90.0 or lat > 90.0:
                    issues.append(
                        GateIssue(
                            code="INVALID_LATITUDE",
                            message=f"Latitude {lat} out of [-90, 90] range",
                            field="pos",
                        )
                    )
                if not math.isfinite(lon) or lon < -180.0 or lon > 180.0:
                    issues.append(
                        GateIssue(
                            code="INVALID_LONGITUDE",
                            message=f"Longitude {lon} out of [-180, 180] range",
                            field="pos",
                        )
                    )
            except ValueError:
                issues.append(
                    GateIssue(
                        code="NON_NUMERIC_COORDS",
                        message=f"GML <pos> coordinates must be numeric: {pos_text!r}",
                        field="pos",
                    )
                )

    has_civic = civic_node is not None
    country = ""
    if civic_node is not None:
        country = _find_text(civic_node, "country").upper()
        a1 = _find_text(civic_node, "A1")
        a3 = _find_text(civic_node, "A3")
        rd = _find_text(civic_node, "RD")
        hno = _find_text(civic_node, "HNO")
        if not _COUNTRY_RE.match(country):
            issues.append(
                GateIssue(
                    code="INVALID_CIVIC_COUNTRY",
                    message=f"Civic <country> must be ISO 3166-1 alpha-2, got {country!r}",
                    field="country",
                )
            )
        if not a1 or not a3 or not rd or not hno:
            issues.append(
                GateIssue(
                    code="INCOMPLETE_CIVIC_ADDRESS",
                    message="Civic address requires A1, A3, RD, and HNO elements",
                    field="civicAddress",
                )
            )

    if not has_geodetic and not has_civic:
        issues.append(
            GateIssue(
                code="MISSING_LOCATION_INFO",
                message="PIDF-LO must contain geodetic <pos> or <civicAddress>",
            )
        )

    ts = _find_text(root, "timestamp")
    if ts:
        try:
            parsed_ts = datetime.fromisoformat(ts)
            if parsed_ts.tzinfo is None:
                issues.append(
                    GateIssue(
                        code="TIMESTAMP_NO_TZ",
                        message="PIDF-LO <timestamp> must include timezone",
                        field="timestamp",
                    )
                )
        except ValueError:
            issues.append(
                GateIssue(
                    code="INVALID_TIMESTAMP",
                    message=f"Invalid ISO-8601 <timestamp>: {ts!r}",
                    field="timestamp",
                )
            )

    canonical = f"GEO={lat},{lon}|CIVIC={country}|TS={ts}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest().upper()

    return PidfLoResult(
        valid=len(issues) == 0,
        has_geodetic=has_geodetic,
        has_civic=has_civic,
        latitude=lat,
        longitude=lon,
        country=country,
        location_digest=digest,
        issues=tuple(issues),
    )
