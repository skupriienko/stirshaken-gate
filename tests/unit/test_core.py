"""Unit tests for FCC RMD, STIR/SHAKEN PASSporT JWS, and NENA NG911 PIDF-LO."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from fcc_rmd_stir_shaken_gate import (
    RmdFiling,
    build_passport_jws,
    check_license,
    validate_e164,
    validate_pidf_lo_xml,
    validate_rmd_filing,
    verify_passport_jws,
)


def test_rmd_filing_active_vs_inactive() -> None:
    ok = validate_rmd_filing(
        RmdFiling(
            rmd_id="RMD0012345",
            frn="0012345678",
            status="Active",
            shaken_status="Complete",
            has_mitigation_plan=True,
        )
    )
    assert ok.valid is True

    blocked = validate_rmd_filing(
        RmdFiling(
            rmd_id="BAD",
            frn="123",
            status="Removed",
            shaken_status="None",
            has_mitigation_plan=False,
            blocks_unverified_upstream=False,
        )
    )
    assert blocked.valid is False
    codes = {i.code for i in blocked.issues}
    assert "INVALID_RMD_ID" in codes
    assert "INVALID_FRN" in codes
    assert "RMD_NOT_ACTIVE" in codes
    assert "MISSING_MITIGATION_PLAN" in codes
    assert "UNVERIFIED_UPSTREAM_ALLOWED" in codes


def test_passport_jws_build_and_verify_hs256() -> None:
    token = build_passport_jws(
        attest="A",
        orig_tn="+12025550101",
        dest_tns=["+12025550199"],
        iat=1765119000,
        origid="550e8400-e29b-41d4-a716-446655440000",
        x5u="https://certs.example.com/shaken.pem",
        alg="HS256",
        hmac_secret="test-secret",
    )
    res = verify_passport_jws(
        token, now_epoch=1765119010, max_age_sec=60, hmac_secret="test-secret"
    )
    assert res.valid is True
    assert res.attest == "A"
    assert res.signature_verified is True


def test_pidf_lo_geodetic_and_civic_valid() -> None:
    xml_doc = """<?xml version="1.0" encoding="UTF-8"?>
    <presence xmlns="urn:ietf:params:xml:ns:pidf"
              xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10"
              xmlns:gml="http://www.opengis.net/gml"
              xmlns:ca="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr">
      <tuple id="ng911">
        <status>
          <gp:geopriv>
            <gp:location-info>
              <gml:Point srsName="urn:ogc:def:crs:EPSG::4326">
                <gml:pos>38.8977 -77.0365</gml:pos>
              </gml:Point>
              <ca:civicAddress>
                <ca:country>US</ca:country>
                <ca:A1>DC</ca:A1>
                <ca:A3>Washington</ca:A3>
                <ca:RD>Pennsylvania Ave NW</ca:RD>
                <ca:HNO>1600</ca:HNO>
              </ca:civicAddress>
            </gp:location-info>
          </gp:geopriv>
        </status>
        <timestamp>2026-12-07T14:30:00Z</timestamp>
      </tuple>
    </presence>"""
    res = validate_pidf_lo_xml(xml_doc)
    assert res.valid is True
    assert res.has_geodetic is True
    assert res.has_civic is True
    assert res.country == "US"
    assert len(res.location_digest) == 64


def test_e164_helper() -> None:
    assert validate_e164("+12025550101") is True
    assert validate_e164("2025550101") is False


def test_license_guard_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FCC_RMD_GATE_ENFORCE_LICENSE", raising=False)
    assert check_license().authorized is True

    monkeypatch.setenv("FCC_RMD_GATE_ENFORCE_LICENSE", "1")
    monkeypatch.delenv("FCC_RMD_GATE_LICENSE", raising=False)
    assert check_license().authorized is False

    secret = "fcc-secret"
    payload = "fcc_rmd_live_carrier1"
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    monkeypatch.setenv("FCC_RMD_GATE_SIGNING_SECRET", secret)
    assert check_license(f"{payload}.{sig}").authorized is True
    assert check_license(f"{payload}.wrong").authorized is False
