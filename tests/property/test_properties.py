"""Property-based invariant tests for RMD, PASSporT JWS, and PIDF-LO."""

from __future__ import annotations

from fcc_rmd_stir_shaken_gate import (
    VALID_ATTESTATIONS,
    build_passport_jws,
    validate_e164,
    validate_pidf_lo_xml,
    verify_passport_jws,
)


def test_property_all_attestations_roundtrip() -> None:
    for att in sorted(VALID_ATTESTATIONS):
        tok = build_passport_jws(
            attest=att,
            orig_tn="+14155550100",
            dest_tns=["+14155550101"],
            iat=1765119000,
            origid="orig-123",
            x5u="https://certs.example.com/cert.pem",
            alg="HS256",
            hmac_secret="prop-secret",
        )
        res = verify_passport_jws(tok, hmac_secret="prop-secret")
        assert res.valid is True
        assert res.attest == att


def test_property_e164_length_bounds() -> None:
    assert validate_e164("+1" + "2" * 6) is True
    assert validate_e164("+1" + "2" * 14) is True
    assert validate_e164("+1" + "2" * 5) is False
    assert validate_e164("+1" + "2" * 15) is False


def test_property_pidf_lo_coordinate_bounds() -> None:
    for lat, lon, expected in (
        (90.0, 180.0, True),
        (-90.0, -180.0, True),
        (90.1, 0.0, False),
        (0.0, -180.1, False),
    ):
        xml_doc = (
            "<presence><geopriv><location-info>"
            f"<Point><pos>{lat} {lon}</pos></Point>"
            "</location-info></geopriv></presence>"
        )
        assert validate_pidf_lo_xml(xml_doc).valid is expected


def test_property_pidf_lo_digest_deterministic() -> None:
    xml_doc = (
        "<presence><geopriv><location-info>"
        "<Point><pos>40.7128 -74.0060</pos></Point>"
        "</location-info></geopriv></presence>"
    )
    r1 = validate_pidf_lo_xml(xml_doc)
    r2 = validate_pidf_lo_xml(xml_doc)
    assert r1.location_digest == r2.location_digest
