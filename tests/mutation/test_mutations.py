"""Mutation-killing tests for STIR/SHAKEN JWS and PIDF-LO security/compliance."""

from __future__ import annotations

from fcc_rmd_stir_shaken_gate import (
    build_passport_jws,
    validate_pidf_lo_xml,
    verify_passport_jws,
)


def test_mutation_tampered_jws_signature_rejected() -> None:
    tok = build_passport_jws(
        attest="A",
        orig_tn="+12025550101",
        dest_tns=["+12025550199"],
        iat=1765119000,
        origid="id-1",
        x5u="https://certs.example.com/cert.pem",
        alg="HS256",
        hmac_secret="s1",
    )
    res = verify_passport_jws(tok, hmac_secret="wrong-secret")
    assert res.valid is False
    assert any(i.code == "SIGNATURE_MISMATCH" for i in res.issues)


def test_mutation_stale_iat_rejected() -> None:
    tok = build_passport_jws(
        attest="B",
        orig_tn="+12025550101",
        dest_tns=["+12025550199"],
        iat=1765119000,
        origid="id-1",
        x5u="https://certs.example.com/cert.pem",
        alg="HS256",
        hmac_secret="s1",
    )
    res = verify_passport_jws(tok, now_epoch=1765119120, max_age_sec=60, hmac_secret="s1")
    assert res.valid is False
    assert any(i.code == "STALE_IAT" for i in res.issues)


def test_mutation_insecure_x5u_and_bad_attestation() -> None:
    tok = build_passport_jws(
        attest="D",
        orig_tn="+12025550101",
        dest_tns=["+12025550199"],
        iat=1765119000,
        origid="id-1",
        x5u="http://certs.example.com/cert.pem",
        alg="HS256",
        hmac_secret="s1",
    )
    res = verify_passport_jws(tok, hmac_secret="s1")
    codes = {i.code for i in res.issues}
    assert "INVALID_X5U" in codes
    assert "INVALID_ATTESTATION" in codes


def test_mutation_pidf_lo_xxe_and_incomplete_civic() -> None:
    xxe = '<!DOCTYPE foo [<!ENTITY xxe "bar">]><presence/>'
    assert any(i.code == "UNSAFE_XML_ENTITY" for i in validate_pidf_lo_xml(xxe).issues)

    incomplete = (
        "<presence><geopriv><location-info>"
        "<civicAddress><country>US</country><A1>NY</A1></civicAddress>"
        "</location-info></geopriv></presence>"
    )
    assert any(
        i.code == "INCOMPLETE_CIVIC_ADDRESS" for i in validate_pidf_lo_xml(incomplete).issues
    )
