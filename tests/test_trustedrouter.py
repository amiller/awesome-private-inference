"""Offline replay and negative controls for TrustedRouter GCP Confidential Space gateway verification.

The real fixture (tests/fixtures/trustedrouter_gcp_attestation.json) is a live
2026-11-30 capture from https://api.trustedrouter.com/attestation over a single
TLS socket paired with Google's Confidential Space JWKS. Every security-relevant
binding is mutated independently to prove a tampered or incomplete proof cannot pass.
"""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any, Dict

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from probes import reference_history, references
from probes.schema import classify_report
from verifiers import trustedrouter

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "trustedrouter_gcp_attestation.json"


def _load_fixture() -> Dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text())


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_int(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return _b64u(value.to_bytes(length, "big"))


@pytest.fixture(scope="module")
def ephemeral_rsa():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": "test-key-1",
        "n": _b64u_int(pub.n),
        "e": _b64u_int(pub.e),
    }
    return priv, {"keys": [jwk]}


def _sign_jwt(
    priv: rsa.RSAPrivateKey,
    payload: Dict[str, Any],
    *,
    header: Dict[str, Any] | None = None,
    raw_payload_bytes: bytes | None = None,
) -> str:
    hdr = {"alg": "RS256", "kid": "test-key-1", "typ": "JWT"} if header is None else header
    h_b64 = _b64u(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    p_bytes = raw_payload_bytes if raw_payload_bytes is not None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    p_b64 = _b64u(p_bytes)
    sig = priv.sign(f"{h_b64}.{p_b64}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


def _base_payload(nonce: str, cert_sha256: str, exporter: str, image_digest: str) -> Dict[str, Any]:
    return {
        "iss": trustedrouter.GCP_ISSUER,
        "aud": trustedrouter.GCP_AUDIENCE,
        "iat": 1796075000,
        "nbf": 1796075000,
        "exp": 1796078600,
        "sub": "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy/zones/us-west1-a/instances/test",
        "hwmodel": "GCP_INTEL_TDX",
        "swname": "CONFIDENTIAL_SPACE",
        "swversion": ["261100"],
        "secboot": True,
        "dbgstat": "disabled-since-boot",
        "tdx": {"gcp_attester_tcb_status": "UpToDate"},
        "eat_nonce": [cert_sha256, exporter, nonce],
        "submods": {
            "container": {
                "image_digest": image_digest,
                "image_reference": "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi:gcp-release-test",
            }
        },
    }


# --- Real live capture replay and negative controls ---

def test_real_gcp_capture_verifies_gateway_but_never_claims_end_to_end():
    fx = _load_fixture()
    report = trustedrouter.verify_gcp_token(
        fx["jwt"],
        fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=fx["accepted_image_digests"],
        now=1796075100,
    )
    assert report.provider == "trustedrouter"
    assert report.details["scope"] == "gateway_only"
    assert report.details["gateway_verified"] is True
    assert report.details["hwmodel"] == "GCP_INTEL_TDX"
    assert report.details["image_digest"] in fx["accepted_image_digests"]
    assert report.scorecard.nonce_bound is True
    assert report.scorecard.tls_pubkey_pinned is True
    assert report.scorecard.report_data_binds_key is True
    assert report.scorecard.tee_debug_disabled is True
    assert report.scorecard.tcb_current is True
    assert report.scorecard.measurement_matches_release is True
    # A gateway quote must never be promoted to full end-to-end verification.
    assert report.valid is False
    assert report.details["verification_status"] == "not_checked"
    assert classify_report(report.as_dict())[0] == "not_checked"
    assert report.scorecard.backend_attested is None
    assert report.scorecard.gpu_attested is None
    assert report.scorecard.code_measurement_reproducible is None


def test_real_capture_without_pinned_digest_stays_unverified():
    fx = _load_fixture()
    report = trustedrouter.verify_gcp_token(
        fx["jwt"],
        fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=None,
        now=1796075100,
    )
    assert report.valid is False
    assert report.details["gateway_verified"] is False
    assert report.details["verification_status"] == "not_checked"
    assert report.scorecard.measurement_matches_release is None
    assert "no_pinned_image_digest" in report.details["missing_proof"]


def test_real_capture_tampered_signature_rejects():
    fx = _load_fixture()
    h, p, s = fx["jwt"].split(".")
    sig_bytes = bytearray(trustedrouter._b64url_decode(s))
    sig_bytes[0] ^= 0xFF
    tampered = f"{h}.{p}.{_b64u(bytes(sig_bytes))}"
    report = trustedrouter.verify_gcp_token(
        tampered,
        fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=fx["accepted_image_digests"],
        now=1796075100,
    )
    assert report.details["verification_status"] == "rejected"
    assert report.details["gateway_verified"] is False
    assert report.details["gateway_checks"]["jwt_signature_verified"] is False


def test_real_capture_tampered_payload_rejects():
    fx = _load_fixture()
    h, p, s = fx["jwt"].split(".")
    payload = json.loads(trustedrouter._b64url_decode(p))
    payload["aud"] = "other-audience"
    tampered = f"{h}.{_b64u(json.dumps(payload).encode())}.{s}"
    report = trustedrouter.verify_gcp_token(
        tampered,
        fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=fx["accepted_image_digests"],
        now=1796075100,
    )
    assert report.details["verification_status"] == "rejected"
    assert report.details["gateway_checks"]["jwt_signature_verified"] is False


def test_real_capture_wrong_nonce_rejects():
    fx = _load_fixture()
    report = trustedrouter.verify_gcp_token(
        fx["jwt"],
        fx["jwks"],
        expected_nonce="00" * 32,
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=fx["accepted_image_digests"],
        now=1796075100,
    )
    assert report.details["verification_status"] == "rejected"
    assert report.scorecard.nonce_bound is False


def test_real_capture_wrong_tls_leaf_cert_rejects():
    fx = _load_fixture()
    report = trustedrouter.verify_gcp_token(
        fx["jwt"],
        fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256="ff" * 32,
        expected_image_digests=fx["accepted_image_digests"],
        now=1796075100,
    )
    assert report.details["verification_status"] == "rejected"
    assert report.scorecard.tls_pubkey_pinned is False
    assert report.scorecard.report_data_binds_key is False


def test_real_capture_wrong_image_digest_pin_rejects():
    fx = _load_fixture()
    report = trustedrouter.verify_gcp_token(
        fx["jwt"],
        fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=["sha256:" + "11" * 32],
        now=1796075100,
    )
    assert report.details["verification_status"] == "rejected"
    assert report.scorecard.measurement_matches_release is False


def test_real_capture_time_window_bounds_reject():
    fx = _load_fixture()
    expired = trustedrouter.verify_gcp_token(
        fx["jwt"], fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=fx["accepted_image_digests"],
        now=1796079000,
    )
    assert expired.details["verification_status"] == "rejected"
    assert expired.details["gateway_checks"]["time_valid"] is False

    early = trustedrouter.verify_gcp_token(
        fx["jwt"], fx["jwks"],
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=fx["accepted_image_digests"],
        now=1796070000,
    )
    assert early.details["verification_status"] == "rejected"
    assert early.details["gateway_checks"]["time_valid"] is False


def test_real_capture_unknown_jwks_kid_rejects():
    fx = _load_fixture()
    report = trustedrouter.verify_gcp_token(
        fx["jwt"],
        {"keys": []},
        expected_nonce=fx["nonce"],
        expected_cert_sha256=fx["tls_leaf_cert_sha256"],
        expected_image_digests=fx["accepted_image_digests"],
        now=1796075100,
    )
    assert report.details["verification_status"] == "rejected"
    assert report.details["gateway_checks"]["jwt_signature_verified"] is False


# --- Signed synthetic negative controls for post-signature claim checks ---

def test_signed_synthetic_baseline_and_exporter_binding(ephemeral_rsa):
    priv, jwks = ephemeral_rsa
    nonce = "aa" * 32
    cert = "bb" * 32
    exporter = "cc" * 32
    digest = "sha256:" + "dd" * 32
    token = _sign_jwt(priv, _base_payload(nonce, cert, exporter, digest))

    ok = trustedrouter.verify_gcp_token(
        token, jwks,
        expected_nonce=nonce,
        expected_cert_sha256=cert,
        expected_exporter_hex=exporter,
        expected_image_digests=[digest],
        now=1796075500,
    )
    assert ok.details["gateway_verified"] is True
    assert ok.details["gateway_checks"]["tls_exporter_bound"] is True
    assert ok.details["verification_status"] == "not_checked"

    missing_exp = trustedrouter.verify_gcp_token(
        token, jwks,
        expected_nonce=nonce,
        expected_cert_sha256=cert,
        expected_exporter_hex="ee" * 32,
        expected_image_digests=[digest],
        now=1796075500,
    )
    assert missing_exp.details["verification_status"] == "rejected"
    assert missing_exp.details["gateway_checks"]["tls_exporter_bound"] is False

    # Relay laundering: caller nonce equal to TLS exporter must reject.
    laundered = trustedrouter.verify_gcp_token(
        token, jwks,
        expected_nonce=exporter,
        expected_cert_sha256=cert,
        expected_exporter_hex=exporter,
        expected_image_digests=[digest],
        now=1796075500,
    )
    assert laundered.details["verification_status"] == "rejected"
    assert laundered.details["gateway_checks"]["tls_exporter_bound"] is False


@pytest.mark.parametrize("field,bad_value,check_key", [
    ("iss", "https://evil.example", "issuer_matches"),
    ("aud", "other-aud", "audience_matches"),
    ("swname", "OTHER_OS", "swname_confidential_space"),
    ("secboot", False, "secboot_enabled"),
    ("dbgstat", "enabled", "dbgstat_disabled"),
    ("dbgstat", None, "dbgstat_disabled"),
    ("tdx", {"gcp_attester_tcb_status": "OutOfDate"}, "tcb_up_to_date"),
])
def test_signed_claim_mutations_reject(ephemeral_rsa, field, bad_value, check_key):
    priv, jwks = ephemeral_rsa
    nonce, cert, exporter, digest = "aa" * 32, "bb" * 32, "cc" * 32, "sha256:" + "dd" * 32
    payload = _base_payload(nonce, cert, exporter, digest)
    if bad_value is None:
        payload.pop(field, None)
    else:
        payload[field] = bad_value
    token = _sign_jwt(priv, payload)
    report = trustedrouter.verify_gcp_token(
        token, jwks,
        expected_nonce=nonce,
        expected_cert_sha256=cert,
        expected_image_digests=[digest],
        now=1796075500,
    )
    assert report.details["verification_status"] == "rejected"
    assert report.details["gateway_verified"] is False
    assert report.details["gateway_checks"][check_key] is False


def test_signed_crit_header_and_wrong_alg_and_duplicate_keys_reject(ephemeral_rsa):
    priv, jwks = ephemeral_rsa
    nonce, cert, exporter, digest = "aa" * 32, "bb" * 32, "cc" * 32, "sha256:" + "dd" * 32
    payload = _base_payload(nonce, cert, exporter, digest)

    crit_token = _sign_jwt(
        priv, payload,
        header={"alg": "RS256", "kid": "test-key-1", "typ": "JWT", "crit": ["exp"]},
    )
    r_crit = trustedrouter.verify_gcp_token(
        crit_token, jwks, expected_nonce=nonce, expected_cert_sha256=cert,
        expected_image_digests=[digest], now=1796075500,
    )
    assert r_crit.details["verification_status"] == "rejected"
    assert r_crit.details["gateway_checks"]["jwt_header_alg_and_crit"] is False

    bad_alg = _sign_jwt(
        priv, payload,
        header={"alg": "none", "kid": "test-key-1", "typ": "JWT"},
    )
    r_alg = trustedrouter.verify_gcp_token(
        bad_alg, jwks, expected_nonce=nonce, expected_cert_sha256=cert,
        expected_image_digests=[digest], now=1796075500,
    )
    assert r_alg.details["verification_status"] == "rejected"

    dup_payload = b'{"iss":"https://evil.example","iss":"https://confidentialcomputing.googleapis.com"}'
    dup_token = _sign_jwt(priv, payload, raw_payload_bytes=dup_payload)
    r_dup = trustedrouter.verify_gcp_token(
        dup_token, jwks, expected_nonce=nonce, expected_cert_sha256=cert,
        expected_image_digests=[digest], now=1796075500,
    )
    assert r_dup.details["verification_status"] == "rejected"
    assert r_dup.details["gateway_checks"]["jwt_structure"] is False


# --- Bounded publication source and reference leaf extraction ---

def test_trustedrouter_reference_sources_and_leaf_extraction():
    by_id = {s["id"]: s for s in references.sources()}
    for source_id, filename in (
        ("trustedrouter-gcp-release", "gcp-release.json"),
        ("trustedrouter-aws-release", "aws-release.json"),
        ("trustedrouter-azure-release", "azure-release.json"),
    ):
        assert source_id in by_id
        assert by_id[source_id]["provider"] == "trustedrouter"
        assert by_id[source_id]["url"] == f"https://trust.trustedrouter.com/{filename}"

    sample_gcp = {
        "image_digest": "sha256:" + "4d" * 32,
        "accepted_image_digests": ["sha256:" + "2b" * 32, "sha256:" + "4d" * 32],
    }
    leaves = reference_history.reference_leaves(sample_gcp)
    assert "/image_digest=sha256:" + "4d" * 32 in leaves
    assert "/accepted_image_digests/*=sha256:" + "2b" * 32 in leaves
    assert "/accepted_image_digests/*=sha256:" + "4d" * 32 in leaves
