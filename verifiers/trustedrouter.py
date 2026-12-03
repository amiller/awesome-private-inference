"""TrustedRouter GCP Confidential Space gateway attestation verifier.

Scope and limits (strictly gateway-only):
  - Fetches or replays the Google-signed RS256 OIDC JWT served by
    ``GET https://api.trustedrouter.com/attestation?nonce=<hex>`` over the same
    TLS socket whose leaf certificate is checked.
  - Verifies:
      1. Compact JWS structure, strict JSON parsing (no duplicate keys),
         ``alg == "RS256"``, rejection of any unsupported RFC 7515 ``crit``
         header parameters, and RS256 signature against Google's Confidential
         Space JWKS.
      2. Token validity window (``nbf <= now < exp``), ``iss``, and ``aud``.
      3. Confidential Space posture: ``swname == "CONFIDENTIAL_SPACE"``,
         ``secboot is True``, ``dbgstat == "disabled-since-boot"``, and for
         ``GCP_INTEL_TDX``, ``tdx.gcp_attester_tcb_status == "UpToDate"``.
      4. ``eat_nonce`` bindings: caller challenge nonce (>= 16 random bytes),
         live same-socket TLS leaf certificate SHA-256, and (when supplied)
         TLS exporter channel binding distinct from the caller nonce.
      5. Measured ``submods.container.image_digest`` membership against an
         explicitly pinned expected digest set. Unpinned digests are recorded
         with ``measurement_matches_release=None`` and never pass.

What this verifier does NOT establish:
  - Google's Confidential Space attester validates the underlying hardware
    quote and issues the RS256 OIDC JWT; this module verifies Google's signed
    assertion rather than a raw Intel DCAP quote directly.
  - A valid gateway attestation proves the gateway workload only. Standard and
    ZDR routes forward plaintext to non-TEE commercial providers, and even on
    ``trustedrouter-e2e`` routes the gateway enclave terminates TLS before
    connecting to confidential upstreams. ``backend_attested``, ``gpu_attested``,
    and ``code_measurement_reproducible`` remain ``None`` and
    ``details["verification_status"]`` stays ``"not_checked"`` rather than
    claiming end-to-end confidential inference.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
import socket
import ssl
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .common import AttestationReport, ScoreCard, now_iso

DEFAULT_BASE_URL = "https://api.trustedrouter.com/v1"
DEFAULT_ATTESTATION_HOST = "api.trustedrouter.com"
GCP_ISSUER = "https://confidentialcomputing.googleapis.com"
GCP_AUDIENCE = "quill-cloud"
GCP_JWKS_URL = (
    "https://www.googleapis.com/service_accounts/v1/metadata/jwk/"
    "signer@confidentialspace-sign.iam.gserviceaccount.com"
)
GCP_RELEASE_URL = "https://trust.trustedrouter.com/gcp-release.json"

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise ValueError("empty base64url segment")
    if "+" in segment or "/" in segment or "=" in segment:
        raise ValueError("non-canonical base64url segment")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64url segment") from exc


def _parse_json_object(raw: bytes, what: str) -> Dict[str, Any]:
    def _reject_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key {k!r} in {what}")
            out[k] = v
        return out

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"invalid JSON in {what}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"{what} must be a JSON object")
    return parsed


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _normalize_digests(digests: Iterable[str]) -> set[str]:
    out: set[str] = set()
    for item in digests:
        if not isinstance(item, str):
            raise ValueError("expected image digest must be a string")
        normalized = item.strip().lower()
        if not _DIGEST_RE.fullmatch(normalized):
            raise ValueError(f"malformed expected image digest: {item!r}")
        out.add(normalized)
    if not out:
        raise ValueError("expected_image_digests cannot be empty")
    return out


def _collect_eat_nonces(payload: Dict[str, Any]) -> List[str]:
    raw = payload.get("eat_nonce")
    if isinstance(raw, str):
        return [raw.lower()]
    if isinstance(raw, list) and all(isinstance(v, str) for v in raw):
        return [v.lower() for v in raw]
    return []


def _rsa_pubkey_from_jwk(jwk: Dict[str, Any]) -> rsa.RSAPublicKey:
    if jwk.get("kty") != "RSA":
        raise ValueError(f"unsupported JWK kty: {jwk.get('kty')!r}")
    alg = jwk.get("alg")
    if alg is not None and alg != "RS256":
        raise ValueError(f"unsupported JWK alg: {alg!r}")
    n_raw = _b64url_decode(str(jwk.get("n", "")))
    e_raw = _b64url_decode(str(jwk.get("e", "")))
    n = int.from_bytes(n_raw, "big")
    e = int.from_bytes(e_raw, "big")
    if n <= 0 or e <= 1:
        raise ValueError("invalid RSA JWK modulus or exponent")
    return rsa.RSAPublicNumbers(e, n).public_key()


def fetch_gcp_jwks(url: str = GCP_JWKS_URL, timeout: float = 15.0) -> Dict[str, Any]:
    """Fetch Google's Confidential Space JWKS over HTTPS."""
    if urlparse(url).scheme != "https":
        raise ValueError("HTTPS required for JWKS")
    resp = requests.get(url, timeout=timeout, headers={"Accept": "application/json"})
    resp.raise_for_status()
    body = resp.json()
    if not isinstance(body, dict) or not isinstance(body.get("keys"), list) or not body["keys"]:
        raise ValueError(f"JWKS at {url} carries no keys")
    return body


def fetch_gcp_release_digests(
    url: str = GCP_RELEASE_URL, timeout: float = 15.0
) -> Tuple[List[str], str]:
    """Fetch published rolling GCP image digests (unverified publication metadata)."""
    if urlparse(url).scheme != "https":
        raise ValueError("HTTPS required for release manifest")
    resp = requests.get(url, timeout=timeout, headers={"Accept": "application/json"})
    resp.raise_for_status()
    raw = resp.content
    release = _parse_json_object(raw, "gcp-release.json")
    digests = release.get("accepted_image_digests")
    if not isinstance(digests, list) or not digests:
        single = release.get("image_digest")
        digests = [single] if isinstance(single, str) else []
    normalized = sorted(_normalize_digests(digests))
    return normalized, hashlib.sha256(raw).hexdigest()


def fetch_live_gcp_attestation(
    host: str = DEFAULT_ATTESTATION_HOST,
    *,
    nonce_hex: str,
    port: int = 443,
    timeout: float = 15.0,
) -> Tuple[str, str]:
    """Fetch GET /attestation?nonce=<hex> and return (jwt, leaf_cert_sha256) from one TLS socket."""
    if not _HEX_RE.fullmatch(nonce_hex.lower()) or len(nonce_hex) < 32 or len(nonce_hex) % 2 != 0:
        raise ValueError("nonce_hex must be at least 16 random bytes of hex")
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            if not der:
                raise ValueError("no peer TLS leaf certificate available")
            cert_sha256 = hashlib.sha256(der).hexdigest().lower()
            req = (
                f"GET /attestation?nonce={nonce_hex} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: awesome-private-inference-trustedrouter/1.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            ssock.sendall(req)
            chunks = bytearray()
            while True:
                data = ssock.recv(65536)
                if not data:
                    break
                chunks.extend(data)
                if len(chunks) > 1_000_000:
                    raise ValueError("attestation response exceeds 1 MB limit")
    if b"\r\n\r\n" not in chunks:
        raise ValueError("malformed HTTP response from attestation endpoint")
    head, body = bytes(chunks).split(b"\r\n\r\n", 1)
    status_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or parts[1] != "200":
        raise RuntimeError(f"HTTP error from {host}/attestation: {status_line}")
    return body.decode("ascii").strip(), cert_sha256


def verify_gcp_token(
    jwt_token: str,
    jwks: Dict[str, Any],
    *,
    expected_nonce: str,
    expected_cert_sha256: str,
    expected_image_digests: Optional[Sequence[str]] = None,
    expected_exporter_hex: Optional[str] = None,
    expected_issuer: str = GCP_ISSUER,
    expected_audience: str = GCP_AUDIENCE,
    now: Optional[float] = None,
    model: str = "gateway-gcp",
) -> AttestationReport:
    """Offline-replayable verification of a TrustedRouter GCP Confidential Space JWT.

    Returns an AttestationReport whose ``details["gateway_verified"]`` records
    whether every gateway check and explicit digest pin passed, while keeping
    ``valid=False`` and ``details["verification_status"]`` set to ``"not_checked"``
    (or ``"rejected"`` on any failed check) because gateway attestation does not
    establish downstream model-host confidentiality.
    """
    started = time.time()
    now_ts = time.time() if now is None else float(now)
    sc = ScoreCard()
    reasons: List[str] = []
    checks: Dict[str, Optional[bool]] = {
        "jwt_structure": False,
        "jwt_header_alg_and_crit": False,
        "jwt_signature_verified": False,
        "issuer_matches": None,
        "audience_matches": None,
        "time_valid": None,
        "swname_confidential_space": None,
        "secboot_enabled": None,
        "dbgstat_disabled": None,
        "tcb_up_to_date": None,
        "nonce_bound": None,
        "tls_leaf_cert_bound": None,
        "tls_exporter_bound": None,
        "image_digest_pinned_match": None,
    }
    details: Dict[str, Any] = {
        "scope": "gateway_only",
        "attester_delegation": (
            "Google Confidential Space OIDC attester "
            "(https://confidentialcomputing.googleapis.com); raw Intel TDX "
            "DCAP quote is not verified directly by this module."
        ),
        "gateway_checks": checks,
        "gateway_verified": False,
        "rejection_reasons": reasons,
    }

    def _finish(rejected: bool, missing: Optional[List[str]] = None) -> AttestationReport:
        if rejected:
            details["verification_status"] = "rejected"
            details["verification_reason"] = "; ".join(reasons) if reasons else "gateway attestation rejected"
        else:
            details["verification_status"] = "not_checked"
            details["missing_proof"] = missing or [
                "google_oidc_attester_delegation",
                "downstream_model_not_attested_by_gateway_quote",
                "no_independent_source_rebuild",
            ]
            details["verification_reason"] = (
                "all GCP Confidential Space gateway checks passed against pinned image digest, "
                "but a gateway quote does not attest downstream model execution or source reproduction"
                if details["gateway_verified"]
                else "gateway checks incomplete: " + ", ".join(details["missing_proof"])
            )
        return AttestationReport(
            provider="trustedrouter",
            model=model,
            valid=False,
            verified_at=now_iso(),
            attestation_type="gcp-confidential-space-gateway",
            scorecard=sc,
            details=details,
            latency_s=round(time.time() - started, 4),
        )

    # Validate caller inputs strictly (fail closed on weak/malformed expectations).
    nonce_norm = (expected_nonce or "").strip().lower()
    if not _HEX_RE.fullmatch(nonce_norm) or len(nonce_norm) < 32 or len(nonce_norm) % 2 != 0:
        reasons.append("expected_nonce must be at least 16 random bytes of hex")
        return _finish(rejected=True)

    cert_norm = (expected_cert_sha256 or "").strip().lower()
    if not _HEX64_RE.fullmatch(cert_norm):
        reasons.append("expected_cert_sha256 must be a 64-char hex SHA-256 digest")
        return _finish(rejected=True)

    exporter_norm: Optional[str] = None
    if expected_exporter_hex is not None:
        exporter_norm = expected_exporter_hex.strip().lower()
        if not _HEX64_RE.fullmatch(exporter_norm):
            reasons.append("expected_exporter_hex must be a 64-char hex value")
            return _finish(rejected=True)
        if exporter_norm == nonce_norm:
            checks["tls_exporter_bound"] = False
            reasons.append("caller nonce must differ from TLS exporter channel binding")
            return _finish(rejected=True)

    pinned_digests: Optional[set[str]] = None
    if expected_image_digests is not None:
        try:
            pinned_digests = _normalize_digests(expected_image_digests)
        except ValueError as exc:
            sc.measurement_matches_release = False
            checks["image_digest_pinned_match"] = False
            reasons.append(str(exc))
            return _finish(rejected=True)

    # 1. Compact JWS parsing + RFC 7515 header checks.
    if not isinstance(jwt_token, str):
        reasons.append("JWT token must be a string")
        return _finish(rejected=True)
    segments = jwt_token.strip().split(".")
    if len(segments) != 3:
        reasons.append("JWT must have exactly three dot-separated segments")
        return _finish(rejected=True)
    h_b64, p_b64, s_b64 = segments
    try:
        header = _parse_json_object(_b64url_decode(h_b64), "JWT header")
        payload = _parse_json_object(_b64url_decode(p_b64), "JWT payload")
        signature = _b64url_decode(s_b64)
    except ValueError as exc:
        reasons.append(str(exc))
        return _finish(rejected=True)
    checks["jwt_structure"] = True

    if header.get("alg") != "RS256":
        reasons.append(f"unsupported JWT alg: {header.get('alg')!r}")
        return _finish(rejected=True)
    if "crit" in header:
        reasons.append(f"unsupported RFC 7515 crit header parameter: {header.get('crit')!r}")
        return _finish(rejected=True)
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        reasons.append("JWT header missing kid")
        return _finish(rejected=True)
    checks["jwt_header_alg_and_crit"] = True

    # 2. Cryptographic RS256 signature verification against supplied JWKS.
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        reasons.append("JWKS missing keys list")
        return _finish(rejected=True)
    matching_keys = [k for k in keys if isinstance(k, dict) and k.get("kid") == kid]
    if len(matching_keys) != 1:
        reasons.append(f"JWKS kid {kid!r} not uniquely found (matches={len(matching_keys)})")
        return _finish(rejected=True)
    try:
        pubkey = _rsa_pubkey_from_jwk(matching_keys[0])
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        pubkey.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (ValueError, InvalidSignature) as exc:
        reasons.append(f"JWT RS256 signature verification failed: {exc}")
        return _finish(rejected=True)
    checks["jwt_signature_verified"] = True

    # 3. Authenticated claim checks.
    iss = payload.get("iss")
    checks["issuer_matches"] = (iss == expected_issuer)
    if not checks["issuer_matches"]:
        reasons.append(f"issuer mismatch: {iss!r}")

    aud = payload.get("aud")
    aud_list = aud if isinstance(aud, list) else [aud]
    checks["audience_matches"] = (expected_audience in aud_list)
    if not checks["audience_matches"]:
        reasons.append(f"audience mismatch: {aud!r}")

    exp = payload.get("exp")
    nbf = payload.get("nbf")
    iat = payload.get("iat")
    if not _is_strict_int(exp) or not _is_strict_int(nbf) or (iat is not None and not _is_strict_int(iat)):
        checks["time_valid"] = False
        reasons.append("exp/nbf/iat claims must be integers")
    elif now_ts < nbf:
        checks["time_valid"] = False
        reasons.append(f"token not yet valid (now={now_ts:.0f} < nbf={nbf})")
    elif now_ts >= exp:
        checks["time_valid"] = False
        reasons.append(f"token expired (now={now_ts:.0f} >= exp={exp})")
    else:
        checks["time_valid"] = True

    swname = payload.get("swname")
    checks["swname_confidential_space"] = (swname == "CONFIDENTIAL_SPACE")
    if not checks["swname_confidential_space"]:
        reasons.append(f"unexpected swname: {swname!r}")

    secboot = payload.get("secboot")
    checks["secboot_enabled"] = (secboot is True)
    if not checks["secboot_enabled"]:
        reasons.append(f"secboot must be true, got {secboot!r}")

    dbgstat = payload.get("dbgstat")
    dbg_ok = isinstance(dbgstat, str) and dbgstat.strip().lower() == "disabled-since-boot"
    checks["dbgstat_disabled"] = dbg_ok
    sc.tee_debug_disabled = dbg_ok
    if not dbg_ok:
        reasons.append(f"dbgstat must be 'disabled-since-boot', got {dbgstat!r}")

    hwmodel = payload.get("hwmodel")
    details["hwmodel"] = hwmodel
    details["swname"] = swname
    details["swversion"] = payload.get("swversion")
    details["kid"] = kid
    details["iss"] = iss
    details["aud"] = aud
    details["iat"] = iat
    details["nbf"] = nbf
    details["exp"] = exp
    details["sub"] = payload.get("sub")

    if hwmodel == "GCP_INTEL_TDX":
        tdx = payload.get("tdx")
        tcb_status = tdx.get("gcp_attester_tcb_status") if isinstance(tdx, dict) else None
        details["tdx_tcb_status"] = tcb_status
        tcb_ok = (tcb_status == "UpToDate")
        checks["tcb_up_to_date"] = tcb_ok
        sc.tcb_current = tcb_ok
        if not tcb_ok:
            reasons.append(f"GCP TDX TCB status is not UpToDate: {tcb_status!r}")
    elif hwmodel == "GCP_AMD_SEV_SNP":
        # GCP SEV-SNP tokens do not carry Intel TDX gcp_attester_tcb_status.
        checks["tcb_up_to_date"] = None
        sc.tcb_current = None
    else:
        checks["tcb_up_to_date"] = False
        sc.tcb_current = False
        reasons.append(f"unsupported or missing hwmodel: {hwmodel!r}")

    # 4. eat_nonce freshness and channel bindings.
    nonces = _collect_eat_nonces(payload)
    nonce_ok = nonce_norm in nonces
    checks["nonce_bound"] = nonce_ok
    sc.nonce_bound = nonce_ok
    sc.client_nonce_supported = nonce_ok
    if not nonce_ok:
        reasons.append("caller nonce missing from eat_nonce")

    cert_ok = cert_norm in nonces
    checks["tls_leaf_cert_bound"] = cert_ok
    sc.tls_pubkey_pinned = cert_ok
    sc.report_data_binds_key = cert_ok
    if not cert_ok:
        reasons.append("live TLS leaf cert SHA-256 missing from eat_nonce")

    if exporter_norm is not None:
        exp_ok = exporter_norm in nonces
        checks["tls_exporter_bound"] = exp_ok
        if not exp_ok:
            reasons.append("TLS exporter channel binding missing from eat_nonce")

    # 5. Container image digest pin check.
    submods = payload.get("submods") if isinstance(payload.get("submods"), dict) else {}
    container = submods.get("container") if isinstance(submods.get("container"), dict) else {}
    image_digest = container.get("image_digest")
    image_ref = container.get("image_reference")
    details["image_digest"] = image_digest
    details["image_reference"] = image_ref
    details["env_override"] = container.get("env_override")
    details["gce"] = submods.get("gce")

    if not isinstance(image_digest, str) or not _DIGEST_RE.fullmatch(image_digest.lower()):
        checks["image_digest_pinned_match"] = False
        sc.measurement_matches_release = False
        reasons.append(f"missing or malformed container image_digest: {image_digest!r}")
    else:
        details["identities"] = [{
            "component_id": "trustedrouter/gateway-gcp",
            "kind": "image_digest",
            "value": image_digest.lower(),
            "model_scope": "*",
        }]
        if pinned_digests is not None:
            match = image_digest.lower() in pinned_digests
            checks["image_digest_pinned_match"] = match
            sc.measurement_matches_release = match
            if not match:
                reasons.append(
                    f"image_digest {image_digest} not in pinned expected digests {sorted(pinned_digests)}"
                )
        else:
            checks["image_digest_pinned_match"] = None
            sc.measurement_matches_release = None

    # Downstream and independent rebuild layers remain explicitly unchecked.
    sc.backend_attested = None
    sc.gpu_attested = None
    sc.code_measurement_reproducible = None

    if reasons:
        return _finish(rejected=True)

    if pinned_digests is None:
        return _finish(
            rejected=False,
            missing=[
                "no_pinned_image_digest",
                "google_oidc_attester_delegation",
                "downstream_model_not_attested_by_gateway_quote",
                "no_independent_source_rebuild",
            ],
        )

    details["gateway_verified"] = True
    return _finish(rejected=False)


def verify(
    api_key: str = "",
    base_url: str = DEFAULT_BASE_URL,
    model: str = "gateway-gcp",
    *,
    expected_image_digests: Optional[Sequence[str]] = None,
    timeout: float = 15.0,
) -> AttestationReport:
    """Live gateway-only check against TrustedRouter's GCP Confidential Space endpoint.

    No API key is required for ``GET /attestation``. If ``expected_image_digests``
    is omitted, no unauthenticated auto-adoption occurs: ``measurement_matches_release``
    remains ``None`` and ``details["gateway_verified"]`` stays ``False``.
    """
    del api_key  # unauthenticated public attestation surface
    parsed = urlparse(base_url)
    host = parsed.hostname or DEFAULT_ATTESTATION_HOST
    port = parsed.port or 443
    nonce_hex = secrets.token_hex(32)
    jwks = fetch_gcp_jwks(timeout=timeout)
    jwt_token, cert_sha256 = fetch_live_gcp_attestation(
        host, nonce_hex=nonce_hex, port=port, timeout=timeout
    )
    return verify_gcp_token(
        jwt_token,
        jwks,
        expected_nonce=nonce_hex,
        expected_cert_sha256=cert_sha256,
        expected_image_digests=expected_image_digests,
        model=model,
    )
