"""ZeroSignal node verifier: dstack-tdx evidence anchored to the Algorand registry.

Submitted by TxnLab, which makes ZeroSignal. The evidence contract is
TxnLab/zerosignal `SPEC.md` §3c (the signed ephemeral recipient) and §3e (node
hardware attestation), pinned at commit 7bd45fe0946fdd895c97d8164e38a69252271c60.
The payer SDKs implement the same checks in `go/zs/tee` and `sdk/src/tee`; this
module is a separate implementation that reuses this repository's dstack
primitives, so it can disagree with them.

A ZeroSignal payer seals each prompt to the node's ephemeral age recipient, not
to a TLS key. The chain of custody this adapter checks is therefore:

  registry   box "n:" + be64(operator_id) + be64(node_id) of the escrow app
             contains the 32-byte Ed25519 key behind the node's advertised
             `signing_addr` and the exact base URL that was fetched. The box
             is matched by containment, not decoded by offset: an outside
             positional parser mis-decodes silently on a layout change.
  ephemeral  `ephemeral_sig_v2` verifies under that key over
             "zs-ephemeral-v2\\0" || deployment || be64(op) || be64(node) ||
             lenStr(recipient) || i64(expiry) || i64(issued_at), for this
             deployment, inside a window of at most 40 minutes (60 s skew).
  quote      Intel PCS appraisal through dcap-qvl, TCB status, and the whole
             TDATTRIBUTES "TD under debug" byte (bits 7:0), as ZeroSignal's own
             verifier refuses it.
  replay     all four RTMRs replay from the event log (dstack_tdx).
  compose    sha256(app_compose) equals the replayed compose-hash event.
  binding    report_data[0:32] == sha256(recipient || be64(operator_id)) for
             the recipient the registry key signed; report_data[32:64] ==
             sha256("zs-aux-v2\\0" || be64(node_id) || H_app || H_posture ||
             nonce) with OUR nonce and the chain-keyed node id.
  boot       MRTD and RTMR0-2 against this repository's dstack-mr derivations
             (dstack_boot_registers). ZeroSignal pins its own values, measured
             by booting each image; those are not imported here.

Not checked by this adapter: a rebuild of the measured zs-node image from its
public source (TxnLab/zs-node; the image is measured by digest, and
providers/zerosignal.md records the submitter's rebuild); the release-skeleton template match ZeroSignal's SDKs apply to
`docker_compose_file`; GPU evidence; an encrypted request and reply; the named
upstream's handling of the forwarded prompt; the relay hop. The verdict is
therefore never `verified`.

When the bound posture claims an attested upstream that this repository has its
own adapter for (Tinfoil's router), the live path runs that adapter and the
backend layer carries its verdict. It cannot show that the node's pinned
connection reaches the router instance it appraised.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import re
import struct
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote as urlquote, urlparse

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import dstack_boot_registers, dstack_tdx
from .common import AttestationReport, ScoreCard, now_iso, public_compose_preimage

SHAPE = "zerosignal-dstack"

# Escrow deployments. Genesis hashes are the networks' own; the app ids are the
# presets in TxnLab/zerosignal go/algod/config.go at the pinned commit.
NETWORKS: Dict[str, Dict[str, Any]] = {
    "mainnet": {"app_id": 3628061142, "algod": "https://mainnet-api.4160.nodely.dev",
                "genesis_hash_b64": "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="},
    "testnet": {"app_id": 765860477, "algod": "https://testnet-api.4160.nodely.dev",
                "genesis_hash_b64": "SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI="},
}

MAX_EPHEMERAL_LIFETIME_S = 40 * 60
EPHEMERAL_SKEW_S = 60
RAIL_ALGORAND = 1
TD_DEBUG_GROUP_MASK = 0xFF  # TDATTRIBUTES bits 7:0; any set bit is a debug TD.

WEIGHTS_STATES = (1, 2, 3)  # measured, declared, unverifiable


class BindingError(ValueError):
    """A report_data input refused before hashing. `code` mirrors the SDK error."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# --- deployment and registry -------------------------------------------------

def deployment_id(genesis_hash: bytes, app_id: int) -> bytes:
    if len(genesis_hash) != 32 or app_id <= 0:
        raise ValueError("deployment id needs a 32-byte genesis hash and a non-zero app id")
    escrow = struct.pack(">Q", app_id)
    return hashlib.sha256(b"zs-deployment-v1\x00" + bytes([RAIL_ALGORAND]) + genesis_hash
                          + struct.pack(">I", len(escrow)) + escrow).digest()


def network_deployment(network: str) -> bytes:
    n = NETWORKS[network]
    return deployment_id(base64.b64decode(n["genesis_hash_b64"]), n["app_id"])


def algorand_pubkey(address: str) -> bytes:
    """base32(pubkey[32] || sha512_256(pubkey)[-4:]), unpadded; checksum enforced."""
    if not re.fullmatch(r"[A-Z2-7]{58}", address or ""):
        raise ValueError("not an Algorand address")
    raw = base64.b32decode(address + "======")
    pub, checksum = raw[:32], raw[32:]
    if hashlib.new("sha512_256", pub).digest()[-4:] != checksum:
        raise ValueError("Algorand address checksum mismatch")
    return pub


def node_box_key(operator_id: int, node_id: int) -> bytes:
    return b"n:" + struct.pack(">QQ", operator_id, node_id)


def fetch_node_box(network: str, operator_id: int, node_id: int, timeout: int = 30) -> bytes:
    n = NETWORKS[network]
    name = urlquote(base64.b64encode(node_box_key(operator_id, node_id)).decode())
    response = requests.get(f"{n['algod']}/v2/applications/{n['app_id']}/box?name=b64:{name}",
                            timeout=timeout)
    response.raise_for_status()
    return base64.b64decode(response.json()["value"])


def _base_url_forms(base_url: str) -> List[bytes]:
    stripped = base_url.rstrip("/")
    return [stripped.encode(), (stripped + "/").encode()]


def registry_match(box: bytes, signing_pub: bytes, base_url: str) -> Dict[str, bool]:
    """Containment only: the record names this key and this exact URL.

    The URL must appear as a whole field: followed by a NUL or the end of the
    record, so `https://a.example` does not match a record naming
    `https://a.example.attacker`.
    """
    url_ok = False
    for form in _base_url_forms(base_url):
        start = box.find(form)
        while start != -1:
            end = start + len(form)
            if end == len(box) or box[end] == 0:
                url_ok = True
                break
            start = box.find(form, start + 1)
    return {"signing_key_in_record": len(signing_pub) == 32 and signing_pub in box,
            "base_url_in_record": url_ok}


# --- ephemeral advertisement --------------------------------------------------

_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: List[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def parse_age_recipient(text: str) -> bytes:
    """Strict lower-case bech32 (BIP-173) `age1…` X25519 recipient, 32 bytes."""
    if not text.isascii() or text != text.lower() or "1" not in text:
        raise ValueError("recipient is not lower-case ASCII bech32")
    hrp, _, data = text.rpartition("1")
    if hrp != "age" or len(data) < 6 or any(c not in _BECH32 for c in data):
        raise ValueError("recipient is not an age bech32 string")
    values = [_BECH32.index(c) for c in data]
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expanded + values) != 1:
        raise ValueError("recipient checksum mismatch")
    acc, bits, out = 0, 0, bytearray()
    for v in values[:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or acc & ((1 << bits) - 1):
        raise ValueError("recipient has non-zero padding")
    if len(out) != 32:
        raise ValueError(f"recipient is {len(out)} bytes, want 32")
    return bytes(out)


def _go_std_b64(text: str) -> Optional[bytes]:
    """Go's base64.StdEncoding.DecodeString: strict alphabet, CR/LF ignored."""
    try:
        return base64.b64decode(text.replace("\r", "").replace("\n", ""), validate=True)
    except (binascii.Error, ValueError):
        return None


def _deployment_from_wire(text: str) -> Optional[bytes]:
    raw = _go_std_b64(text)
    if raw is None or len(raw) != 32 or raw == bytes(32):
        return None
    return raw


def _len_str(value: str) -> bytes:
    raw = value.encode("utf-8", "surrogatepass")
    return struct.pack(">I", len(raw)) + raw


def ephemeral_digest(deployment: bytes, operator_id: int, node_id: int,
                     recipient: str, expiry: int, issued_at: int) -> bytes:
    canonical = (b"zs-ephemeral-v2\x00" + deployment + struct.pack(">QQ", operator_id, node_id)
                 + _len_str(recipient) + struct.pack(">qq", expiry, issued_at))
    return hashlib.sha256(canonical).digest()


def check_ephemeral(details: Dict[str, Any], signing_pub: bytes, now: int,
                    operator_id: int, node_id: int, deployment: Optional[bytes]) -> Tuple[str, str]:
    """Outcome absent | verified | expired | rejected | unparseable, and a reason.

    Order follows the SDK: deployment, key, signature, window, expiry, then
    the recipient's own encoding.
    """
    recipient = details.get("ephemeral_age_pubkey") or ""
    if not recipient:
        return "absent", "no ephemeral advertised"
    advertised = details.get("ephemeral_deployment") or ""
    adv_deployment = _deployment_from_wire(advertised) if advertised else None
    if advertised and adv_deployment is None:
        return "rejected", "malformed ephemeral_deployment"
    if adv_deployment is None:
        return "rejected", "advertisement is not deployment-bound"
    if not deployment or deployment == bytes(32) or adv_deployment != deployment:
        return "rejected", "advertisement names another deployment"
    if len(signing_pub) != 32:
        return "rejected", "signing key is not 32 bytes"
    sig = _go_std_b64(details.get("ephemeral_sig_v2") or "")
    if sig is None or len(sig) != 64:
        return "rejected", "ephemeral_sig_v2 is not a 64-byte base64 signature"
    try:
        expiry = int(details.get("ephemeral_expiry") or 0)
        issued = int(details.get("ephemeral_issued_at") or 0)
    except (TypeError, ValueError):
        return "rejected", "ephemeral window is not numeric"
    try:
        Ed25519PublicKey.from_public_bytes(signing_pub).verify(
            sig, ephemeral_digest(deployment, operator_id, node_id, recipient, expiry, issued))
    except InvalidSignature:
        return "rejected", "ephemeral_sig_v2 does not verify under the registry key"
    if issued > now + EPHEMERAL_SKEW_S:
        return "rejected", "issued_at is in the future"
    if expiry - issued < 0 or expiry - issued > MAX_EPHEMERAL_LIFETIME_S:
        return "rejected", "window exceeds the 40-minute lifetime"
    if now > expiry + EPHEMERAL_SKEW_S:
        return "expired", "ephemeral expired"
    try:
        parse_age_recipient(recipient)
    except ValueError as exc:
        return "unparseable", str(exc)
    return "verified", "signed by the registry key for this node and deployment"


# --- report_data ------------------------------------------------------------

def _fffd(value: str) -> str:
    """JSON decoders turn a lone escaped surrogate into U+FFFD; Python keeps it."""
    return "".join("�" if 0xD800 <= ord(c) <= 0xDFFF else c for c in value)


def report_data_lower(recipient: str, operator_id: int) -> bytes:
    return hashlib.sha256(recipient.encode() + struct.pack(">Q", operator_id)).digest()


def h_app(entries: Optional[List[Any]]) -> bytes:
    rows = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            raise BindingError("malformed_model_entry")
        values = []
        for key in ("model_id", "source", "weights_digest"):
            if not isinstance(entry.get(key), str):
                raise BindingError("malformed_model_entry")
            values.append(_fffd(entry[key]))
        state = entry.get("weights_state")
        if isinstance(state, bool) or not isinstance(state, (int, float)) or \
                not math.isfinite(state) or state != int(state):
            raise BindingError("malformed_model_entry")
        rows.append((values[0].encode(), values[1], values[2], int(state)))
    rows.sort(key=lambda r: r[0])  # stable: equal ids keep input order
    body = b""
    for i, (model_id, source, digest, state) in enumerate(rows):
        if not model_id:
            raise BindingError("empty_model_id")
        if i and rows[i - 1][0] == model_id:
            raise BindingError("duplicate_model_id")
        if state not in WEIGHTS_STATES:
            raise BindingError("unknown_weights_state")
        if (state == 3) != (digest == ""):
            raise BindingError("state_digest_disagree")
        body += (struct.pack(">I", len(model_id)) + model_id + _len_str(source)
                 + _len_str(digest) + bytes([state]))
    return hashlib.sha256(b"zs-happ-v1\x00" + struct.pack(">I", len(rows)) + body).digest()


def h_posture(posture: Any) -> bytes:
    if posture is None:
        return hashlib.sha256(b"zs-posture-v1\x00" + b"\x00").digest()
    if not isinstance(posture, dict):
        raise BindingError("malformed_posture")
    fields = []
    for key, kind in (("plaintext_terminates", str), ("upstream_base_url", str),
                      ("zero_retention", bool), ("upstream_attested", bool)):
        value = posture.get(key)
        if value is not None and type(value) is not kind:
            raise BindingError("malformed_posture")
        fields.append(value if value is not None else kind())
    return hashlib.sha256(b"zs-posture-v1\x00" + b"\x01" + _len_str(_fffd(fields[0]))
                          + _len_str(_fffd(fields[1])) + bytes([fields[2]])
                          + bytes([fields[3]])).digest()


def aux_binding(node_id: int, happ: bytes, hposture: bytes, nonce: Optional[bytes]) -> bytes:
    return hashlib.sha256(b"zs-aux-v2\x00" + struct.pack(">Q", node_id) + happ + hposture
                          + (nonce or bytes(32))).digest()


def _nonce_hex(value: str) -> Optional[bytes]:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return None
    return bytes.fromhex(value)


def verify_aux(aux: bytes, node_id: int, entries: Optional[List[Any]], posture: Any,
               echoed: Optional[str], challenge: Optional[bytes]) -> Tuple[str, str]:
    """(error, tag) per SPEC §3e step 6; ("", "") when the upper half binds."""
    echoed = echoed or ""
    if challenge is not None:
        if challenge == bytes(32):
            return "zero_challenge", "aux_binding_mismatch"
        if _nonce_hex(echoed) != challenge:
            return "nonce_mismatch", "aux_binding_mismatch"
        nonce = challenge
    elif echoed == "":
        nonce = None
    else:
        nonce = _nonce_hex(echoed)
        if nonce is None:
            return "malformed_nonce", "aux_binding_mismatch"
    try:
        happ = h_app(entries)
    except BindingError as exc:
        return exc.code, "happ_preimage_invalid"
    try:
        hposture = h_posture(posture)
    except BindingError as exc:
        return exc.code, "posture_preimage_invalid"
    if aux != aux_binding(node_id, happ, hposture, nonce):
        if not entries:
            return "happ_preimage_missing", "happ_preimage_missing"
        return "aux_binding_mismatch", "aux_binding_mismatch"
    return "", ""


# --- evidence ----------------------------------------------------------------

def td_debug_bits(td_attributes_hex: str) -> int:
    attrs = bytes.fromhex(td_attributes_hex)
    if len(attrs) != 8:
        raise ValueError("TDATTRIBUTES must be 8 bytes")
    return attrs[0] & TD_DEBUG_GROUP_MASK


def _compose_facts(app_compose: str) -> Dict[str, Any]:
    doc = json.loads(app_compose)
    compose = doc.get("docker_compose_file") or ""
    images = re.findall(r"^[ \t]*image:[ \t]*(\S+)", compose, flags=re.M)
    script = doc.get("pre_launch_script") or ""
    version = re.search(r"Pre-Launch Script (v[0-9.]+)", script)
    return {
        "manifest_version": doc.get("manifest_version"),
        "allowed_envs": doc.get("allowed_envs") or [],
        "public_logs": doc.get("public_logs"),
        "public_sysinfo": doc.get("public_sysinfo"),
        "kms_enabled": doc.get("kms_enabled"),
        "key_provider": doc.get("key_provider"),
        "key_provider_id": doc.get("key_provider_id"),
        "storage_fs": doc.get("storage_fs"),
        "images": images,
        "first_image_digest_pinned": bool(images) and bool(
            re.fullmatch(r"[^\s$]+@sha256:[0-9a-f]{64}", images[0])),
        "pre_launch_script_sha256": hashlib.sha256(script.encode()).hexdigest() if script else None,
        "pre_launch_script_version": version.group(1) if version else None,
        # A measured script that appends host-supplied keys from /dstack/user_config
        # (an unmeasured input) to root's authorized_keys. Inert only on an image
        # with no SSH daemon. dstack's 0.6 production build forbids one
        # (os/mkosi/parity.json prod_forbidden_paths), but this adapter doesn't
        # establish which build an image came from, so it reports the path as-is.
        "user_config_ssh_key_path": "ssh_authorized_keys" in script and "/dstack/user_config" in script,
    }


# Upstreams this repository can appraise on its own, keyed by the host a bound
# posture names: (route id, how to run that route's adapter).
def _tinfoil_router():
    from . import tinfoil
    return tinfoil.verify("", "", "router")


UPSTREAM_ADAPTERS = {"inference.tinfoil.sh": ("tinfoil-router", _tinfoil_router)}


def appraise_upstream(posture: Any) -> Optional[Dict[str, Any]]:
    """Run this repository's own adapter on the upstream a posture claims to
    have appraised. None when the posture claims no attested upstream.

    The appraisal is ours, fetched separately: it does not show that the
    node's pinned connection reaches the same router instance or key."""
    if not isinstance(posture, dict) or posture.get("upstream_attested") is not True:
        return None
    url = posture.get("upstream_base_url")
    host = urlparse(url).hostname if isinstance(url, str) else None
    if host not in UPSTREAM_ADAPTERS:
        return {"route": None, "host": host, "status": "not_checked",
                "reason": "this repository has no adapter for this upstream", "backend_attested": None}
    route, run = UPSTREAM_ADAPTERS[host]
    try:
        report = run()
    except Exception as exc:  # the upstream's own fetch or parse failed
        return {"route": route, "host": host, "status": "unavailable",
                "reason": f"{type(exc).__name__}: {exc}", "backend_attested": None}
    status = report.details.get("verification_status")
    # Rejected under this repository's policy for that route, or as far as its
    # adapter goes with the hardware chain verified. Anything else is unknown.
    if status == "rejected":
        verdict: Optional[bool] = False
    elif status == "not_checked" and report.scorecard.hardware_signature_verified is True:
        verdict = True
    else:
        verdict = None
    return {"route": route, "host": host, "status": status,
            "reason": report.details.get("verification_reason") or report.error,
            "backend_attested": verdict}


def verify_bundle(bundle: Dict[str, Any], details: Dict[str, Any], *, box: bytes,
                  deployment: bytes, base_url: str, operator_id: int, node_id: int,
                  challenge: bytes, now: int, model: str = "",
                  upstream: Optional[Dict[str, Any]] = None) -> AttestationReport:
    """Appraise one challenged bundle against chain-resolved identity. Offline
    except for the Intel PCS appraisal inside dstack_tdx.dcap_verify.
    `upstream` is appraise_upstream()'s result for the bundle's posture, if run."""
    reasons: List[str] = []
    try:
        signing_pub = algorand_pubkey(details.get("signing_addr") or "")
    except ValueError as exc:
        signing_pub = b""
        reasons.append(f"signing_addr: {exc}")
    registry = registry_match(box, signing_pub, base_url)
    registry_ok = all(registry.values())
    if not registry_ok:
        reasons.append("registry record does not name this signing key and base URL")
    ephemeral, ephemeral_reason = check_ephemeral(details, signing_pub, now, operator_id,
                                                  node_id, deployment)
    recipient = details.get("ephemeral_age_pubkey") or ""
    if ephemeral != "verified":
        reasons.append(f"ephemeral {ephemeral}: {ephemeral_reason}")

    try:
        quote_hex = base64.b64decode(bundle.get("cpu_report") or "", validate=True).hex()
        fields = dstack_tdx.parse_quote(quote_hex)
    except Exception as exc:  # no quote to appraise is a refusal, not an outage
        return AttestationReport(
            provider="zerosignal", model=model or f"{operator_id}/{node_id}", valid=False,
            verified_at=now_iso(), attestation_type=SHAPE, scorecard=ScoreCard(tdx_verified=False),
            details={"verification_status": "rejected",
                     "verification_reason": f"cpu_report is not a parseable TDX quote: {type(exc).__name__}",
                     "registry": registry, "ephemeral": {"outcome": ephemeral, "reason": ephemeral_reason}})
    try:
        appraisal = dstack_tdx.dcap_verify(quote_hex)
        tdx_verified, tcb_status = True, appraisal.status
        advisories = list(getattr(appraisal, "advisory_ids", []) or [])
    except Exception as exc:  # appraisal failure is not a measurement claim
        tdx_verified, tcb_status, advisories = False, None, []
        reasons.append(f"Intel PCS appraisal failed: {type(exc).__name__}")
    debug_bits = td_debug_bits(fields["td_attributes"])

    try:
        measured = dstack_tdx.attestation_measurements(quote_hex, json.loads(bundle.get("event_log") or "[]"))
        replay_ok, replay_error = True, None
    except (dstack_tdx.EventLogError, ValueError) as exc:
        measured, replay_ok, replay_error = None, False, str(exc)
        reasons.append(f"event log: {exc}")

    app_compose = bundle.get("app_compose") or ""
    compose_ok = bool(app_compose) and replay_ok and \
        hashlib.sha256(app_compose.encode()).hexdigest() == measured["log_compose_hash"]
    if not compose_ok:
        reasons.append("app_compose does not hash to the replayed compose-hash")
    facts = _compose_facts(app_compose) if compose_ok else {}
    storage_encrypted = None
    if replay_ok:
        encrypted = dstack_tdx.runtime_events(json.loads(bundle["event_log"]), "storage-encrypted")
        storage_encrypted = encrypted[0] == "31" if encrypted else None

    report_data = bytes.fromhex(fields["report_data"])
    lower_ok = ephemeral == "verified" and registry_ok and \
        bundle.get("node_pubkey") == recipient and bundle.get("operator_id") == operator_id and \
        report_data[:32] == report_data_lower(recipient, operator_id)
    if not lower_ok:
        reasons.append("report_data lower half does not bind the registry-signed recipient")
    aux_error, aux_tag = verify_aux(report_data[32:], node_id, bundle.get("app_models"),
                                    bundle.get("posture"), bundle.get("nonce"), challenge)
    if aux_error:
        reasons.append(f"report_data upper half: {aux_error}")

    boot = (dstack_boot_registers.check_boot_registers(measured["log_os_image_hash"], measured["registers"])
            if replay_ok else {"boot_config": False, "hardware_config": False,
                               "reasons": ["event log did not replay to the quote"]})
    if boot["boot_config"] is not True or boot["hardware_config"] is not True:
        reasons.append("boot-register policy (" + "; ".join(boot["reasons"]) + ")")

    posture = bundle.get("posture") if isinstance(bundle.get("posture"), dict) else None
    terminates = (posture or {}).get("plaintext_terminates")
    # upstream_attested is bound in report_data: the node says it appraised the
    # upstream's front enclave. The backend layer then carries this repository's
    # own appraisal of that upstream, when one was run, and is unknown otherwise.
    # An upstream with no evidence at all is False.
    upstream_attested = (posture or {}).get("upstream_attested") is True
    if not upstream_attested:
        backend: Optional[bool] = False if terminates == "named_upstream" else None
    else:
        backend = (upstream or {}).get("backend_attested")
    allowed_envs = facts.get("allowed_envs") or []
    attested_models = sorted(e.get("model_id") for e in (bundle.get("app_models") or [])
                             if isinstance(e, dict))
    scorecard = ScoreCard(
        tdx_verified=tdx_verified,
        tcb_current=(tcb_status in dstack_tdx.TCB_CURRENT_STATUSES) if tdx_verified else None,
        tee_debug_disabled=debug_bits == 0,
        event_log_replayed=replay_ok,
        compose_hash_committed=compose_ok,
        report_data_binds_key=lower_ok,
        nonce_bound=aux_error == "",
        client_nonce_supported=bundle.get("nonce") is not None,
        tee_boot_config=boot["boot_config"],
        tee_hardware_config=boot["hardware_config"],
        prod_os_image=None,
        serving_code_attested=None,
        code_measurement_reproducible=None,
        runtime_config_fully_attested=(not allowed_envs and not facts["user_config_ssh_key_path"])
        if compose_ok else None,
        backend_attested=backend,
    )
    binding_ok = all(getattr(scorecard, f) is True for f in (
        "tdx_verified", "tee_debug_disabled", "event_log_replayed", "compose_hash_committed",
        "report_data_binds_key", "nonce_bound")) and registry_ok
    boot_ok = boot["boot_config"] is True and boot["hardware_config"] is True
    if binding_ok and boot_ok:
        status, reason = "not_checked", (
            "quote, replay, compose, registry, recipient and nonce bindings and pinned boot registers "
            "verified; a rebuild of the zs-node image, the request path and the downstream hop remain unverified")
    else:
        status, reason = "rejected", "failed: " + "; ".join(reasons)
    raw_evidence = {
        "source": f"{base_url.rstrip('/')}/v1/zs/attestation?nonce={challenge.hex()}",
        "nonce": challenge.hex(),
        "bundle": {k: v for k, v in bundle.items() if k != "app_compose"},
        "details": details,
        "registry_box_b64": base64.b64encode(box).decode(),
        "deployment_b64": base64.b64encode(deployment).decode(),
    }
    raw_evidence.update(public_compose_preimage(app_compose))
    return AttestationReport(
        provider="zerosignal", model=model or f"{operator_id}/{node_id}", valid=False,
        verified_at=now_iso(), attestation_type=SHAPE,
        signing_address=details.get("signing_addr") or "",
        signing_public_key=signing_pub.hex(), signing_algo="ed25519",
        scorecard=scorecard,
        details={
            "verification_status": status,
            "verification_reason": reason,
            "operator_id": operator_id,
            "node_id": node_id,
            "registry": registry,
            "ephemeral": {"outcome": ephemeral, "reason": ephemeral_reason, "recipient": recipient,
                          "issued_at": details.get("ephemeral_issued_at"),
                          "expiry": details.get("ephemeral_expiry")},
            "aux": {"error": aux_error, "tag": aux_tag},
            "posture": bundle.get("posture"),
            # The node's own record of its last upstream appraisal. Not in
            # report_data, so it is the node's claim, not evidence.
            "upstream_appraisal_unbound": bundle.get("upstream_attestation"),
            # This repository's own appraisal of the named upstream (appraise_upstream).
            "upstream_appraisal": upstream,
            "attested_models": attested_models,
            "model_in_attested_catalog": (model in attested_models) if model else None,
            "os_image_hash": measured["log_os_image_hash"] if replay_ok else None,
            "compose_hash": measured["log_compose_hash"] if replay_ok else None,
            "registers": measured["registers"] if replay_ok else None,
            "replay_error": replay_error,
            "td_debug_bits": debug_bits,
            "tcb_status": tcb_status,
            "advisory_ids": advisories,
            "storage_encrypted": storage_encrypted,
            "boot_registers": boot,
            "compose": facts,
            "node_version": details.get("version"),
            "proto_version": details.get("proto_version"),
            "release_skeleton_match": "not_checked",
            "gpu_evidence": "not_checked",
            "encrypted_request_binding": "not_checked",
            "relay_hop": "not_checked",
            "raw_evidence": raw_evidence,
        },
    )


def _err(base_url: str, message: str, kind: str = "error") -> AttestationReport:
    return AttestationReport(provider="zerosignal", model=base_url, valid=False,
                             verified_at=now_iso(), attestation_type=kind, error=message,
                             details={"verification_status": "unavailable"})


def verify(api_key: str, base_url: str, model: str = "", network: str = "mainnet") -> AttestationReport:
    """Live: fetch details, a challenged bundle and the registry box. No key needed;
    `api_key` is accepted for interface parity and never sent."""
    del api_key
    base = base_url.rstrip("/")
    try:
        details = requests.get(f"{base}/v1/zs/details", timeout=30).json()
        operator_id, node_id = int(details["operator_id"]), int(details["node_id"])
        challenge = os.urandom(32)
        while challenge == bytes(32):
            challenge = os.urandom(32)
        response = requests.get(f"{base}/v1/zs/attestation", params={"nonce": challenge.hex()}, timeout=60)
        if response.status_code != 200:
            return _err(base, f"attestation HTTP {response.status_code}")
        bundle = response.json()
        box = fetch_node_box(network, operator_id, node_id)
    except (requests.RequestException, KeyError, ValueError) as exc:
        return _err(base, f"{type(exc).__name__}: {exc}")
    return verify_bundle(bundle, details, box=box, deployment=network_deployment(network),
                         base_url=base, operator_id=operator_id, node_id=node_id,
                         challenge=challenge, now=int(time.time()), model=model,
                         upstream=appraise_upstream(bundle.get("posture")))
