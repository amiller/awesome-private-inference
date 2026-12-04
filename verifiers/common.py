"""Shared primitives for attestation verifiers.

ScoreCard maps to the dimensions we show on the dashboard. Each verifier returns
an AttestationReport whose `scorecard` populates one row of the matrix.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


# Required layers for automated adapter coverage, not stage criteria. A null
# required layer leaves coverage incomplete; it does not diagnose a provider
# failure. Unrequired layers need the shape-specific justification in BAR_NOTES.
#
# To onboard a new shape: enumerate which scorecard fields the provider's
# attestation response *should* let a verifier check, given what the provider
# claims (GPU inference → gpu_attested required; gateway+backend hop →
# backend_attested required; OHTTP/HPKE E2EE → hpke_pubkey_attested required).
REQUIRED_LAYERS_BY_SHAPE: Dict[str, Set[str]] = {
    # NEAR: gateway + per-model TDX+GPU checks, including backend evidence
    # and the model-CVM compose committed in mr_config.
    "tdx+gpu": {
        "tdx_verified", "nonce_bound", "report_data_binds_key",
        "gpu_attested", "key_derives_to_address", "compose_hash_committed",
        "backend_attested", "tee_debug_disabled", "event_log_replayed",
        "tcb_current", "tee_boot_config",
    },
    # Chutes direct (api.chutes.ai): crypto core is sound, but the serve.py on the
    # prompt-plaintext path (and the model) are unmeasured, so serving_code_attested
    # is False by construction and coverage remains incomplete — the operator can
    # read/exfiltrate prompts and substitute the model undetectably.
    # ACI gateway (spec/aci.md): one attested workload fronting several hostnames.
    # gpu_attested and key_derives_to_address are genuinely N/A — this TD has no GPU
    # (num_gpus: 0; the GPUs are upstream) and ACI identity is a keyset digest, not an
    # eth address. attested_serving_enforced is required because the same quote,
    # keyset and Compose serve hosts where attested serving is NOT forced, and that
    # difference is the whole risk the row exists to show.
    "aci-gateway": {
        "tdx_verified", "nonce_bound", "report_data_binds_key",
        "compose_hash_committed", "tee_boot_config", "tee_hardware_config",
        "prod_os_image", "attested_serving_enforced",
    },
    "chutes-tee": {
        "tdx_verified", "nonce_bound", "report_data_binds_key",
        "serving_code_attested",
    },
    # Venice: TDX+GPU+compose, plus the three layers that were wrongly excluded
    # until 2026-08-10. Venice resells NEAR/Phala backends, and the old set left
    # out prod_os_image, serving_code_attested and code_measurement_reproducible
    # on the grounds that the backend "belongs to" the upstream operator. That
    # asks whose fault a gap is rather than whether the user is exposed: a prompt
    # sent to Venice is decrypted in a Phala enclave, so a dev image with root SSH
    # exposes it no matter whose invoice it lands on. Venice's /tee/attestation
    # does not report any of the three, which makes them required-and-unexposed
    # (a fail), not architecturally N/A (benign). See providers/venice.md.
    "venice": {
        "tdx_verified", "nonce_bound", "report_data_binds_key",
        "gpu_attested", "key_derives_to_address", "compose_hash_committed",
        "prod_os_image", "serving_code_attested", "code_measurement_reproducible",
        "tee_debug_disabled", "event_log_replayed", "tcb_current",
        "tee_boot_config", "tee_hardware_config",
    },
    # Tinfoil SEV-SNP: hardware signature, HPKE/TLS key bindings and measured
    # runtime configuration. This set does not establish complete route proof.
    "tinfoil-sev-snp-v2": {
        "hardware_signature_verified", "tls_pubkey_pinned",
        "hpke_pubkey_attested",
        "runtime_config_fully_attested",
    },
    # ZeroSignal node (dstack TDX CVM, registry-anchored). Submitted by TxnLab, which
    # makes ZeroSignal; see BAR_NOTES for what is excluded.
    "zerosignal-dstack": {
        "tdx_verified", "tcb_current", "tee_debug_disabled", "event_log_replayed",
        "compose_hash_committed", "report_data_binds_key", "nonce_bound",
        "tee_boot_config", "tee_hardware_config", "prod_os_image",
        "serving_code_attested", "code_measurement_reproducible",
        "runtime_config_fully_attested", "backend_attested",
    },
}


# Every required set is a judgment about what a provider *should* be able to prove,
# and the dangerous edit is an exclusion, not an inclusion — omitting a layer silently
# raises a provider's score. Each shape therefore has to say out loud what it leaves
# out and why, and whether that reasoning is currently contested. `disputed` rows are
# rendered with a warning and must not be compared across providers.
BAR_NOTES: Dict[str, Dict[str, object]] = {
    "tdx+gpu": {"disputed": False, "note":
        "Gateway plus per-model TD, so every hop is required. Excludes the Tinfoil-specific "
        "SEV layers, which do not exist in this architecture. tcb_current requires UpToDate "
        "(teep tee_tcb_current parity): an OutOfDate quote still verifies its signature but "
        "fails currency with its advisories retained on the row. tee_debug_disabled fails "
        "on any TD_ATTRIBUTES debug bit. event_log_replayed fails when the log does not "
        "replay to the quote's RTMRs or the detached app-id/compose-hash/os-image-hash "
        "disagrees with the log. tee_boot_config (MRTD/RTMR1/RTMR2 vs the dstack-mr "
        "derivation for the log-bound image) is required. tee_hardware_config (RTMR0) is "
        "excluded until RTMR0 is derived for NEAR's VM shapes: NEAR exposes no vm_config, so "
        "it reads as unproven (None)."},
    "aci-gateway": {"disputed": False, "note":
        "One workload, several hostnames. The adapter binds quote, keyset and measured "
        "compose events, but does not verify upstream session bundles or an inference request; "
        "backend_attested therefore remains unknown. tee_boot_config and "
        "tee_hardware_config require the quote's (MRTD, RTMR0, RTMR1, RTMR2) to be a "
        "dstack-mr-derived tuple for the log-bound OS image; prod_os_image additionally "
        "requires that image's archive to declare is_dev false. "
        "attested_serving_enforced is required for each hostname."},
    "chutes-tee": {"disputed": False, "note":
        "The quote can bind the sampled instance key and golden MRTD, but serving code and "
        "selected model are not measured. serving_code_attested is False and the route's "
        "complete confidentiality check remains not_checked."},
    "venice": {"disputed": False, "note":
        "Corrected 2026-08-10. This set previously omitted prod_os_image, "
        "serving_code_attested and code_measurement_reproducible because Venice resells "
        "NEAR and Phala backends, which let it score a full row while providers exposing "
        "more of their stack scored less. An independent audit showed the two omitted "
        "layers are exactly where Venice's prompt-path exposure lives, so they are now "
        "required and read as unproven rather than not-applicable. backend_attested stays "
        "excluded and is reported False: Venice has no gateway hop of its own, and the "
        "upstream backend's own row carries that check. Added 2026-11-05 (teep parity): "
        "tcb_current requires an UpToDate Intel PCS verdict from the local dcap-qvl "
        "appraisal (Phala's hosted verifier returns no TCB verdict; that is retained as "
        "phala_tcb_status); tee_debug_disabled is read from the quote. event_log_replayed, "
        "tee_boot_config and tee_hardware_config apply to the aci/1 evidence shape and "
        "read as unproven (None) on the legacy shape, which exposes no event log."},
    "tinfoil-sev-snp-v2": {"disputed": False, "note":
        "SEV-SNP rather than TDX. Sigstore provenance and measurement agreement are "
        "separate from AMD report-signature verification and independent reproduction. "
        "This adapter does not verify the AMD VCEK chain or an encrypted request. "
        "Freshness may use authenticated session evidence rather than a per-request nonce."},
    "zerosignal-dstack": {"disputed": False, "note":
        "Drafted by the submitter (TxnLab makes ZeroSignal); needs independent review. "
        "report_data_binds_key means the lower half binds the age recipient that the node's "
        "on-chain signing key signed for this node and escrow deployment, with the registry "
        "record matched to the fetched URL. nonce_bound means the upper half binds our nonce, "
        "the node id, the attested model list and the posture. compose_hash_committed is "
        "checked through the replayed RTMR3 compose-hash event, not MRCONFIGID. "
        "backend_attested is required. It is False on a named_upstream posture without "
        "upstream_attested: the node forwards plaintext over TLS to the named API, which "
        "presents no attestation. With upstream_attested, the node says in report_data that "
        "it appraised the upstream's front enclave (Tinfoil's router on the observed node) "
        "and pins its connection to it. The adapter then runs this repository's own adapter "
        "for that upstream (tinfoil-router) and the layer carries its verdict: False when it "
        "rejects, True only when it verifies the hardware chain. That appraisal is fetched "
        "separately and does not show the node's connection reaches the same router. "
        "code_measurement_reproducible is unknown: the adapter does not rebuild the measured "
        "zs-node image. runtime_config_fully_attested is False while allowed_envs carries host-supplied "
        "values or the measured pre-launch script appends /dstack/user_config SSH keys. "
        "Excluded: gpu_attested, because no observed posture runs a model in the CVM "
        "(an in_enclave GPU node would need it);key_derives_to_address, because the recipient "
        "is an age key, not an Ethereum address; hpke/TLS layers, because TLS is not the "
        "confidentiality boundary here."},
}


def bar_note(shape: str) -> Dict[str, object]:
    return BAR_NOTES.get(shape, {"disputed": True, "note":
        "No required-layer set is defined for this shape, so nothing is scored."})


# Why a required layer is None on a row that was checked. kind "impl": our
# adapter does not implement the check; "prov": the provider's response carries
# no evidence for it. render.check_cell raises on a required None not listed here.
LAYER_GAPS: Dict[str, Dict[str, Dict[str, object]]] = {
    "aci-gateway": {
        "prod_os_image": {"kind": "prov", "reason":
            "the archive for the log-bound OS image declares no build type, so production cannot be established"},
    },
    "tdx+gpu": {
        "backend_attested": {"kind": "impl", "issue": 29, "reason":
            "the gateway's verification of the model backend's quote is never checked"},
    },
    "tinfoil-sev-snp-v2": {
        "hardware_signature_verified": {"kind": "prov", "reason":
            "this attestation bundle carries no VCEK certificate, so the AMD chain cannot be checked"},
    },
    "zerosignal-dstack": {
        "tee_hardware_config": {"kind": "impl", "reason":
            "this repository has no dstack-mr derivation of RTMR0 for the node's OS image"},
        "prod_os_image": {"kind": "impl", "reason":
            "this adapter does not check the OS image archive's build type for dstack 0.6 images"},
        "serving_code_attested": {"kind": "prov", "reason":
            "the zs-node image on the plaintext path is measured by digest, but the served model is not: on the observed named_upstream postures it runs at the upstream, outside this measurement"},
        "code_measurement_reproducible": {"kind": "impl", "reason":
            "this adapter does not rebuild the measured zs-node image from its public source; providers/zerosignal.md records the submitter's rebuild of each captured release"},
        "backend_attested": {"kind": "prov", "reason":
            "an in_enclave posture, or an attested upstream this repository has no adapter for or could not reach, has no downstream evidence this adapter appraises"},
    },
    "venice": {
        "prod_os_image": {"kind": "prov", "issue": 11, "reason":
            "Venice /tee/attestation reports no OS image identity"},
        "serving_code_attested": {"kind": "prov", "issue": 11, "reason":
            "Venice /tee/attestation reports nothing about the serving code on the prompt-plaintext path"},
        "code_measurement_reproducible": {"kind": "prov", "issue": 11, "reason":
            "Venice /tee/attestation reports no measurement that could be independently rebuilt"},
        "gpu_attested": {"kind": "prov", "reason": "this response carried no nvidia_payload to appraise (aci/1 responses mark it gpu_evidence_omitted since 2026-11-12)"},
        "compose_hash_committed": {"kind": "prov", "reason": "this response carried no app_compose or mr_config to bind"},
        **{layer: {"kind": "prov", "reason": "the legacy response shape carries no event log, so replay and boot-register derivation are impossible"}
           for layer in ("event_log_replayed", "tee_boot_config", "tee_hardware_config")},
    },
}


def has_required_check_coverage(scorecard: Dict[str, Optional[bool]], shape: str) -> bool:
    """All configured adapter checks passed; this cannot award a security stage."""
    required = REQUIRED_LAYERS_BY_SHAPE.get(shape, set())
    if not required:
        return False
    return all(scorecard.get(layer) is True for layer in required)


def is_stage1_ready(scorecard: Dict[str, Optional[bool]], shape: str) -> bool:
    """Legacy compatibility name for check coverage, not a stage assessment."""
    return has_required_check_coverage(scorecard, shape)


def is_layer_required(layer: str, shape: str) -> bool:
    return layer in REQUIRED_LAYERS_BY_SHAPE.get(shape, set())


@dataclass
class ScoreCard:
    """Per-capability booleans surfaced on the dashboard matrix."""

    nonce_bound: Optional[bool] = None       # client nonce appears in report_data
    tdx_verified: Optional[bool] = None      # quote accepted by Phala TDX verifier
    tcb_current: Optional[bool] = None       # Intel PCS verdict is UpToDate; any other verdict (OutOfDate, Revoked, …) is False with advisories retained
    tee_debug_disabled: Optional[bool] = None  # TD_ATTRIBUTES debug bit clear in every quote (host cannot inspect TD memory)
    event_log_replayed: Optional[bool] = None  # dstack event log replays to the quote's RTMRs and authenticates app-id/compose-hash/os-image-hash
    tee_boot_config: Optional[bool] = None  # MRTD/RTMR1/RTMR2 equal the dstack-mr derivation for the log-bound OS image
    tee_hardware_config: Optional[bool] = None  # (MRTD, RTMR0) equals a dstack-mr derivation for a pinned VM shape of that image; None when no shape is derived
    report_data_binds_key: Optional[bool] = None  # report_data commits to signing addr
    gpu_attested: Optional[bool] = None      # NRAS returned PASS
    key_derives_to_address: Optional[bool] = None  # keccak(pubkey) == signing_address
    compose_hash_committed: Optional[bool] = None  # mr_config starts with 0x01||sha256(app_compose)
    prod_os_image: Optional[bool] = None     # vm_config.image is the prod dstack OS image, not dstack-nvidia-dev (no host-SSH/debug-tweaks)
    serving_code_attested: Optional[bool] = None  # the code on the prompt-plaintext path (serve.py) + served model are in a measured register; if not, the operator can read/exfiltrate prompts AND substitute the model undetectably
    backend_attested: Optional[bool] = None  # gateway verified model backend's quote
    gateway_reference_audited: Optional[bool] = None  # model gateway image has a reviewed full-digest ledger match
    catalog_serves: Optional[bool] = None    # model returns 2xx on a chat call
    sessions_publish_evidence_digests: Optional[bool] = None  # ACI list metadata only
    catalog_nonempty: Optional[bool] = None  # /v1/models lists at least one entry
    os_image_archive_declares_production: Optional[bool] = None  # metadata for the bound event hash, not boot MRs
    code_measurement_reproducible: Optional[bool] = None  # independent source-to-measurement rebuild
    release_provenance_verified: Optional[bool] = None  # signed release provenance under pinned issuer
    measurement_matches_release: Optional[bool] = None  # parsed report field equals signed predicate
    hardware_signature_verified: Optional[bool] = None  # report chain and signature verified
    tls_pubkey_pinned: Optional[bool] = None  # report_data binds to a live TLS SPKI hash
    hpke_pubkey_attested: Optional[bool] = None  # report_data carries a non-zero HPKE pubkey
    client_nonce_supported: Optional[bool] = None  # provider accepts a client-supplied nonce
    runtime_config_fully_attested: Optional[bool] = None  # no env/secret values come from unattested external config
    attested_serving_enforced: Optional[bool] = None  # ACI: this hostname is in the measured tee_only_domains, so the gateway refuses to serve it from a non-TEE upstream. False means a verified workload will forward the prompt to an ordinary commercial API unless the client opts in per request (spec 5.3)

    def as_dict(self) -> Dict[str, Optional[bool]]:
        return asdict(self)


@dataclass
class AttestationReport:
    """Output of a verifier run."""

    provider: str
    model: str
    valid: bool
    verified_at: str
    attestation_type: str = ""
    signing_address: str = ""
    signing_public_key: str = ""
    signing_algo: str = "ecdsa"
    scorecard: ScoreCard = field(default_factory=ScoreCard)
    details: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    latency_s: float = 0.0

    def as_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["scorecard"] = self.scorecard.as_dict()
        return d


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def keccak_eth_address(signing_public_key_hex: str) -> str:
    """Derive an Ethereum-style address from an uncompressed ECDSA pubkey.

    Accepts 0x04-prefixed or bare 64-byte hex. Returns '0x' + last 20 bytes of
    keccak256(pubkey_xy).
    """
    from eth_keys.datatypes import PublicKey  # imported lazily

    raw = bytes.fromhex(signing_public_key_hex.removeprefix("0x"))
    if len(raw) == 65 and raw[0] == 0x04:
        raw = raw[1:]
    if len(raw) != 64:
        raise ValueError(f"unexpected pubkey length {len(raw)}")
    return "0x" + PublicKey(raw).to_canonical_address().hex()


def phala_report_data_binds_addr_nonce(
    report_data_hex: str, signing_address: str, nonce: str
) -> bool:
    """report_data layout = addr.ljust(32, \\x00) || nonce_bytes (32).

    This is the canonical Phala/NEAR TDX binding used by NEAR AI and Venice.
    """
    try:
        rd = bytes.fromhex(report_data_hex.removeprefix("0x"))
        addr = bytes.fromhex(signing_address.removeprefix("0x"))
        return rd[:32] == addr.ljust(32, b"\x00") and rd[32:64].hex() == nonce
    except Exception:
        return False


def sha256_nonce_pubkey_binding(
    report_data_hex: str, nonce: str, e2e_pubkey: str
) -> bool:
    """Chutes-style anti-tamper binding: report_data[0:32] == sha256(nonce || pubkey)."""
    try:
        rd = report_data_hex.removeprefix("0x").lower()
        expected = hashlib.sha256((nonce + e2e_pubkey).encode()).hexdigest().lower()
        return rd[:64] == expected
    except Exception:
        return False


def sha256_hex(s: str | bytes) -> str:
    if isinstance(s, str):
        s = s.encode()
    return hashlib.sha256(s).hexdigest()


_POTENTIAL_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?:api[_-]?key|secret|password|token)\s*[=:]\s*['\"]?([^\s'\"]{8,})"
)


def public_compose_preimage(compose: str) -> Dict[str, str]:
    """Retain exact measured bytes unless they appear to contain a literal secret.

    Variable references such as `${HF_TOKEN}` contain no credential value.
    A withheld preimage retains its digest and an explicit replay limitation.
    """
    value = {"app_compose_sha256": sha256_hex(compose)}
    contains_literal = any(not match.group(1).startswith(("$", "{{"))
                           for match in _POTENTIAL_SECRET_ASSIGNMENT.finditer(compose))
    if contains_literal:
        value["app_compose_preimage_status"] = "withheld_potential_secret"
    else:
        value["app_compose"] = compose
        value["app_compose_preimage_status"] = "captured"
    return value


def load_audit_ledger(path, key_field: str = "image_digest", key_length: int = 64):
    """Read an analyst-pair audit ledger (data/audits/*.json). Returns
    (identity_set, metadata_by_identity). Keys are lowercased and must be full
    length: exactly key_length hex chars (64 for sha256-style digests, 96 for a
    48-byte TDX MRTD). Truncated or non-hex keys are rejected, not matched."""
    data = json.loads(Path(path).read_text())
    ids: Set[str] = set()
    meta: Dict[str, Dict] = {}
    for row in data["audits"]:
        k = str(row[key_field]).lower()
        # A truncated key would prefix-match unrelated digests and a non-hex key
        # names no build; reject both rather than silently mark things audited.
        if len(k) != key_length or any(c not in "0123456789abcdef" for c in k):
            raise ValueError(f"{Path(path).name}: invalid {key_field} {k!r} "
                             f"(need exactly {key_length} hex chars)")
        ids.add(k)
        meta[k] = row
    return ids, meta


def audit_match(value: str, audit_set: Set[str]) -> Optional[str]:
    """Return the ledger key if `value` equals it exactly (case-insensitive),
    else None. Ledger keys are full-length; prefixes never match."""
    if not value:
        return None
    value = value.lower()
    return value if value in audit_set else None
