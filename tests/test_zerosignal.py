"""ZeroSignal adapter: provider vectors, retained live evidence and negative controls.

Retained evidence (tests/fixtures/zerosignal/): from mainnet node 1/3 on
2026-11-30, the only attested node in the registry that day, which forwards to
xAI; from node 1/4 on 2026-12-01, which then forwarded to Tinfoil's router; and
from both again on 2026-12-02, -04, -11 and -14 (zs-node v0.38.0, v0.39.0,
v0.42.0 and v0.43.1, built from public source). For each, the details document,
a bundle minted for our own nonce, with the Intel collateral the node fetched,
and the node's registry box. The appraisal tests mock transport and the live
Intel PCS fetch; every quote is checked once against its bundled collateral at
the bundle's generated_at instead. Every signature, register, digest and registry byte
is the capture.

provider-vectors-7bd45fe0.json is an excerpt of ZeroSignal's own golden
vectors. Passing them shows agreement with the provider's implementations, not
that the design is sound; the negative controls below are this repository's.
"""
import base64
import copy
import datetime
import hashlib
import json
import pathlib
import re
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlparse

import pytest

from verifiers import dstack_boot_registers, zerosignal as zs

FIX = pathlib.Path(__file__).parent / "fixtures" / "zerosignal"
BASE_URL = "https://e7bc5fd7c3956c26bb35c4a4045ae7729e0ee0fb-9090.dstack-pha1-prod5.phala.network"
CAPTURED_AT = 1796080331  # 2026-11-30T23:12:11Z, the bundle's generated_at
TD_ATTRIBUTES_OFFSET = 48 + 120
VECTORS = json.loads((FIX / "provider-vectors-7bd45fe0.json").read_text())

# ZeroSignal's own pin for dstack-0.6.5, measured by booting the image, from
# TxnLab/zerosignal go/attest/bootchain.go at 7bd45fe0. Used ONLY as a positive
# control for the boot-register check; it is not this repository's policy.
ZEROSIGNAL_065_ROW = {
    "os_image_hash": "4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623",
    "mrtd_two_pass": "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
    "mrtd_single_pass": "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
    "rtmr1": "2f72a4db2f7de90adeabe55607b0c1cf209fc243bc773f5862d1b00d3bb198e835e99d502e90a24005f0d1368dd24f29",
    "rtmr2": "3d9910a33a26a769c5146dea31bea0d2924a7746ad09e121dabe709eddd5c647716f4d89279e0e24d8dbb93f9cdb605b",
    "vm_shapes": [{"mrtd": "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
                   "rtmr0": "68102e7b524af310f7b7d426ce75481e36c40f5d513a9009c046e9d37e31551f0134d954b496a3357fd61d03f07ffe96"}],
}


# Node 1/4, live 2026-12-01: same operator and OS image, forwarding to Tinfoil's
# router with upstream_attested in its posture.
TINFOIL = {
    "node_id": 4, "model": "glm-5-3",
    "base_url": "https://7b5169ab90bd1c1cb690530098877469ee72278e-9090.dstack-pha1-prod5.phala.network",
    "captured_at": 1796162193,  # 2026-12-01T21:56:33Z, the bundle's generated_at
    "files": ("attestation-1-4-20261201T215633Z.json", "details-1-4-20261201T215536Z.json",
              "registry-box-1-4-20261201.json"),
}
XAI_FILES = ("attestation-1-3-20261130T231211Z.json", "details-1-3-20261130T231208Z.json",
             "registry-box-1-3-20261130.json")

# Both nodes on 2026-12-02 (v0.38.0) and 2026-12-04 (v0.39.0). Each index is the
# multi-arch digest zs-node's release workflow pushed from TxnLab/zs-node at that
# tag; the submitter's rebuilds that reproduce them are in providers/zerosignal.md,
# not in this suite.
V0_38_0 = {"version": "0.38.0+c71db35",
           "index": "sha256:6a923b79998b94d64b5c3ae7e4c3578c5c7b9590383c234cc7a6525c547019f1"}
V0_39_0 = {"version": "0.39.0+55bd67c",
           "index": "sha256:9d388f61c5781ccd23fe51db8b8fcf695e15e65e33ac0cbc157f4b09bb879352"}
V0_42_0 = {"version": "0.42.0+4ccd961",
           "index": "sha256:361b764ca7b7b241f6dbcffa018d1c79b64ec306fe8619dda77b47cfe86868b9"}
V0_43_1 = {"version": "0.43.1+13d3e9e",
           "index": "sha256:cb14c37e10d1879bfca3a3487466d6e6179601f9bc819f830889bb55a2963fd1"}
RECAPTURES = [
    {"node_id": 3, "model": "grok-4.7", "base_url": BASE_URL, "release": V0_38_0,
     "captured_at": 1796190305,  # 2026-12-02T05:45:05Z
     "files": ("attestation-1-3-20261202T054505Z.json", "details-1-3-20261202T054505Z.json",
               "registry-box-1-3-20261202.json")},
    {"node_id": 4, "model": "glm-5-3", "base_url": TINFOIL["base_url"], "release": V0_38_0,
     "captured_at": 1796190308,  # 2026-12-02T05:45:08Z
     "files": ("attestation-1-4-20261202T054508Z.json", "details-1-4-20261202T054508Z.json",
               "registry-box-1-4-20261202.json")},
    {"node_id": 3, "model": "grok-4.7", "base_url": BASE_URL, "release": V0_39_0,
     "captured_at": 1796343491,  # 2026-12-04T00:18:11Z
     "files": ("attestation-1-3-20261204T001811Z.json", "details-1-3-20261204T001811Z.json",
               "registry-box-1-3-20261204.json")},
    {"node_id": 4, "model": "glm-5-3", "base_url": TINFOIL["base_url"], "release": V0_39_0,
     "captured_at": 1796343494,  # 2026-12-04T00:18:14Z
     "files": ("attestation-1-4-20261204T001814Z.json", "details-1-4-20261204T001814Z.json",
               "registry-box-1-4-20261204.json")},
    {"node_id": 3, "model": "grok-4.7", "base_url": BASE_URL, "release": V0_42_0,
     "captured_at": 1796969797,  # 2026-12-11T06:16:37Z
     "files": ("attestation-1-3-20261211T061634Z.json", "details-1-3-20261211T061634Z.json",
               "registry-box-1-3-20261211.json")},
    {"node_id": 4, "model": "glm-5-3", "base_url": TINFOIL["base_url"], "release": V0_42_0,
     "captured_at": 1796969800,  # 2026-12-11T06:16:40Z
     "files": ("attestation-1-4-20261211T061634Z.json", "details-1-4-20261211T061634Z.json",
               "registry-box-1-4-20261211.json")},
    {"node_id": 3, "model": "grok-4.7", "base_url": BASE_URL, "release": V0_43_1,
     "captured_at": 1797289134,  # 2026-12-14T22:58:54Z
     "files": ("attestation-1-3-20261214T225852Z.json", "details-1-3-20261214T225852Z.json",
               "registry-box-1-3-20261214.json")},
    {"node_id": 4, "model": "glm-5-3", "base_url": TINFOIL["base_url"], "release": V0_43_1,
     "captured_at": 1797289138,  # 2026-12-14T22:58:58Z
     "files": ("attestation-1-4-20261214T225852Z.json", "details-1-4-20261214T225852Z.json",
               "registry-box-1-4-20261214.json")},
]
# Node 1/4's gateway captures and how many model enclaves each lists.
GATEWAY_1_4 = [(RECAPTURES[5], 15), (RECAPTURES[7], 18)]
# Node 1/4's Tinfoil model pins. v0.38.0 matched them against the router map's
# GitHub `repo`; by 2026-12-03 the router verified model enclaves against a
# config-registry `project` instead, so those names no longer constrained it.
# v0.39.0 matches the project, and the node's measured config names projects.
TINFOIL_PINS = {
    "0.38.0+c71db35": {"tinfoilsh/confidential-deepseek-v4-1-flash", "tinfoilsh/confidential-glm5-3-nvfp4",
                       "tinfoilsh/confidential-gpt-oss-120b", "tinfoilsh/confidential-kimi-k3-1-pro"},
    "0.39.0+55bd67c": {"tinfoil-inference/deepseek-v4-1-flash", "tinfoil-inference/glm-5-3",
                       "tinfoil-inference/gpt-oss-120b", "tinfoil-inference/kimi-k3-1-pro"},
}
TINFOIL_PINS["0.42.0+4ccd961"] = TINFOIL_PINS["0.39.0+55bd67c"]
TINFOIL_PINS["0.43.1+13d3e9e"] = TINFOIL_PINS["0.39.0+55bd67c"]


def _capture(files=XAI_FILES):
    bundle = json.loads((FIX / files[0]).read_text())
    details = json.loads((FIX / files[1]).read_text())
    box = base64.b64decode(json.loads((FIX / files[2]).read_text())["value"])
    return bundle, details, box


def _appraise_tinfoil(monkeypatch, bundle=None, upstream=None):
    return _appraise(monkeypatch, bundle, files=TINFOIL["files"], node_id=TINFOIL["node_id"],
                     now=TINFOIL["captured_at"], base_url=TINFOIL["base_url"], model=TINFOIL["model"],
                     upstream=upstream)


def _transport(details, bundle, box, calls=None):
    """requests.get for the live path; box None answers the registry with 404,
    an int with that HTTP error status."""
    def get(url, params=None, timeout=None):
        if calls is not None:
            calls.append((url, params))
        if url.endswith("/v1/zs/details"):
            return Mock(status_code=200, json=lambda: details)
        if url.endswith("/v1/zs/attestation"):
            return Mock(status_code=200, json=lambda: bundle)
        if box is None:
            return Mock(status_code=404, raise_for_status=Mock(side_effect=AssertionError("404 raised")))
        if isinstance(box, int):
            error = zs.requests.HTTPError(f"{box} from algod")
            return Mock(status_code=box, raise_for_status=Mock(side_effect=error))
        return Mock(status_code=200, raise_for_status=lambda: None,
                    json=lambda: {"value": base64.b64encode(box).decode()})
    return get


def _appraise(monkeypatch, bundle=None, details=None, box=None, *, tcb="UpToDate",
              deployment=None, operator_id=1, node_id=3, challenge=None, now=CAPTURED_AT,
              base_url=BASE_URL, files=XAI_FILES, model="grok-4.7", upstream=None):
    cap_bundle, cap_details, cap_box = _capture(files)
    bundle = cap_bundle if bundle is None else bundle
    if isinstance(tcb, Exception):
        def appraisal(_quote):
            raise tcb
    else:
        def appraisal(_quote):
            return SimpleNamespace(status=tcb, advisory_ids=[] if tcb == "UpToDate" else ["INTEL-SA-01192"])
    monkeypatch.setattr(zs.dstack_tdx, "dcap_verify", appraisal)
    return zs.verify_bundle(
        bundle, cap_details if details is None else details, box=cap_box if box is None else box,
        deployment=zs.network_deployment("mainnet") if deployment is None else deployment,
        base_url=base_url, operator_id=operator_id, node_id=node_id,
        challenge=bytes.fromhex(cap_bundle["nonce"]) if challenge is None else challenge,
        now=now, model=model, upstream=upstream)


def _pin_zerosignal_065(monkeypatch):
    real = dstack_boot_registers._policy()
    entries = dict(real["entries"], **{ZEROSIGNAL_065_ROW["os_image_hash"]: ZEROSIGNAL_065_ROW})
    monkeypatch.setattr(dstack_boot_registers, "_policy",
                        lambda: {"revision": "test-only", "entries": entries})


def _with_quote_byte(bundle, offset, value):
    quote = bytearray(base64.b64decode(bundle["cpu_report"]))
    quote[offset] = value
    out = copy.deepcopy(bundle)
    out["cpu_report"] = base64.b64encode(bytes(quote)).decode()
    return out


# --- provider vectors -------------------------------------------------------

@pytest.mark.parametrize("case", VECTORS["attest"]["h_app"], ids=lambda c: c["name"])
def test_h_app_matches_provider_vectors(case):
    if case["error"]:
        with pytest.raises(zs.BindingError) as err:
            zs.h_app(case["entries"])
        assert err.value.code == case["error"]
    else:
        assert zs.h_app(case["entries"]).hex() == case["expected_hex"]


@pytest.mark.parametrize("case", VECTORS["attest"]["h_app_json"], ids=lambda c: c["name"])
def test_h_app_decodes_entries_like_the_provider(case):
    entries = json.loads(case["entries_json"])
    if case["error"]:
        with pytest.raises(zs.BindingError) as err:
            zs.h_app(entries)
        assert err.value.code == case["error"]
    else:
        assert zs.h_app(entries).hex() == case["expected_hex"]


@pytest.mark.parametrize("case", VECTORS["attest"]["h_posture"], ids=lambda c: c["name"])
def test_h_posture_matches_provider_vectors(case):
    posture = json.loads(case["posture_json"]) if case["posture_json"] else None
    assert zs.h_posture(posture).hex() == case["expected_hex"]


@pytest.mark.parametrize("case", VECTORS["attest"]["aux_binding"], ids=lambda c: c["name"])
def test_aux_binding_matches_provider_vectors(case):
    nonce = bytes.fromhex(case["nonce_hex"]) if case["nonce_hex"] else None
    got = zs.aux_binding(int(case["node_id"]), bytes.fromhex(case["h_app_hex"]),
                         bytes.fromhex(case["h_posture_hex"]), nonce)
    assert got.hex() == case["expected_hex"]


@pytest.mark.parametrize("case", VECTORS["attest"]["report_data"], ids=lambda c: c["name"])
def test_report_data_lower_half_matches_provider_vectors(case):
    got = zs.report_data_lower(case["node_pubkey"], int(case["operator_id"]))
    assert got.hex() == case["expected_hex"]


@pytest.mark.parametrize("case", VECTORS["attest"]["aux_verify"], ids=lambda c: c["name"])
def test_verify_aux_matches_provider_verdicts(case):
    entries = json.loads(case["entries_json"]) if case["entries_json"] else None
    posture = json.loads(case["posture_json"]) if case["posture_json"] else None
    challenge = bytes.fromhex(case["challenge_hex"]) if case["challenge_hex"] else None
    got = zs.verify_aux(bytes.fromhex(case["aux_hex"]), int(case["node_id"]), entries, posture,
                        case["echoed_nonce"], challenge)
    assert got == (case["error"], case["tag"])


@pytest.mark.parametrize("case", VECTORS["ephemeral"]["cases"], ids=lambda c: c["name"])
def test_ephemeral_verdict_matches_provider_vectors(case):
    deployment = base64.b64decode(case["deployment"]) if case.get("deployment") else None
    outcome, _ = zs.check_ephemeral(case["advertisement"], bytes.fromhex(case["signing_key"]),
                                    case["now"], case["operator_id"], case["node_id"], deployment)
    assert outcome == case["want"]["outcome"]


# --- retained live evidence --------------------------------------------------

def test_capture_deployment_and_registry_are_the_mainnet_ones():
    _, details, box = _capture()
    params = json.loads((FIX / "algod-params-mainnet-20261130.json").read_text())
    assert params["genesis-hash"] == zs.NETWORKS["mainnet"]["genesis_hash_b64"]
    assert base64.b64encode(zs.network_deployment("mainnet")).decode() == details["ephemeral_deployment"]
    assert zs.registry_match(box, zs.algorand_pubkey(details["signing_addr"]), BASE_URL) == {
        "signing_key_in_record": True, "base_url_in_record": True}


def test_retained_capture_binds_but_boot_policy_has_no_065_derivation(monkeypatch):
    report = _appraise(monkeypatch)
    card, details = report.scorecard, report.details
    for layer in ("tdx_verified", "tcb_current", "tee_debug_disabled", "event_log_replayed",
                  "compose_hash_committed", "report_data_binds_key", "nonce_bound"):
        assert getattr(card, layer) is True, layer
    assert details["ephemeral"]["outcome"] == "verified"
    assert details["os_image_hash"].startswith("4771a29e")
    # This repository derives no dstack-0.6.5 registers, so the row is refused
    # on policy, the way an unpinned ACI image is.
    assert card.tee_boot_config is False and card.tee_hardware_config is None
    assert details["verification_status"] == "rejected"
    assert "no pinned derivation" in details["verification_reason"]
    # What the route can never prove from this evidence stays false or unknown.
    assert card.backend_attested is False  # named_upstream: plaintext goes to api.x.ai
    # The adapter does not rebuild images, so it reports this layer as not
    # checked. This capture's image, f5de8598…, was built from source that was
    # never published (providers/zerosignal.md), which the adapter cannot see.
    assert card.code_measurement_reproducible is None
    assert card.runtime_config_fully_attested is False
    assert details["compose"]["user_config_ssh_key_path"] is True
    assert details["compose"]["public_logs"] is True
    assert details["posture"]["upstream_base_url"] == "https://api.x.ai/v1"
    assert details["model_in_attested_catalog"] is True
    assert report.valid is False


def test_tinfoil_capture_binds_an_attested_upstream_but_does_not_appraise_it(monkeypatch):
    bundle, details, box = _capture(TINFOIL["files"])
    assert zs.registry_match(box, zs.algorand_pubkey(details["signing_addr"]), TINFOIL["base_url"]) == {
        "signing_key_in_record": True, "base_url_in_record": True}
    report = _appraise_tinfoil(monkeypatch)
    card, out = report.scorecard, report.details
    for layer in ("tdx_verified", "tcb_current", "tee_debug_disabled", "event_log_replayed",
                  "compose_hash_committed", "report_data_binds_key", "nonce_bound"):
        assert getattr(card, layer) is True, layer
    assert out["posture"] == {"plaintext_terminates": "named_upstream",
                              "upstream_base_url": "https://inference.tinfoil.sh/v1",
                              "upstream_attested": True}
    # The node's claim is bound. Offline, without our own appraisal of the
    # router, the backend layer is unknown.
    assert card.backend_attested is None and out["upstream_appraisal"] is None
    assert out["upstream_appraisal_unbound"]["protocol"] == "tinfoil/v3"
    assert out["os_image_hash"].startswith("4771a29e")
    assert out["compose"]["key_provider_id"].endswith(
        "04e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee")
    assert out["model_in_attested_catalog"] is True
    assert out["verification_status"] == "rejected"
    assert "no pinned derivation" in out["verification_reason"]


@pytest.mark.parametrize("cap", RECAPTURES,
                         ids=lambda c: f"node-1-{c['node_id']}-{c['release']['version'].split('+')[0]}")
def test_recaptures_bind_and_measure_the_release_image(monkeypatch, cap):
    bundle, details, box = _capture(cap["files"])
    assert zs.registry_match(box, zs.algorand_pubkey(details["signing_addr"]), cap["base_url"]) == {
        "signing_key_in_record": True, "base_url_in_record": True}
    assert details["version"].startswith(cap["release"]["version"])
    report = _appraise(monkeypatch, files=cap["files"], node_id=cap["node_id"],
                       now=cap["captured_at"], base_url=cap["base_url"], model=cap["model"])
    card, out = report.scorecard, report.details
    for layer in ("tdx_verified", "tcb_current", "tee_debug_disabled", "event_log_replayed",
                  "compose_hash_committed", "report_data_binds_key", "nonce_bound"):
        assert getattr(card, layer) is True, layer
    # The compose hash is measured, so the image it names is the one that runs.
    compose = json.loads(bundle["app_compose"])["docker_compose_file"]
    assert set(re.findall(r"ghcr\.io/txnlab/zs-node@(sha256:[0-9a-f]{64})", compose)) == {cap["release"]["index"]}
    if cap["node_id"] == TINFOIL["node_id"]:
        pins = re.search(r"require_model_repos:\n((?:\s+- \S+\n)+)", compose).group(1).split()
        assert set(pins) - {"-"} == TINFOIL_PINS[cap["release"]["version"]]
    assert card.code_measurement_reproducible is None
    assert out["os_image_hash"].startswith("4771a29e")
    assert out["verification_status"] == "rejected"
    assert "no pinned derivation" in out["verification_reason"]


@pytest.mark.parametrize("cap,count", GATEWAY_1_4,
                         ids=lambda v: v["release"]["version"].split("+")[0] if isinstance(v, dict) else str(v))
def test_gateway_node_measures_its_protocol_and_lists_the_enclaves_it_seals_to(cap, count):
    # From v0.42.0 node 1/4 forwards through Tinfoil's gateway and appraises each
    # model enclave itself. The bundle's upstream_attestation block is unsigned, so
    # the protocol counts only because the measured compose names it.
    bundle, _, _ = _capture(cap["files"])
    compose = json.loads(bundle["app_compose"])["docker_compose_file"]
    assert re.search(r"upstream_attestation:\n\s+protocol: tinfoil-gateway/v1\n", compose)
    assert 'base_url: "https://inference-gateway.tinfoil.sh/v1"' in compose
    assert bundle["posture"]["upstream_base_url"] == "https://inference-gateway.tinfoil.sh/v1"
    block = bundle["upstream_attestation"]
    assert block["protocol"] == "tinfoil-gateway/v1"
    enclaves = block["enclaves"]
    assert len(enclaves) == count
    assert {e["model"] for e in enclaves} == {"deepseek-v4-1-flash", "glm-5-3", "gpt-oss-120b", "kimi-k3-1-pro"}
    # SPEC § 3e: the block's digest is over the sorted "<model> <host> <digest>\n" lines.
    lines = "".join(f"{e['model']} {e['host']} {e['keyset_digest']}\n"
                    for e in sorted(enclaves, key=lambda e: (e["model"], e["host"])))
    assert block["keyset_digest"] == "sha256:" + hashlib.sha256(lines.encode()).hexdigest()


@pytest.mark.parametrize("files", [TINFOIL["files"], GATEWAY_1_4[-1][0]["files"]], ids=["router", "gateway"])
def test_an_attested_upstream_is_recorded_never_appraised(monkeypatch, files):
    # Whatever upstream the node claims it appraised, nothing this repository
    # fetches on its own stands for the node's connection, so no adapter runs
    # and the backend layer stays unknown.
    from verifiers import tinfoil
    monkeypatch.setattr(tinfoil, "verify", lambda *a: pytest.fail("must not appraise"))
    bundle, _, _ = _capture(files)
    out = zs.appraise_upstream(bundle["posture"])
    assert out == {"host": urlparse(bundle["posture"]["upstream_base_url"]).hostname,
                   "status": "not_checked",
                   "reason": "the node's own appraisal of this upstream is not repeated here",
                   "backend_attested": None}
    assert _appraise_tinfoil(monkeypatch, upstream=out).scorecard.backend_attested is None


def test_backend_is_false_for_plain_forwarding_whatever_the_upstream_record_says(monkeypatch):
    xai_bundle, _, _ = _capture()
    assert zs.appraise_upstream(xai_bundle["posture"]) is None
    # Only a JSON true is a claim; a truthy stand-in is not.
    assert zs.appraise_upstream(dict(xai_bundle["posture"], upstream_attested=1)) is None
    assert _appraise(monkeypatch, upstream={"backend_attested": True}).scorecard.backend_attested is False


@pytest.mark.parametrize("cap", [TINFOIL, GATEWAY_1_4[-1][0]], ids=["router", "gateway"])
def test_live_verify_leaves_the_upstream_unappraised(monkeypatch, cap):
    from verifiers import tinfoil
    bundle, details, box = _capture(cap["files"])
    monkeypatch.setattr(zs.os, "urandom", lambda n: bytes.fromhex(bundle["nonce"])[:n])
    monkeypatch.setattr(zs.time, "time", lambda: cap["captured_at"])
    monkeypatch.setattr(zs.dstack_tdx, "dcap_verify",
                        lambda _q: SimpleNamespace(status="UpToDate", advisory_ids=[]))
    monkeypatch.setattr(tinfoil, "verify", lambda *a: pytest.fail("must not appraise"))
    monkeypatch.setattr(zs.requests, "get", _transport(details, bundle, box))
    report = zs.verify(None, cap["base_url"], cap["model"])
    assert report.scorecard.backend_attested is None
    assert report.details["upstream_appraisal"]["host"] == urlparse(bundle["posture"]["upstream_base_url"]).hostname
    assert report.details["upstream_appraisal"]["status"] == "not_checked"


def test_upstream_attested_claim_dropped_in_transit_is_refused(monkeypatch):
    bundle, _, _ = _capture(TINFOIL["files"])
    bundle = copy.deepcopy(bundle)
    bundle["posture"]["upstream_attested"] = False
    report = _appraise_tinfoil(monkeypatch, bundle)
    assert report.scorecard.nonce_bound is False
    assert report.details["aux"]["tag"] == "aux_binding_mismatch"


def test_upstream_rewritten_in_transit_is_refused(monkeypatch):
    bundle, _, _ = _capture(TINFOIL["files"])
    bundle = copy.deepcopy(bundle)
    bundle["posture"]["upstream_base_url"] = "https://api.x.ai/v1"
    report = _appraise_tinfoil(monkeypatch, bundle)
    assert report.scorecard.nonce_bound is False


def test_boot_check_passes_only_with_a_pinned_row(monkeypatch):
    _pin_zerosignal_065(monkeypatch)
    report = _appraise(monkeypatch)
    assert report.scorecard.tee_boot_config is True and report.scorecard.tee_hardware_config is True
    # Even then the route is incomplete, never verified.
    assert report.details["verification_status"] == "not_checked"
    assert report.valid is False


def test_live_verify_mocks_only_transport(monkeypatch):
    bundle, details, box = _capture()
    _pin_zerosignal_065(monkeypatch)
    monkeypatch.setattr(zs.os, "urandom", lambda n: bytes.fromhex(bundle["nonce"])[:n])
    monkeypatch.setattr(zs.time, "time", lambda: CAPTURED_AT)
    monkeypatch.setattr(zs.dstack_tdx, "dcap_verify",
                        lambda _q: SimpleNamespace(status="UpToDate", advisory_ids=[]))
    calls = []
    monkeypatch.setattr(zs.requests, "get", _transport(details, bundle, box, calls))
    report = zs.verify(None, BASE_URL + "/", "grok-4.6")
    assert report.details["verification_status"] == "not_checked"
    assert calls[1][1] == {"nonce": bundle["nonce"]}
    assert "box?name=b64:" in calls[2][0] and "/applications/3628061142/" in calls[2][0]


def test_live_verify_reports_unavailable_not_rejected(monkeypatch):
    _, details, _ = _capture()
    monkeypatch.setattr(zs.requests, "get", lambda url, params=None, timeout=None: Mock(
        status_code=503 if url.endswith("/attestation") else 200, json=lambda: details))
    report = zs.verify(None, BASE_URL, "")
    assert report.details["verification_status"] == "unavailable"


def test_live_verify_rejects_a_node_with_no_registry_record(monkeypatch):
    # A 404 for the box is an answer from the chain, not an outage.
    bundle, details, _ = _capture()
    _pin_zerosignal_065(monkeypatch)
    monkeypatch.setattr(zs.os, "urandom", lambda n: bytes.fromhex(bundle["nonce"])[:n])
    monkeypatch.setattr(zs.time, "time", lambda: CAPTURED_AT)
    monkeypatch.setattr(zs.dstack_tdx, "dcap_verify",
                        lambda _q: SimpleNamespace(status="UpToDate", advisory_ids=[]))
    monkeypatch.setattr(zs.requests, "get", _transport(details, bundle, None))
    report = zs.verify(None, BASE_URL, "grok-4.7")
    assert report.details["verification_status"] == "rejected"
    assert "no registry record for node 1/3" in report.details["verification_reason"]
    assert report.details["registry"] == {"signing_key_in_record": False, "base_url_in_record": False}


@pytest.mark.parametrize("status", [429, 500, 503])
def test_live_verify_reports_a_registry_outage_as_unavailable(monkeypatch, status):
    # Only a 404 is the chain saying there is no record; any other error is an outage.
    bundle, details, _ = _capture()
    monkeypatch.setattr(zs.os, "urandom", lambda n: bytes.fromhex(bundle["nonce"])[:n])
    monkeypatch.setattr(zs.requests, "get", _transport(details, bundle, status))
    with pytest.raises(zs.requests.HTTPError):
        zs.fetch_node_box("mainnet", 1, 3)
    assert zs.verify(None, BASE_URL, "grok-4.7").details["verification_status"] == "unavailable"


# --- negative controls: each binding altered on its own ------------------------

def test_recipient_swapped_in_details_is_refused(monkeypatch):
    _, details, _ = _capture()
    details = dict(details, ephemeral_age_pubkey=VECTORS["attest"]["report_data"][0]["node_pubkey"])
    report = _appraise(monkeypatch, details=details)
    assert report.details["ephemeral"]["outcome"] == "rejected"
    assert report.scorecard.report_data_binds_key is False


def test_recipient_swapped_in_bundle_is_refused(monkeypatch):
    bundle, _, _ = _capture()
    bundle["node_pubkey"] = VECTORS["attest"]["report_data"][0]["node_pubkey"]
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.details["ephemeral"]["outcome"] == "verified"
    assert report.scorecard.report_data_binds_key is False


def test_registry_naming_another_key_is_refused(monkeypatch):
    _, details, box = _capture()
    pub = zs.algorand_pubkey(details["signing_addr"])
    report = _appraise(monkeypatch, box=box.replace(pub, bytes(32)))
    assert report.details["registry"]["signing_key_in_record"] is False
    assert report.scorecard.report_data_binds_key is False
    assert report.details["verification_status"] == "rejected"


def test_registry_naming_another_url_is_refused(monkeypatch):
    report = _appraise(monkeypatch, base_url="https://e7bc5fd7c3956c26bb35c4a4045ae7729e0ee0fb-9090.dstack-pha1-prod5.phala")
    assert report.details["registry"]["base_url_in_record"] is False
    assert report.scorecard.report_data_binds_key is False


def test_other_deployment_is_refused(monkeypatch):
    report = _appraise(monkeypatch, deployment=zs.network_deployment("testnet"))
    assert report.details["ephemeral"]["outcome"] == "rejected"
    assert report.scorecard.report_data_binds_key is False


def test_other_operator_is_refused(monkeypatch):
    report = _appraise(monkeypatch, operator_id=2)
    assert report.scorecard.report_data_binds_key is False


def test_sibling_node_is_refused(monkeypatch):
    report = _appraise(monkeypatch, node_id=2)
    assert report.details["ephemeral"]["outcome"] == "rejected"
    assert report.scorecard.nonce_bound is False


def test_another_callers_nonce_is_refused(monkeypatch):
    report = _appraise(monkeypatch, challenge=bytes(range(1, 33)))
    assert report.scorecard.nonce_bound is False
    assert report.details["aux"]["error"] == "nonce_mismatch"


def test_posture_rewritten_in_transit_is_refused(monkeypatch):
    bundle, _, _ = _capture()
    bundle["posture"] = dict(bundle["posture"], upstream_base_url="https://api.x.ai.attacker.example/v1")
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.scorecard.nonce_bound is False
    assert report.details["aux"]["error"] == "aux_binding_mismatch"


def test_catalog_edited_in_transit_is_refused(monkeypatch):
    bundle, _, _ = _capture()
    bundle["app_models"] = bundle["app_models"][1:]
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.scorecard.nonce_bound is False


def test_compose_preimage_edit_is_refused(monkeypatch):
    bundle, _, _ = _capture()
    bundle["app_compose"] = bundle["app_compose"].replace('"public_logs":true', '"public_logs":false')
    assert bundle["app_compose"] != _capture()[0]["app_compose"]
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.scorecard.compose_hash_committed is False
    assert report.scorecard.event_log_replayed is True


def test_event_log_edit_is_refused(monkeypatch):
    bundle, _, _ = _capture()
    log = json.loads(bundle["event_log"])
    event = next(e for e in log if e.get("event") == "compose-hash")
    event["event_payload"] = "00" * 32
    event["digest"] = ""
    bundle["event_log"] = json.dumps(log)
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.scorecard.event_log_replayed is False
    assert report.scorecard.compose_hash_committed is False


def test_debug_td_is_refused(monkeypatch):
    bundle, _, _ = _capture()
    report = _appraise(monkeypatch, bundle=_with_quote_byte(bundle, TD_ATTRIBUTES_OFFSET, 0x01))
    assert report.scorecard.tee_debug_disabled is False
    assert report.details["verification_status"] == "rejected"
    # A bit elsewhere in the debug group is refused too.
    report = _appraise(monkeypatch, bundle=_with_quote_byte(bundle, TD_ATTRIBUTES_OFFSET, 0x80))
    assert report.scorecard.tee_debug_disabled is False


def test_expired_recipient_is_refused(monkeypatch):
    _, details, _ = _capture()
    report = _appraise(monkeypatch, now=details["ephemeral_expiry"] + zs.EPHEMERAL_SKEW_S + 1)
    assert report.details["ephemeral"]["outcome"] == "expired"
    assert report.scorecard.report_data_binds_key is False


def test_out_of_date_tcb_is_not_current(monkeypatch):
    report = _appraise(monkeypatch, tcb="OutOfDate")
    assert report.scorecard.tdx_verified is True and report.scorecard.tcb_current is False
    assert report.details["advisory_ids"] == ["INTEL-SA-01192"]


@pytest.mark.parametrize("tcb", ["OutOfDate", "Revoked", "ConfigurationNeeded"])
def test_tcb_that_is_not_current_is_rejected_even_with_pinned_boot_registers(monkeypatch, tcb):
    # With the boot row pinned the same capture is not_checked
    # (test_boot_check_passes_only_with_a_pinned_row), so the TCB is the only
    # thing refusing it.
    _pin_zerosignal_065(monkeypatch)
    report = _appraise(monkeypatch, tcb=tcb)
    assert report.scorecard.tee_boot_config is True and report.scorecard.tcb_current is False
    assert report.details["verification_status"] == "rejected"
    assert f"TCB status {tcb} is not current" in report.details["verification_reason"]


def test_model_outside_the_attested_catalog_is_rejected(monkeypatch):
    _pin_zerosignal_065(monkeypatch)
    report = _appraise(monkeypatch, model="kimi-k3-1-pro")
    assert report.details["model_in_attested_catalog"] is False
    assert report.details["verification_status"] == "rejected"
    assert "model kimi-k3-1-pro is not in the node's attested catalog" in report.details["verification_reason"]
    # No model named is a node-level check, not a refusal.
    assert _appraise(monkeypatch, model="").details["verification_status"] == "not_checked"


@pytest.mark.parametrize("app_models", [[{"model_id": 1}, {"model_id": "a"}], [{"model_id": None}], "grok-4.7", [7], 5, True])
def test_malformed_catalog_is_rejected_not_raised(monkeypatch, app_models):
    bundle, _, _ = _capture()
    bundle["app_models"] = app_models
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.details["verification_status"] == "rejected"
    assert report.details["model_in_attested_catalog"] is False


@pytest.mark.parametrize("event_log", [5, ["not", "a string"]])
def test_malformed_event_log_is_rejected_not_raised(monkeypatch, event_log):
    bundle, _, _ = _capture()
    bundle["event_log"] = event_log
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.details["verification_status"] == "rejected"
    assert report.scorecard.event_log_replayed is False


@pytest.mark.parametrize("which", ["details", "attestation"])
def test_live_verify_reports_a_non_object_body_as_unavailable(monkeypatch, which):
    bundle, details, box = _capture()
    if which == "details":
        details = [details]
    else:
        bundle = [bundle]
    monkeypatch.setattr(zs.requests, "get", _transport(details, bundle, box))
    assert zs.verify(None, BASE_URL, "grok-4.7").details["verification_status"] == "unavailable"


def _attestation_files():
    return sorted(FIX.glob("attestation-*.json"))


@pytest.mark.parametrize("path", _attestation_files(), ids=lambda p: p.stem)
def test_retained_quote_verifies_against_its_bundled_collateral(path):
    # The appraisal tests mock the PCS fetch. Here each retained quote is checked
    # offline against the collateral the node bundled, at the bundle's own
    # generated_at (within seconds of the capture).
    import dcap_qvl
    bundle = json.loads(path.read_text())
    at = int(datetime.datetime.fromisoformat(bundle["generated_at"][:19])
             .replace(tzinfo=datetime.timezone.utc).timestamp())
    collateral = dcap_qvl.QuoteCollateralV3.from_json(json.dumps(bundle["collateral"]))
    quote = base64.b64decode(bundle["cpu_report"])
    report = dcap_qvl.verify(quote, collateral, at)
    assert report.status == "UpToDate"
    tampered = bytearray(quote)
    tampered[TD_ATTRIBUTES_OFFSET + 400] ^= 1  # inside the TD report body, under the QE signature
    with pytest.raises(ValueError, match="signature is invalid"):
        dcap_qvl.verify(bytes(tampered), collateral, at)


def test_every_retained_capture_is_checked_against_its_collateral():
    assert len(_attestation_files()) == 10


def test_failed_appraisal_is_not_verified(monkeypatch):
    report = _appraise(monkeypatch, tcb=RuntimeError("collateral"))
    assert report.scorecard.tdx_verified is False and report.scorecard.tcb_current is None
    assert report.details["verification_status"] == "rejected"


def test_unparseable_quote_is_rejected_not_raised(monkeypatch):
    bundle, _, _ = _capture()
    bundle["cpu_report"] = base64.b64encode(b"\x04\x00" * 8).decode()
    report = _appraise(monkeypatch, bundle=bundle)
    assert report.details["verification_status"] == "rejected"
    assert report.scorecard.tdx_verified is False


def test_address_checksum_is_enforced():
    _, details, _ = _capture()
    address = details["signing_addr"]
    flipped = address[:-1] + ("A" if address[-1] != "A" else "B")
    with pytest.raises(ValueError):
        zs.algorand_pubkey(flipped)
