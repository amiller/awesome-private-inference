"""Placing logged NEAR certificate keys against attested machines.

Keys are real values from 2026-11-28 (gpu13's served key, gpu13's 7 Nov
certificate, gpu02's September key). Each negative control changes one input.
"""
import base64
import copy
import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from verifiers import near_ct

GPU13 = "ab3148d8a8a16146922a31375a299fd4b91167bc74ca4f53d98cad017653258d"
GPU13_NOV7 = "3f978335869740aa" + "0" * 48
GPU02_SEP = "4066aed3031802c9de0197e0e849a18133e445f2bb085b036c2a18ab47796408"


def _iss(k, nb, host):
    return {"id": nb, "not_before": nb, "not_after": "2027-01-01T00:00:00Z", "spki_sha256": k,
            "dns_names": ["*.completions.near.ai", "completions.near.ai", host]}


ISSUANCES = [_iss(GPU02_SEP, "2026-09-09T01:17:00Z", "gpu02.hosts.near.ai"),
             _iss(GPU13, "2026-10-21T01:46:47Z", "gpu13.hosts.near.ai"),
             _iss(GPU13_NOV7, "2026-11-07T20:37:00Z", "gpu13.hosts.near.ai")]
OBS = [{"domain": "qwen3-6-35b.completions.near.ai", "presented_spki_sha256": GPU13, "attested_spki_sha256": GPU13,
        "model_name": "Qwen/Qwen3.6-35B-A3B-FP8", "instance_id": "a8a25faab3ef437d2da809382e05e59e3c55a0f5"}]
SEEN = {GPU02_SEP: {"first_seen": "2026-09-20T00:00:00+00:00", "instance_ids": ["fccd496aold"], "models": []}}


def _status(result):
    return {k["spki_sha256"]: k["status"] for k in result["keys"]}


def test_baseline_places_each_key():
    r = near_ct.appraise(ISSUANCES, OBS, SEEN)
    assert _status(r) == {GPU02_SEP: "attested_earlier", GPU13: "attested_today", GPU13_NOV7: "unplaced"}
    assert r["counts"] == {"attested_today": 1, "attested_earlier": 1, "unplaced": 1}
    assert r["mismatches"] == [] and r["attested_not_in_ct"] == []
    assert r["keys"][1]["hosts"] == ["gpu13.hosts.near.ai"]


def test_presented_key_differs_from_attested_key():
    obs = copy.deepcopy(OBS)
    obs[0]["attested_spki_sha256"] = GPU13_NOV7
    r = near_ct.appraise(ISSUANCES, obs, SEEN)
    assert len(r["mismatches"]) == 1
    assert _status(r)[GPU13] == "unplaced" and _status(r)[GPU13_NOV7] == "unplaced"


def test_no_observation_leaves_key_unplaced():
    assert _status(near_ct.appraise(ISSUANCES, [], SEEN))[GPU13] == "unplaced"


def test_empty_archive_unplaces_earlier_key():
    assert _status(near_ct.appraise(ISSUANCES, OBS, {}))[GPU02_SEP] == "unplaced"


def test_attested_key_missing_from_ct_is_reported():
    r = near_ct.appraise([i for i in ISSUANCES if i["spki_sha256"] != GPU13], OBS, SEEN)
    assert r["attested_not_in_ct"] == [GPU13]


def test_archive_records_only_matching_connections():
    obs = copy.deepcopy(OBS) + [dict(OBS[0], presented_spki_sha256=GPU13_NOV7, attested_spki_sha256=GPU02_SEP)]
    seen = near_ct.update_seen({}, obs, "2026-11-28T00:00:00+00:00")
    assert set(seen) == {GPU13} and seen[GPU13]["models"] == ["Qwen/Qwen3.6-35B-A3B-FP8"]


def test_spki_hash_matches_certspotter_pubkey_der():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    pubkey_der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert near_ct.spki_sha256_der(cert.public_bytes(serialization.Encoding.DER)) == \
        hashlib.sha256(base64.b64decode(base64.b64encode(pubkey_der))).hexdigest()
