"""Per-machine Phala archive, replaying four sessions captured from tee.redpill.ai on 2026-11-29:
kimi-k3 (init_script), glm-5-3 (DSTACK_AUTHORIZED_KEYS) and two endpoints of one use1-3b instance."""
import base64
import gzip
import json
from pathlib import Path

from probes import blobstore
from probes import phala_machines as pm
from probes.machine_facts import SOCKETS

FIX = Path(__file__).resolve().parent / "fixtures" / "phala-sessions"
LIST = json.loads(gzip.decompress((FIX / "list.json.gz").read_bytes()))
SHARED = "2dc77c092bae6f6d5752bae87172ccd3a1cf0a3b"  # qwen-2-5-7b and kev-4b on one instance


class Resp:
    def __init__(self, status, body):
        self.status_code, self.text = status, json.dumps(body)

    def json(self):
        return json.loads(self.text)

    def raise_for_status(self):
        assert self.status_code == 200


def _session(sid):
    return json.loads(gzip.decompress((FIX / f"{sid}.json.gz").read_bytes()))


def _setup(monkeypatch, tmp_path, sessions):
    monkeypatch.setattr(pm, "OUT", tmp_path / "phala-machines")
    monkeypatch.setattr(blobstore, "BLOBS", tmp_path / "blobs")

    def get(url, timeout):
        if url == f"{pm.GATEWAY}/v1/aci/sessions":
            return Resp(200, LIST)
        sid = url.rsplit("/", 1)[1]
        return Resp(*sessions(sid)) if callable(sessions) else Resp(200, _session(sid))
    monkeypatch.setattr(pm.requests, "get", get)


def test_every_session_is_archived_verified_and_described(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path, None)
    assert pm.main([]) == 0
    run = json.loads(next((tmp_path / "phala-machines" / "runs").glob("*.json")).read_text())
    assert run["not_phala_direct"] == {"private-ai-verifier/chutes/v1": 1}
    assert len(run["sessions"]) == 4 and all(r["status"] == "ok" for r in run["sessions"])
    for r in run["sessions"]:
        assert all(v is True for v in r["checks"].values())
        raw = blobstore.encode(blobstore.load(r["evidence_ref"]))
        assert "sha256:" + pm.sha256(raw) == r["listed_digest"]
    index = json.loads((tmp_path / "phala-machines" / "index.json").read_text())
    assert len(index["machines"]) == 3
    shared = next(m for m in index["machines"].values() if m["app_id"] == SHARED)
    assert shared["endpoints"] == ["https://kev-4b.use1-3b.phala.com", "https://qwen-2-5-7b.use1-3b.phala.com"]

    def facts(app_id):
        (path,) = (tmp_path / "phala-machines" / app_id / "facts").glob("*.json")
        return json.loads(path.read_text())
    glm = facts("ef5c60fb31451e8332b25e66fb874c6b534457a1")["app_compose"]
    assert glm["dstack_envs"] == ["DSTACK_AUTHORIZED_KEYS"] and not glm["images_without_digest"]
    assert "phala-inference-guard-glm53" in glm["socket_access"]
    kimi = facts("6577220cdb169b424fd2af1d67791ff25677d76a")["app_compose"]
    assert "init_script" in kimi["script_sha256"]
    assert kimi["socket_access"]["engine-watch"] == ["/run/docker.sock"]
    assert kimi["socket_access"]["node-exporter"] == list(SOCKETS)  # mounts /


def test_an_unchanged_second_day_adds_no_blobs(monkeypatch, tmp_path):
    _setup(monkeypatch, tmp_path, None)
    pm.main([])
    blobs = sorted((tmp_path / "blobs").rglob("*.gz"))
    pm.main([])
    assert sorted((tmp_path / "blobs").rglob("*.gz")) == blobs
    days = (tmp_path / "phala-machines" / SHARED / "days.jsonl").read_text().splitlines()
    assert len(days) == 2 and len(list((tmp_path / "phala-machines" / SHARED / "facts").glob("*"))) == 1


def test_a_tampered_byte_fails_the_digest_and_compose_checks(monkeypatch, tmp_path):
    sid = LIST["sessions"][0]["session_id"]

    def sessions(s):
        body = _session(s)
        if s == sid:
            raw = base64.b64decode(body["evidence"]["data"].split(",", 1)[1])
            raw = raw.replace(b'docker_compose_file\\":\\"', b'docker_compose_file\\":\\"#')
            body["evidence"]["data"] = pm.DATA_PREFIX + base64.b64encode(raw).decode()
        return 200, body
    _setup(monkeypatch, tmp_path, sessions)
    assert pm.main([]) == 1
    run = json.loads(next((tmp_path / "phala-machines" / "runs").glob("*.json")).read_text())
    bad = next(r for r in run["sessions"] if r["session_id"] == sid)
    assert bad["status"] == "check_failed" and run["failed"] == [sid]
    assert bad["checks"]["digest_matches_list"] is False
    assert bad["checks"]["app_compose_hashes_to_compose_hash"] is False
    assert bad["checks"]["event_log_replays_to_quote"] is True


def test_an_unfetchable_session_is_recorded_and_fails_the_run(monkeypatch, tmp_path):
    sid = LIST["sessions"][1]["session_id"]
    _setup(monkeypatch, tmp_path, lambda s: (401, {"error": "unauthorized"}) if s == sid else (200, _session(s)))
    assert pm.main([]) == 1
    run = json.loads(next((tmp_path / "phala-machines" / "runs").glob("*.json")).read_text())
    bad = next(r for r in run["sessions"] if r["session_id"] == sid)
    assert bad["status"] == "fetch_failed" and bad["http_status"] == 401
    assert sum(r["status"] == "ok" for r in run["sessions"]) == 3


def test_unreadable_evidence_is_recorded_and_the_rest_archived(monkeypatch, tmp_path):
    sid = LIST["sessions"][2]["session_id"]
    _setup(monkeypatch, tmp_path, lambda s: (200, {**_session(s), "evidence": {"data": "nope"}}) if s == sid
           else (200, _session(s)))
    assert pm.main([]) == 1
    run = json.loads(next((tmp_path / "phala-machines" / "runs").glob("*.json")).read_text())
    bad = next(r for r in run["sessions"] if r["session_id"] == sid)
    assert bad["status"] == "error" and "base64 JSON data URL" in bad["error"]
    assert sum(r["status"] == "ok" for r in run["sessions"]) == 3
