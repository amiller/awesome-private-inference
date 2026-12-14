"""Per-machine NEAR archive (tasks/near-machine-archive-plan.md §6, tests 2-4).

Replays the 11-20 GLM capture (cc796618 listed twice, compose-manager logs on every
entry). Transport and appraisal are stubbed; quotes and logs are the captured bytes.
"""
import copy
import hashlib
import json
from types import SimpleNamespace
from datetime import datetime, timezone
from pathlib import Path

from probes import blobstore
from probes import near_machines as nm
from verifiers import near_ai
from verifiers.common import AttestationReport

CAPTURE = (Path(__file__).resolve().parents[1] / "data" / "observations" / "evidence" / "sha256" /
           "2ca9798d1dc54122816c2cd56ded9fae81b7d4fd7e6037527b213efd70b09c82.json")

def _capture():
    return json.loads(CAPTURE.read_text())


def _setup(monkeypatch, tmp_path, fetch, nonce=None):
    monkeypatch.setattr(nm, "OUT", tmp_path / "near-machines")
    monkeypatch.setattr(nm, "EVIDENCE", tmp_path / "evidence")
    monkeypatch.setattr(nm, "ROOT", tmp_path)
    monkeypatch.setattr(nm, "DIRECT_STAGE", False)
    monkeypatch.setattr(blobstore, "BLOBS", tmp_path / "data" / "blobs")
    monkeypatch.setattr(nm.requests, "get", lambda url, timeout: SimpleNamespace(status_code=404, content=b""))
    models = ["z-ai/glm-5.3-flash", "Qwen/Qwen3.8-27B"]
    monkeypatch.setattr(nm, "get_json", lambda url, **p: {"total": 2, "models": [
        {"modelId": m, "metadata": {"attestationSupported": True, "ownedBy": "nearai"}} for m in models]})
    monkeypatch.setattr(near_ai, "fetch_report", fetch)
    monkeypatch.setattr(near_ai, "appraise_report", lambda report, model, nonce, *a: AttestationReport(
        provider="near-ai", model=model, valid=False, verified_at="", attestation_type="tdx+gpu",
        details={"verification_status": "rejected"}))
    if nonce:
        monkeypatch.setattr(nm.secrets, "token_hex", lambda n: nonce)


def _actions(tmp_path, iid):
    return [json.loads(line) for line in
            (tmp_path / "near-machines" / iid / "actions.jsonl").read_text().splitlines()]


def test_one_failed_model_fails_the_run_and_keeps_the_others(monkeypatch, tmp_path):
    """#18: `|| true` and exception-to-row turned a 503 into a green run."""
    def fetch(key, base, model, nonce):
        if model == "Qwen/Qwen3.8-27B":
            raise near_ai.FetchError("HTTP 503: upstream unavailable")
        return _capture()
    _setup(monkeypatch, tmp_path, fetch)
    assert nm.main([]) == 1
    run = json.loads(next((tmp_path / "near-machines" / "runs").glob("*.json")).read_text())
    assert run["status"] == "failed" and run["failed"] == ["Qwen/Qwen3.8-27B"]
    assert run["models"]["Qwen/Qwen3.8-27B"]["status"] == "fetch_failed"
    caps = list((tmp_path / "near-machines").glob("*/captures/*.json"))
    assert len(caps) == 3  # cc796618, 19aea169, a8a25faa from the GLM report
    index = json.loads((tmp_path / "near-machines" / "index.json").read_text())
    assert index["last_live_run"]["status"] == "failed"


def test_replayed_log_is_archived_unbound(monkeypatch, tmp_path):
    """A compose-manager log whose report_data binds someone else's nonce is kept, never as fresh."""
    capture = _capture()
    _setup(monkeypatch, tmp_path, lambda *a: copy.deepcopy(capture), nonce="ab" * 32)
    nm.main([])
    iid = capture["model_attestations"][0]["info"]["instance_id"]
    actions = _actions(tmp_path, iid)
    assert actions and not any(a["bound"] for a in actions)
    cap = json.loads(next((tmp_path / "near-machines" / iid / "captures").glob("*.json")).read_text())
    cm = cap["entries"][0]["compose_manager"]
    assert cm["recomputed_ok"] and cm["same_cvm_as_model"] and not cm["report_data_binds_nonce"]
    assert nm.facts(cap).get("running") is None  # unbound logs do not report running deployments

    # control: the nonce the log was bound to makes the same bytes fresh
    _setup(monkeypatch, tmp_path, lambda *a: copy.deepcopy(capture), nonce=capture["nonce"])
    nm.main([])
    assert any(a["bound"] for a in _actions(tmp_path, iid))


def test_pruned_log_keeps_every_archived_action(monkeypatch, tmp_path):
    """compose-manager prunes after 7 days; the archive must not."""
    monkeypatch.setattr(nm, "OUT", tmp_path)
    long_log = [{"timestamp": f"2026-11-{d:02d}T00:00:00+00:00", "action": "compose_up", "file": "f.yaml",
                 "commit": "c", "tag": "v1", "file_sha256": "aa", "services": ["s"]} for d in range(1, 11)]
    twin = {**long_log[-1], "file_sha256": "bb"}  # differs only in file bytes
    now = datetime(2026, 11, 12, tzinfo=timezone.utc)
    nm.update_actions("m", [(long_log + [twin], True)], "t1", "cap1", now)
    findings = nm.update_actions("m", [(long_log[-3:], True)], "t2", "cap2", now)
    archived = [json.loads(line) for line in (tmp_path / "m" / "actions.jsonl").read_text().splitlines()]
    assert len(archived) == 11
    assert {a["action"]["file_sha256"] for a in archived
            if a["action"]["timestamp"].startswith("2026-11-10")} == {"aa", "bb"}
    # 11-06, 11-07 and the twin are within 6 days of `now` but absent from the pruned log
    assert findings == [{"kind": "actions_missing_within_retention", "instance_id": "m",
                         "sha256": sorted(nm.digest(a) for a in (long_log[5], long_log[6], twin))}]


def test_live_capture_records_machine_facts(monkeypatch, tmp_path):
    """The measured compose-manager compose and each bound running deployment become per-machine facts."""
    capture = _capture()
    _setup(monkeypatch, tmp_path, lambda *a: copy.deepcopy(capture), nonce=capture["nonce"])
    nm.main([])
    iid = capture["model_attestations"][0]["info"]["instance_id"]
    cap = json.loads(next((tmp_path / "near-machines" / iid / "captures").glob("*.json")).read_text())
    facts = json.loads((tmp_path / "near-machines" / iid / "facts" / f"{cap['machine_facts']['sha256']}.json")
                       .read_text())
    assert "/run/docker.sock" in facts["app_compose"]["socket_access"]["compose-manager"]
    assert facts["deployments"] and all(d["http_status"] == 404 for d in facts["deployments"])
    assert "machine_facts_sha256" in nm.facts(cap)

    compose = "services:\n  engine:\n    image: vllm@sha256:" + "ab" * 32 + \
              "\n    volumes: ['/var/run:/var/run']\n  other:\n    build: .\n"
    monkeypatch.setattr(nm.requests, "get", lambda url, timeout: SimpleNamespace(
        status_code=200, content=compose.encode()))
    run = nm.Run("live", "t", "r")
    d = {"file": "f.yaml", "commit": "c", "tag": "v", "services": ["engine"],
         "file_sha256": hashlib.sha256(compose.encode()).hexdigest()}
    out = run.deployment(d)
    assert out["public_sha256_matches"] and out["images"] == {"engine": "vllm@sha256:" + "ab" * 32}
    assert out["socket_access"] == {"engine": ["/run/docker.sock", "/run/dstack.sock", "/run/tappd.sock"]}
    run.files.clear()
    assert "images" not in run.deployment({**d, "file_sha256": "00" * 32})


def test_a_failed_compose_file_fetch_keeps_captures_and_actions(monkeypatch, tmp_path):
    """Facts come after the archive: a GitHub 500 must not cost the day's deployment log."""
    capture = _capture()
    _setup(monkeypatch, tmp_path, lambda *a: copy.deepcopy(capture), nonce=capture["nonce"])

    def fail(url, timeout):
        return SimpleNamespace(status_code=500, raise_for_status=lambda: (_ for _ in ()).throw(
            nm.requests.HTTPError("500 Server Error")))
    monkeypatch.setattr(nm.requests, "get", fail)
    assert nm.main([]) == 1
    iid = capture["model_attestations"][0]["info"]["instance_id"]
    assert any(a["bound"] for a in _actions(tmp_path, iid))
    run = json.loads(next((tmp_path / "near-machines" / "runs").glob("*.json")).read_text())
    assert f"machine_facts:{iid}" in run["failed"] and "500" in run["machine_facts"][iid]["error"]


def test_direct_domain_without_backends_is_recorded_and_others_still_count(monkeypatch, tmp_path):
    """NEAR listed glm-5-3-flash-long with 'no backends registered' from 1 Dec; that 404 aborted every domain."""
    _setup(monkeypatch, tmp_path, lambda *a: _capture())
    monkeypatch.setattr(nm, "DIRECT_STAGE", True)
    listing = nm.get_json("models")
    monkeypatch.setattr(nm, "get_json", lambda url, **p: {"endpoints": [{"domain": d} for d in ("a", "empty", "broken")]}
                        if url.endswith("/endpoints") else listing)
    answers = {"a": (200, {"domain": "a", "total": 0}),
               "empty": (404, {"domain": "empty", "error": "no backends registered for domain"}),
               "broken": (500, {"error": "boom"})}
    def get(url, timeout, params=None):
        code, body = answers[params["domain"]] if params else (404, {})
        return SimpleNamespace(status_code=code, content=json.dumps(body).encode(), json=lambda: body,
                               raise_for_status=lambda: None if code < 400 else (_ for _ in ()).throw(
                                   nm.requests.HTTPError(str(code))))
    monkeypatch.setattr(nm.requests, "get", get)
    assert nm.main([]) == 1
    run = json.loads(next((tmp_path / "near-machines" / "runs").glob("*.json")).read_text())
    assert run["direct"]["empty#count"]["status"] == "no_backends"
    assert run["failed"] == ["broken#count"]
