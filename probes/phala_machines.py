"""Daily per-machine archive of Phala's model machines behind the redpill ACI gateway.

For each phala-direct session in GET /v1/aci/sessions, fetch the unauthenticated
GET /v1/aci/sessions/{session_id}, archive its dstack evidence in the blob store, and
check it: SHA256(evidence) equals the list's digest, SHA256(app_compose) equals the
compose hash, and the event log replays to the quote with app-id and compose-hash
events naming the same app and compose. No DCAP or on-chain check is run here.

A non-200 is recorded as that session's fact for the day and fails the run, as do a
failed check and an error reading the evidence; nothing is retried.

    python -m probes.phala_machines
"""
from __future__ import annotations

import base64
import collections
import hashlib
import json
import sys
from pathlib import Path

import requests

from probes import blobstore
from probes.machine_facts import app_compose_facts
from probes.observations import _replace, _write_new, new_run_id, utc_now
from verifiers import dstack_tdx

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "phala-machines"
GATEWAY = "https://tee.redpill.ai"
VERIFIER = "private-ai-verifier/phala-direct/v1"
DATA_PREFIX = "data:application/json;base64,"


def sha256(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def evidence_bytes(session: dict) -> bytes:
    data = session["evidence"]["data"]
    if not data.startswith(DATA_PREFIX):
        raise ValueError(f"evidence is not a base64 JSON data URL: {data[:40]!r}")
    return base64.b64decode(data[len(DATA_PREFIX):], validate=True)


def archive(raw: bytes) -> str:
    """Store the evidence as a Merkle tree and prove it reassembles to the same bytes."""
    ref = blobstore.store(json.loads(raw))
    if blobstore.encode(blobstore.load(ref)) != raw:
        raise ValueError(f"evidence {sha256(raw)} does not reassemble from blob {ref}")
    return ref


def check(raw: bytes, listed: dict, session: dict) -> tuple[dict, dict]:
    ev = json.loads(raw)
    info, tcb = ev["info"], ev["info"]["tcb_info"]
    digest = "sha256:" + sha256(raw)
    identity = {k: info[k] for k in ("app_id", "instance_id", "app_name", "compose_hash", "os_image_hash",
                                     "device_id")}
    checks = {"digest_matches_list": digest == listed["evidence"]["digest"],
              "digest_matches_session": digest == session["evidence"]["digest"],
              "app_compose_hashes_to_compose_hash":
                  sha256(tcb["app_compose"]) == info["compose_hash"] == tcb["compose_hash"]}
    try:
        m = dstack_tdx.attestation_measurements(ev["quote"], tcb["event_log"])
    except dstack_tdx.EventLogError as exc:  # recorded as a failed check and fails the run
        return identity, {**checks, "event_log_replays_to_quote": False, "event_log_error": str(exc)}
    return identity, {**checks, "event_log_replays_to_quote": True,
                      "event_log_app_id_matches": m["log_app_id"] == info["app_id"],
                      "event_log_compose_hash_matches": m["log_compose_hash"] == tcb["compose_hash"]}


def facts(raw: bytes) -> dict:
    info = json.loads(raw)["info"]
    return {"app_compose": app_compose_facts(info["tcb_info"]["app_compose"]),
            "os_image_hash": info["os_image_hash"], "vm_config": json.loads(info["vm_config"])}


def capture(listed: dict) -> dict:
    rec = {k: listed[k] for k in ("session_id", "endpoint", "upstream_name", "established_at", "expires_at")}
    rec["listed_digest"] = listed["evidence"]["digest"]
    try:
        r = requests.get(f"{GATEWAY}/v1/aci/sessions/{listed['session_id']}", timeout=60)
    except requests.RequestException as exc:
        return {**rec, "status": "fetch_failed", "error": f"{type(exc).__name__}: {exc}"}
    rec["http_status"] = r.status_code
    if r.status_code != 200:
        return {**rec, "status": "fetch_failed", "error": r.text[:300]}
    try:
        session = r.json()
        raw = evidence_bytes(session)
        rec["evidence_ref"] = archive(raw)
        rec["session_ref"] = blobstore.store({**session, "evidence": {
            k: v for k, v in session["evidence"].items() if k != "data"}})
        rec["identity"], rec["checks"] = check(raw, listed, session)
        f = facts(raw)
    except Exception as exc:  # recorded and fails the run; the other sessions are still archived
        return {**rec, "status": "error", "error": f"{type(exc).__name__}: {exc}"}
    rec["facts_sha256"] = sha256(blobstore.encode(f))
    path = OUT / rec["identity"]["app_id"] / "facts" / f"{rec['facts_sha256']}.json"
    if not path.exists():
        _write_new(path, f)
    ok = all(v is True for k, v in rec["checks"].items() if k != "event_log_error")
    return {**rec, "status": "ok" if ok else "check_failed"}


def collect() -> dict:
    run_id, started = new_run_id(), utc_now()
    listing = requests.get(f"{GATEWAY}/v1/aci/sessions", timeout=60)
    listing.raise_for_status()
    sessions = listing.json()["sessions"]
    record = {"run_id": run_id, "started_at": started, "source": f"{GATEWAY}/v1/aci/sessions",
              "list_ref": blobstore.store(sessions),
              "not_phala_direct": dict(collections.Counter(s["verifier_id"] for s in sessions
                                                           if s["verifier_id"] != VERIFIER)),
              "sessions": [capture(s) for s in sessions if s["verifier_id"] == VERIFIER]}
    for (app_id, iid), recs in group(record["sessions"]).items():
        line = {"run_id": run_id, "captured_at": started, "instance_id": iid,
                "endpoints": sorted({r["endpoint"] for r in recs}),
                "sessions": [r["session_id"] for r in recs], "status": sorted({r["status"] for r in recs}),
                "facts_sha256": sorted({r["facts_sha256"] for r in recs})}
        (OUT / app_id).mkdir(parents=True, exist_ok=True)
        with (OUT / app_id / "days.jsonl").open("a") as fh:
            fh.write(json.dumps(line, sort_keys=True) + "\n")
    record["failed"] = [r["session_id"] for r in record["sessions"] if r["status"] != "ok"]
    record.update(finished_at=utc_now(), status="failed" if record["failed"] else "ok")
    _write_new(OUT / "runs" / f"{run_id}.json", record)
    derive()
    return record


def group(recs: list[dict]) -> dict:
    out: dict = {}
    for r in recs:
        if "facts_sha256" in r:
            out.setdefault((r["identity"]["app_id"], r["identity"]["instance_id"]), []).append(r)
    return out


def derive() -> None:
    """index.json: per machine, when it was seen and its facts history; the last run's status."""
    machines = {}
    for days in sorted(OUT.glob("*/days.jsonl")):
        for line in map(json.loads, days.read_text().splitlines()):
            m = machines.setdefault(f"{days.parent.name}/{line['instance_id']}", {
                "app_id": days.parent.name, "instance_id": line["instance_id"], "first_seen": line["captured_at"],
                "captures": 0, "endpoints": [], "facts_history": []})
            m.update(last_seen=line["captured_at"], last_status=line["status"],
                     endpoints=sorted(set(m["endpoints"]) | set(line["endpoints"])))
            m["captures"] += 1
            if not m["facts_history"] or m["facts_history"][-1]["facts_sha256"] != line["facts_sha256"]:
                m["facts_history"].append({"from": line["captured_at"], "facts_sha256": line["facts_sha256"]})
    runs = sorted((json.loads(p.read_text()) for p in (OUT / "runs").glob("*.json")), key=lambda r: r["started_at"])
    _replace(OUT / "index.json", {"machines": machines, "last_run": runs and {
        k: runs[-1][k] for k in ("run_id", "started_at", "finished_at", "status", "failed")}})


def main(argv=None) -> int:
    r = collect()
    print(json.dumps({k: r[k] for k in ("run_id", "status", "failed")} |
                     {"sessions": len(r["sessions"]), "machines": len(group(r["sessions"]))}))
    return 1 if r["status"] != "ok" else 0


if __name__ == "__main__":
    sys.exit(main())
