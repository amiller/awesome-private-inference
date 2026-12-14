"""Daily census of the machines behind private-inference providers whose fleets are listable.

Each source lists every target it can without credentials, fetches each target's
attestation with a fresh nonce, and records the hardware identities the evidence names
(probes.hwids). No signature is checked here; the verifiers do that per route.

  chutes          llm.chutes.ai/v1/models, every model whose id contains "TEE";
                  api.chutes.ai/chutes/{chute_id}/evidence returns every instance
  tinfoil         inference.tinfoil.sh/.well-known/tinfoil-proxy lists every enclave;
                  https://{enclave}/.well-known/tinfoil-attestation/v3?nonce=
  redpill         tee.redpill.ai/v1/aci/sessions, every session of every upstream
  confidential-ai api.confidential.ai/.well-known/c8s/attest-lb, REPEAT times
  maple           enclave.trymaple.ai/attestation/{nonce} (AWS Nitro: instance and region), REPEAT times
  near-ai         raw evidence referenced by the latest probes.near_machines run
  venice          api.venice.ai/api/v1/models, every model with supportsTeeAttestation;
                  /tee/attestation?model=&nonce=, once each and one at a time, since parallel
                  requests are rate-limited (needs VENICE_API_KEY). Venice
                  answers 502 with the full evidence when its own server-side check fails;
                  that body is recorded like a 200. Its quote is the gateway's (0 GPUs) while
                  nvidia_payload is the model host's, so its GPUs are recorded unlinked.
  t16z            proof.t16z.com, Phala's public quote checker: its homepage lists the 20 most
                  recent uploads by anyone, and /raw/<checksum> serves each quote. The quotes
                  answer someone else's nonce and carry no GPU evidence; the daily poll keeps
                  what each day's 20 name.
  0g              getAllServices on the 0G mainnet serving contract lists every provider;
                  {url}/v1/quote takes no nonce, so its quote may be served from a cache

Only each response's SHA-256 and the identities extracted from it are kept: one day's
raw responses gzip to about 15 MB, too much to commit daily.

A failed list fetch, an unexpected HTTP status, or evidence that cannot be parsed fails
the run after everything is recorded. A Tinfoil enclave or 0G provider that does not
accept a connection is recorded as unreachable and does not fail the run: 49 of 69
Tinfoil enclaves refused connections from outside Tinfoil on 4 Dec 2026.

    python -m probes.machine_census
"""
from __future__ import annotations

import base64
import os
import collections
import concurrent.futures as cf
import hashlib
import json
import re
import secrets
import sys
from pathlib import Path

import requests

from eth_abi import decode, encode
from eth_utils import keccak

from probes import blobstore, hwids
from probes.observations import _replace, _write_new, new_run_id, utc_now

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "machine-census"
POC_INDEX = ROOT / "data" / "proof-of-cloud" / "index.json"
NEAR_RUNS = ROOT / "data" / "near-machines" / "runs"
REPEAT = 5
NITRO_ID = re.compile(rb"i-[0-9a-f]{17}-enc[0-9a-f]{16}")
ZG_RPC = "https://evmrpc.0g.ai"
ZG_SERVING = "0x47340d900bdFec2BD393c626E12ea0656F938d84"
ZG_SERVICE = "(address,string,string,uint256,uint256,uint256,string,string,string,address,bool)[]"
NITRO_REGION = re.compile(rb"([a-z]{2}-[a-z]+-\d)\.aws\.nitro-enclaves")


def get(url: str, timeout=(15, 180)) -> requests.Response:
    return requests.get(url, timeout=timeout)


def target(source: str, name: str, url: str, r: requests.Response | None, *, models=(),
           error: str | None = None, body=None, ok=(200,), link=True) -> dict:
    rec = {"source": source, "target": name, "url": url, "models": sorted(set(models))}
    if r is None:
        return {**rec, "status": "unreachable", "error": error}
    rec["http_status"] = r.status_code
    if r.status_code not in ok:
        return {**rec, "status": "fetch_failed", "error": r.text[:300]}
    rec["body_sha256"] = hashlib.sha256(r.content).hexdigest()
    value = r.json() if body is None else body
    try:
        found = hwids.extract(value)
    except Exception as exc:  # recorded and fails the run
        return {**rec, "status": "parse_failed", "error": f"{type(exc).__name__}: {exc}"}
    if not link:
        found.links = set()
    return {**rec, "status": "ok", "machines": found.machines(), "unlinked_gpus": found.unlinked_gpus()}


def chutes() -> list[dict]:
    models = [m for m in get("https://llm.chutes.ai/v1/models").json()["data"] if "TEE" in m["id"]]
    def one(m):
        url = f"https://api.chutes.ai/chutes/{m['chute_id']}/evidence?nonce={secrets.token_hex(32)}"
        r = get(url)
        body = r.json() if r.status_code == 200 else None
        rec = target("chutes", m["chute_id"], url, r, models=[m["id"]], body=body)
        return {**rec, "instances": len(body["evidence"])} if body else rec
    with cf.ThreadPoolExecutor(6) as ex:
        return list(ex.map(one, models))


def tinfoil() -> list[dict]:
    status = get("https://inference.tinfoil.sh/.well-known/tinfoil-proxy").json()
    enclaves = collections.defaultdict(set)
    for model, v in status["models"].items():
        for host in v.get("enclaves") or {}:
            enclaves[host].add(model)
    nonce = secrets.token_hex(32)
    def one(host):
        url = f"https://{host}/.well-known/tinfoil-attestation/v3?nonce={nonce}"
        try:
            r = get(url, timeout=(10, 120))
        except (requests.ConnectionError, requests.Timeout) as exc:
            return target("tinfoil", host, url, None, models=enclaves[host], error=f"{type(exc).__name__}: {exc}")
        return target("tinfoil", host, url, r, models=enclaves[host])
    with cf.ThreadPoolExecutor(12) as ex:
        return list(ex.map(one, sorted(enclaves)))


def redpill() -> list[dict]:
    sessions = get("https://tee.redpill.ai/v1/aci/sessions").json()["sessions"]
    def one(s):
        url = f"https://tee.redpill.ai/v1/aci/sessions/{s['session_id']}"
        r = get(url)
        body = r.json() if r.status_code == 200 else None
        model = (body or {}).get("claims", {}).get("extra", {}).get("canonical_model_id")
        rec = target("redpill", s["session_id"], url, r, models=[model] if model else [], body=body)
        return {**rec, "verifier_id": s["verifier_id"], "endpoint": s["endpoint"], "upstream": s["upstream_name"]}
    with cf.ThreadPoolExecutor(8) as ex:
        return list(ex.map(one, sessions))


def confidential_ai() -> list[dict]:
    out = []
    for i in range(REPEAT):
        nonce = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
        url = f"https://api.confidential.ai/.well-known/c8s/attest-lb?nonce={nonce}"
        out.append(target("confidential-ai", f"attest-lb#{i}", url, get(url)))
    return out


def maple() -> list[dict]:
    out = []
    for i in range(REPEAT):
        url = f"https://enclave.trymaple.ai/attestation/{secrets.token_hex(32)}"
        r = get(url)
        rec = target("maple", f"enclave#{i}", url, r)
        if rec["status"] == "ok":
            doc = base64.b64decode(r.json()["attestation_document"])
            rec["machines"] = [{"id": NITRO_ID.search(doc).group(0).decode(), "kind": "aws-nitro-enclave",
                                "region": NITRO_REGION.search(doc).group(1).decode(), "fmspc": None, "gpus": []}]
        out.append(rec)
    return out


def near_ai() -> list[dict]:
    runs = sorted((json.loads(p.read_text()) for p in NEAR_RUNS.glob("*.json") if not p.name.startswith("backfill")),
                  key=lambda r: r["finished_at"])
    run = runs[-1]
    out = []
    for model, m in run["models"].items():
        if m["status"] != "ok":
            continue
        ref = ROOT / m["raw_ref"]
        raw = blobstore.load(ref.name.split(".")[0]) if ref.parent.parent == blobstore.BLOBS else json.loads(ref.read_text())
        found = hwids.extract(raw)
        out.append({"source": "near-ai", "target": model, "url": f"near_machines run {run['run_id']}",
                    "models": [model], "status": "ok", "captured_at": run["finished_at"], "raw_ref": m["raw_ref"],
                    "machines": found.machines(), "unlinked_gpus": found.unlinked_gpus()})
    return out


def venice() -> list[dict]:
    headers = {"Authorization": f"Bearer {os.environ['VENICE_API_KEY']}"}
    base = "https://api.venice.ai/api/v1"
    models = [m["id"] for m in requests.get(f"{base}/models", headers=headers, timeout=60).json()["data"]
              if (m.get("model_spec", {}).get("capabilities") or {}).get("supportsTeeAttestation")]
    out = []
    for model in models:
        url = f"{base}/tee/attestation?model={model}&nonce={secrets.token_hex(32)}"
        r = requests.get(url, headers=headers, timeout=(15, 180))
        rec = target("venice", model, url, r, models=[model], ok=(200, 502), link=False)
        out.append({**rec, "venice_verified": r.json().get("verified")} if rec["status"] == "ok" else rec)
    return out


def zero_g() -> list[dict]:
    sel, services, total = keccak(text="getAllServices(uint256,uint256)")[:4], [], None
    while total is None or len(services) < total:
        call = {"to": ZG_SERVING, "data": "0x" + (sel + encode(["uint256", "uint256"], [len(services), 50])).hex()}
        r = requests.post(ZG_RPC, json={"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [call, "latest"]},
                          timeout=60).json()
        page, total = decode([ZG_SERVICE, "uint256"], bytes.fromhex(r["result"][2:]))
        services += page
    def one(svc):
        provider, url, model = svc[0], svc[2].rstrip("/") + "/v1/quote", svc[6]
        try:
            r = get(url, timeout=(10, 120))
        except (requests.ConnectionError, requests.Timeout) as exc:
            return target("0g", provider, url, None, models=[model], error=f"{type(exc).__name__}: {exc}")
        body = r.json() if r.status_code == 200 and r.text.lstrip()[:1] in "{[" else {"quote": r.text.strip()}
        return target("0g", provider, url, r, models=[model], body=body)
    with cf.ThreadPoolExecutor(6) as ex:
        return list(ex.map(one, services))


def t16z() -> list[dict]:
    home = get("https://proof.t16z.com/").text
    def one(checksum):
        url = f"https://proof.t16z.com/raw/{checksum}"
        r = get(url)
        return target("t16z", checksum, url, r, body={"quote": r.content.hex()} if r.status_code == 200 else None)
    with cf.ThreadPoolExecutor(6) as ex:
        return list(ex.map(one, sorted(set(re.findall(r"/reports/([0-9a-f]{64})", home)))))


SOURCES = {"chutes": chutes, "tinfoil": tinfoil, "redpill": redpill, "confidential-ai": confidential_ai,
           "maple": maple, "near-ai": near_ai, "venice": venice, "0g": zero_g, "t16z": t16z}


def provider(rec: dict) -> str:
    if rec["source"] != "redpill":
        return rec["source"]
    return {"chutes": "chutes", "phala-direct": "phala", "near-ai-gateway": "near-ai", "tinfoil": "tinfoil",
            "co-deployed-contrast": "privatemode", "native-e2ee": "0g"}[rec["verifier_id"].split("/")[1]]


def derive() -> dict:
    whitelist = set(json.loads(POC_INDEX.read_text())["machines"])
    machines: dict[str, dict] = {}
    for p in sorted((OUT / "runs").glob("*.json")):
        run = json.loads(p.read_text())
        for rec in run["targets"]:
            day = (rec.get("captured_at") or run["started_at"])[:10]
            for m in rec.get("machines", []):
                e = machines.setdefault(m["id"], {"kind": m["kind"], "providers": [], "sources": [], "days": [],
                                                  "models": [], "fmspc": m["fmspc"], "gpus": {}, "targets": []})
                for k, v in (("providers", provider(rec)), ("sources", rec["source"]), ("days", day),
                             ("targets", rec["target"]), *(("models", x) for x in rec["models"])):
                    if v not in e[k]:
                        e[k].append(v)
                if "region" in m:
                    e["region"] = m["region"]
                for serial, die in m["gpus"]:
                    e["gpus"].setdefault(serial, {"die": die, "first": day})["last"] = day
    for mid, e in machines.items():
        for k in ("providers", "sources", "days", "models", "targets"):
            e[k].sort()
        e.update(first=e["days"][0], last=e["days"][-1], in_poc_whitelist=mid in whitelist)
    summary = collections.defaultdict(lambda: {"machines": 0, "gpus": 0, "on_poc_whitelist": 0})
    for e in machines.values():
        for prov in e["providers"]:
            s = summary[prov]; s["machines"] += 1; s["gpus"] += len(e["gpus"]); s["on_poc_whitelist"] += e["in_poc_whitelist"]
    return {"generated_at": utc_now(), "summary": dict(sorted(summary.items())), "machines": dict(sorted(machines.items()))}


def main(argv=None) -> int:
    run_id, started = new_run_id(), utc_now()
    targets = []
    for name, fn in SOURCES.items():
        recs = fn()
        targets += recs
        print(f"{name}: {collections.Counter(r['status'] for r in recs)}, "
              f"{len({m['id'] for r in recs for m in r.get('machines', [])})} machines")
    _write_new(OUT / "runs" / f"{run_id}.json", {"run_id": run_id, "started_at": started, "finished_at": utc_now(),
                                                 "targets": targets})
    _replace(OUT / "index.json", derive())
    failed = [r for r in targets if r["status"] in ("fetch_failed", "parse_failed")]
    for r in failed:
        print(f"FAILED {r['source']} {r['target']}: {r['status']} {r.get('error', '')[:200]}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
