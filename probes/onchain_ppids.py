"""Intel machines (PPIDs) named by TDX/SGX quotes that public chains carry.

Each source keeps a cursor and fetches only what is newer, appending one record per quote to
data/onchain-ppids/quotes.jsonl (no quote bytes; chain, tx and date point back to them):
  automata         AttestationSubmitted logs of Automata DCAP entrypoints (Blockscout v2, keyless).
                   The event fires on every verification, including internal calls from other
                   contracts; the quote is found at any offset in the causing transaction's input.
  flashtestations  TEEServiceRegistered logs of Flashbots' registry; the quote is in the log data.
  secret           Secret Network RaAuthenticate registrations from a public LCD, newest first.
  near-mpc         v1.signer's TEE participants; each one's latest submit_participant_info.
  taiko            InstanceAdded logs of Taiko's current SGX verifiers; the registration input
                   carries the PCK chain as PEM.
The history before 4 Dec 2026 (including zkVerify and Phala's KMS, which need a key or are static)
was seeded from the one-off sweep in the audit kit. Every PPID is looked up once in Google's
confidential-host registry. A source that fails is recorded and fails the run after writing.

    python -m probes.onchain_ppids
"""
from __future__ import annotations

import base64
import json
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

from probes import hwids
from probes.observations import _replace, _write_new, new_run_id, utc_now

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "onchain-ppids"
QUOTES, CURSORS = OUT / "quotes.jsonl", OUT / "cursors.json"
AUTOMATA = [f"{h}-{a}" for h, a in [
    ("eth.blockscout.com", "0x0387aB2eDAB2A138a43437e36AF63689Bb7030f4"),
    ("eth.blockscout.com", "0x95175096a9B74165BE0ac84260cc14Fc1c0EF5FF"),
    ("eth.blockscout.com", "0xaDdeC7e85c2182202b66E331f2a4A0bBB2cEEa1F"),
    ("eth-sepolia.blockscout.com", "0x27188ABA3a26CBb806eF4C67de9b05D7d792EC10"),
    ("eth-sepolia.blockscout.com", "0x95175096a9B74165BE0ac84260cc14Fc1c0EF5FF"),
    ("base-sepolia.blockscout.com", "0x95175096a9B74165BE0ac84260cc14Fc1c0EF5FF"),
    ("base-sepolia.blockscout.com", "0xaDdeC7e85c2182202b66E331f2a4A0bBB2cEEa1F"),
    ("explorer.optimism.io", "0xaDdeC7e85c2182202b66E331f2a4A0bBB2cEEa1F"),
    ("unichain.blockscout.com", "0x3cffaB18b9Fa4b18C2660dBD8Ae04509228E9b2B"),
    ("unichain.blockscout.com", "0xaDdeC7e85c2182202b66E331f2a4A0bBB2cEEa1F"),
    ("unichain-sepolia.blockscout.com", "0x95175096a9B74165BE0ac84260cc14Fc1c0EF5FF"),
    ("unichain-sepolia.blockscout.com", "0xaDdeC7e85c2182202b66E331f2a4A0bBB2cEEa1F"),
    ("worldchain-mainnet.explorer.alchemy.com", "0x95175096a9B74165BE0ac84260cc14Fc1c0EF5FF"),
    ("worldchain-mainnet.explorer.alchemy.com", "0xaDdeC7e85c2182202b66E331f2a4A0bBB2cEEa1F")]]
FLASHTESTATIONS = ["unichain.blockscout.com-0x7289E4E24fD8FB0382432eE7362c8610Ef6f791E",
                   "unichain-sepolia.blockscout.com-0xd2b914537e25cf3931c2d7578ab2085e19067313"]
FLASH_TOPIC = "0x206fdb1a74851a8542447b8b6704db24a36b906a7297cc23c2b984dc357b9978"
TAIKO = ["eth.blockscout.com-0x9D3C595BFf6Ff7D2b2CbdEcF94aD917eB2fCFFd8",
         "eth.blockscout.com-0x41e79EB4F03aBB5DF8716B759528dc5d8f6a84Ee"]
TAIKO_TOPIC = "0xbbe529d240965181270c1e2e32a80761e8807dda1ee9765e326178bd6804a9cb"  # InstanceAdded
ETH_RPC = "https://eth-mainnet.public.blastapi.io"  # tx hashes eth.blockscout.com leaves empty
SECRET_LCD = "https://secretnetwork-api.lavenderfive.com"
NEAR_RPC, NEARBLOCKS, SIGNER = "https://archival-rpc.mainnet.fastnear.com", "https://api.nearblocks.io/v3", "v1.signer"
GCP_REGISTRY = "https://storage.googleapis.com/confidential-host-registry/"
HEADERS = (b"\x03\x00\x02\x00", b"\x04\x00\x02\x00", b"\x05\x00\x02\x00")
INTEL_QE = bytes.fromhex("939a7233f79c4ca9940a0db3957f0607")


def _quote(b: bytes, o: int) -> dict:
    """Parse the DCAP quote starting at offset o far enough to reach its certification data."""
    ver, tee = struct.unpack_from("<H", b, o)[0], struct.unpack_from("<I", b, o + 4)[0]
    if b[o + 12:o + 28] != INTEL_QE:
        raise ValueError("no Intel QE vendor id")
    p = o + 48
    p += 6 + struct.unpack_from("<HI", b, p)[1] if ver == 5 else (584 if tee == 0x81 else 384)
    p += 4 + 128
    if ver == 3:
        p += 384 + 64
        p += 2 + struct.unpack_from("<H", b, p)[0]
    ctype, csize = struct.unpack_from("<HI", b, p)
    if ver != 3 and ctype == 6:  # QE report certification data wrapping the PCK chain
        p += 6 + 384 + 64
        p += 2 + struct.unpack_from("<H", b, p)[0]
        ctype, csize = struct.unpack_from("<HI", b, p)
    r = {"tee": "tdx" if tee == 0x81 else "sgx", "cert_type": ctype}
    if ctype == 5:
        r["ppid"], r["fmspc"] = hwids.quote_ppid(b[p + 6:p + 6 + csize])
    return r


def scan(b: bytes) -> list[dict]:
    """Every DCAP quote at any offset of a blob; Taiko-style PEM-only PCK chains as a last form."""
    out = []
    for h in HEADERS:
        i = b.find(h)
        while i != -1:
            try:
                q = _quote(b, i)
                if q not in out:
                    out.append(q)
            except (ValueError, struct.error):  # the header bytes occur by chance in calldata
                pass
            i = b.find(h, i + 1)
    if not out:
        for pem in hwids.PEM.findall(b):
            try:
                ppid, fmspc = hwids.quote_ppid(pem)
            except Exception:  # CA certificates carry no SGX extension
                continue
            out.append({"tee": "sgx", "cert_type": 5, "ppid": ppid, "fmspc": fmspc, "pem_chain": True})
    return out


def get(url: str, **params) -> requests.Response:
    for attempt in range(6):  # explorers answer bursts with 429 and deep pages with transient 5xx
        r = requests.get(url, params=params, timeout=60)
        if r.status_code != 429 and r.status_code < 500:
            break
        time.sleep(20 * (attempt + 1))
    r.raise_for_status()
    return r


def rpc(url: str, method: str, params) -> object:
    r = requests.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=60)
    r.raise_for_status()
    d = r.json()
    if "error" in d:
        raise RuntimeError(d["error"])
    return d["result"]


def new_logs(key: str, cursor: int) -> list[dict]:
    """Logs of a contract with block number above the cursor, newest first (Blockscout v2)."""
    host, addr = key.rsplit("-", 1)
    out, params = [], {}
    while True:
        d = get(f"https://{host}/api/v2/addresses/{addr}/logs", **params).json()
        fresh = [x for x in d["items"] if int(x["block_number"]) > cursor]
        out += fresh
        if len(fresh) < len(d["items"]) or not d.get("next_page_params"):
            return out
        params = d["next_page_params"]


def tx_hash(host: str, addr: str, log: dict) -> str:
    if log["transaction_hash"]:
        return log["transaction_hash"]
    if host != "eth.blockscout.com":
        raise ValueError(f"{host} log without transaction hash")
    b = hex(int(log["block_number"]))
    return next(e["transactionHash"] for e in rpc(ETH_RPC, "eth_getLogs", [{"address": addr, "fromBlock": b, "toBlock": b}])
                if int(e["logIndex"], 16) == int(log["index"]))


def records(source: str, chain: str, tx: str, date: str, label: str, blob: bytes) -> list[dict]:
    base = {"source": source, "chain": chain, "tx": tx, "date": date, "label": label}
    return [{**base, **q} for q in scan(blob)] or [{**base, "cert_type": None}]


def evm_source(source: str, keys: list[str], cursors: dict, seen: set, topic: str | None) -> list[dict]:
    out = []
    for key in keys:
        host, addr = key.rsplit("-", 1)
        logs = new_logs(key, cursors.get(key, 0))
        for log in sorted(logs, key=lambda x: int(x["block_number"])):
            if topic and log["topics"][0] != topic:
                continue
            if not topic and not (log.get("decoded") or {}).get("method_call", "").startswith("AttestationSubmitted"):
                continue
            h = tx_hash(host, addr, log)
            if (host, h) in seen:
                continue
            seen.add((host, h))
            date = (log.get("block_timestamp") or "")[:10]
            if source == "flashtestations":
                out += records(source, host, h, date, log["topics"][1][-40:], bytes.fromhex(log["data"][2:]))
                continue
            t = get(f"https://{host}/api/v2/transactions/{h}").json()
            label = f"to={t['to']['hash'] if t.get('to') else None} {t.get('method')}"
            if source == "taiko":
                label = f"instance {int(log['topics'][1], 16)} {label}"
            out += records(source, host, h, t["timestamp"][:10], label, bytes.fromhex(t["raw_input"][2:]))
        if logs:
            cursors[key] = max(cursors.get(key, 0), max(int(x["block_number"]) for x in logs))
    return out


def secret(seen: set) -> list[dict]:
    out, page = [], 1
    q = "message.action='/secret.registration.v1beta1.RaAuthenticate'"
    while True:
        d = get(f"{SECRET_LCD}/cosmos/tx/v1beta1/txs", query=q, page=page, limit=50, order_by=2).json()
        for tx, resp in zip(d["txs"], d["tx_responses"]):
            if ("secret", resp["txhash"]) in seen:
                return out
            seen.add(("secret", resp["txhash"]))
            for m in tx["body"]["messages"]:
                if m["@type"].endswith("RaAuthenticate"):
                    out += records("secret", "secret", resp["txhash"], resp["timestamp"][:10], m["sender"],
                                   base64.b64decode(m["certificate"]))
        if not d["tx_responses"]:
            return out
        page += 1


def near_mpc(seen: set) -> list[dict]:
    accounts = json.loads(bytes(rpc(NEAR_RPC, "query", {
        "request_type": "call_function", "finality": "final", "account_id": SIGNER,
        "method_name": "get_tee_accounts", "args_base64": "e30="})["result"]))
    out = []
    for a in sorted({x["account_id"] for x in accounts}):
        txs = get(f"{NEARBLOCKS}/accounts/{a}/txns", limit=100).json()["data"]
        t = next((t for t in txs if t["receiver_account_id"] == SIGNER
                  and any(x.get("method") == "submit_participant_info" for x in t["actions"])), None)
        if t is None or ("near", t["transaction_hash"]) in seen:
            continue
        seen.add(("near", t["transaction_hash"]))
        full = rpc(NEAR_RPC, "tx", {"tx_hash": t["transaction_hash"], "sender_account_id": a, "wait_until": "NONE"})
        args = json.loads(base64.b64decode(full["transaction"]["actions"][0]["FunctionCall"]["args"]))
        date = datetime.fromtimestamp(int(t["block_timestamp"]) // 10**9, timezone.utc).date().isoformat()
        out += records("near-mpc", "near", t["transaction_hash"], date, a,
                       bytes.fromhex(args["proposed_participant_attestation"]["Dstack"]["quote"]))
        time.sleep(1)
    return out


def gcp_zone(ppid: str) -> dict:
    r = requests.get(GCP_REGISTRY + ppid, timeout=30)
    if r.status_code in (403, 404):  # the bucket answers 403 or 404 for a PPID it does not hold
        return {"status": r.status_code}
    r.raise_for_status()
    return {"status": 200, **r.json()}


def derive(quotes: list[dict], gcp: dict) -> dict:
    poc = json.loads((ROOT / "data/proof-of-cloud/index.json").read_text())["machines"]
    census = json.loads((ROOT / "data/machine-census/index.json").read_text())["machines"]
    m: dict[str, dict] = {}
    for q in quotes:
        if not q.get("ppid"):
            continue
        e = m.setdefault(q["ppid"], {"fmspc": q["fmspc"], "tee": q["tee"], "sources": {}, "chains": [],
                                     "first": q["date"], "last": q["date"], "labels": []})
        e["sources"][q["source"]] = e["sources"].get(q["source"], 0) + 1
        e["chains"] = sorted(set(e["chains"]) | {q["chain"]})
        e["first"], e["last"] = min(e["first"], q["date"]), max(e["last"], q["date"])
        if q["label"] not in e["labels"] and len(e["labels"]) < 5:
            e["labels"].append(q["label"])
    for p, e in m.items():
        g = gcp[p]
        e.update(gcp_zone=g.get("zone") if g["status"] == 200 else None,
                 poc_labels=poc[p]["labels"] if p in poc else None,
                 census_providers=census[p]["providers"] if p in census else None)
    by = {}
    for e in m.values():
        for s in e["sources"]:
            b = by.setdefault(s, {"ppids": 0, "gcp": 0, "on_poc_whitelist": 0, "in_census": 0})
            b["ppids"] += 1; b["gcp"] += e["gcp_zone"] is not None
            b["on_poc_whitelist"] += e["poc_labels"] is not None; b["in_census"] += e["census_providers"] is not None
    total = {"ppids": len(m), "gcp": sum(e["gcp_zone"] is not None for e in m.values()),
             "on_poc_whitelist": sum(e["poc_labels"] is not None for e in m.values()),
             "in_census": sum(e["census_providers"] is not None for e in m.values()),
             "quotes": len(quotes), "no_ppid": sum(not q.get("ppid") for q in quotes)}
    return {"generated_at": utc_now(), "total": total, "by_source": by, "machines": dict(sorted(m.items()))}


def main() -> int:
    quotes = [json.loads(line) for line in QUOTES.read_text().splitlines()]
    seen = {(q["chain"], q["tx"]) for q in quotes}
    cursors = json.loads(CURSORS.read_text())
    run = {"run_id": new_run_id(), "started_at": utc_now(), "sources": {}}
    jobs = {"automata": lambda: evm_source("automata", AUTOMATA, cursors, seen, None),
            "flashtestations": lambda: evm_source("flashtestations", FLASHTESTATIONS, cursors, seen, FLASH_TOPIC),
            "taiko": lambda: evm_source("taiko", TAIKO, cursors, seen, TAIKO_TOPIC),
            "secret": lambda: secret(seen), "near-mpc": lambda: near_mpc(seen)}
    new = []
    for name, job in jobs.items():
        try:
            got = job()
        except Exception as exc:  # recorded, and fails the run after everything is written
            run["sources"][name] = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:500]}
            continue
        new += got
        run["sources"][name] = {"status": "ok", "new_quotes": len(got),
                                "new_ppids": sorted({q["ppid"] for q in got if q.get("ppid")})}
    with QUOTES.open("a") as f:
        for q in new:
            f.write(json.dumps(q, sort_keys=True) + "\n")
    _replace(CURSORS, cursors)
    quotes += new
    gcp_path = OUT / "gcp-registry.json"
    gcp = json.loads(gcp_path.read_text())
    for p in sorted({q["ppid"] for q in quotes if q.get("ppid")} - set(gcp)):
        gcp[p] = gcp_zone(p)
    _replace(gcp_path, gcp)
    failed = [s for s, r in run["sources"].items() if r["status"] != "ok"]
    run.update(finished_at=utc_now(), status="failed" if failed else "ok", failed=failed)
    _write_new(OUT / "runs" / f"{run['run_id']}.json", run)
    _replace(OUT / "index.json", derive(quotes, gcp))
    print(json.dumps({k: run[k] for k in ("run_id", "status", "failed")}),
          {s: r.get("new_quotes") for s, r in run["sources"].items()})
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
