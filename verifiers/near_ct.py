"""Place every logged NEAR machine certificate key against an attested machine.

Each NEAR model machine terminates TLS with a key its attestation binds
(`tls_cert_fingerprint` = sha256 of the leaf SPKI). Its certificate is a
Let's Encrypt wildcard for *.completions.near.ai that also names the host
(gpuNN.hosts.near.ai), so it is in Certificate Transparency. Anyone who can
complete DNS validation for near.ai can get another such certificate for a key
of their choosing. A key in CT that no attested machine has presented is
therefore a certificate this check cannot account for.

Per run: list valid issuances from Cert Spotter (crt.sh had stopped indexing
the 2027h1 logs these certificates are in, as of 2026-11-28); for each endpoint
in NEAR's public endpoints list, read the presented certificate and the
attestation over the same TLS connection, once per machine
(<label>-i<N>, N below NEAR's backends/count total); classify each logged key as
attested today, attested on an earlier run, or unplaced.

Limits: an attestation here is NEAR's report, not a verified quote (the daily
collector verifies quotes separately); hosts outside NEAR's endpoints list
(gpu32, cpu06 on 2026-11-28) are never observed; the archive starts on the
first run.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import secrets
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "data" / "near-ct"
SEEN_PATH = ROOT / "data" / "near-ct-keys-seen.json"
ENDPOINTS_URL = "https://completions.near.ai/endpoints"
COUNT_URL = "https://completions.near.ai/backends/count"
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
DOMAIN = "completions.near.ai"


def spki_sha256_der(cert_der: bytes) -> str:
    key = x509.load_der_x509_certificate(cert_der).public_key()
    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def fetch_issuances(domain: str = DOMAIN) -> List[Dict]:
    """All unexpired issuances for domain and its subdomains, paginated by id."""
    out, after = [], None
    while True:
        params = [("domain", domain), ("include_subdomains", "true"),
                  ("expand", "dns_names"), ("expand", "pubkey_der")] + ([("after", after)] if after else [])
        r = requests.get(CERTSPOTTER, params=params, timeout=90)
        r.raise_for_status()
        page = r.json()
        if not page:
            return out
        out += [{"id": x["id"], "not_before": x["not_before"], "not_after": x["not_after"],
                 "dns_names": x["dns_names"],
                 "spki_sha256": hashlib.sha256(base64.b64decode(x["pubkey_der"])).hexdigest()} for x in page]
        after = page[-1]["id"]


def observe(domain: str) -> Dict:
    """Presented certificate and attestation report over one TLS connection."""
    nonce = secrets.token_hex(32)
    conn = http.client.HTTPSConnection(domain, timeout=60, context=ssl.create_default_context())
    conn.connect()
    presented = spki_sha256_der(conn.sock.getpeercert(binary_form=True))
    conn.request("GET", f"/v1/attestation/report?nonce={nonce}&include_tls_fingerprint=true&signing_algo=ed25519")
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    if resp.status != 200:
        raise RuntimeError(f"{domain}: HTTP {resp.status}: {body[:200]!r}")
    r = json.loads(body)
    return {"domain": domain, "nonce": nonce, "presented_spki_sha256": presented,
            "attested_spki_sha256": r["tls_cert_fingerprint"], "model_name": r["model_name"],
            "instance_id": r["info"]["instance_id"], "signing_public_key": r["signing_public_key"]}


def instance_names(domain: str) -> List[str]:
    """NEAR addresses each machine behind a model name as <label>-i<N> (teep neardirect/selection.go)."""
    r = requests.get(COUNT_URL, params={"domain": domain}, timeout=30)
    r.raise_for_status()
    label, rest = domain.split(".", 1)
    return [f"{label}-i{n}.{rest}" for n in range(r.json()["total"])]


def observe_all() -> List[Dict]:
    eps = requests.get(ENDPOINTS_URL, timeout=30)
    eps.raise_for_status()
    return [observe(name) for e in eps.json()["endpoints"] for name in instance_names(e["domain"])]


def appraise(issuances: List[Dict], observations: List[Dict], seen: Dict[str, Dict]) -> Dict:
    """Classify each logged key; flag any connection whose presented key is not its attested key."""
    mismatches = [o for o in observations if o["presented_spki_sha256"] != o["attested_spki_sha256"]]
    live = {}
    for o in observations:
        if o["presented_spki_sha256"] == o["attested_spki_sha256"]:
            live.setdefault(o["attested_spki_sha256"], set()).add(o["instance_id"])
    keys = []
    for i in sorted(issuances, key=lambda x: x["not_before"]):
        k = i["spki_sha256"]
        status = "attested_today" if k in live else "attested_earlier" if k in seen else "unplaced"
        instances = sorted(live.get(k, [])) or seen.get(k, {}).get("instance_ids", [])
        keys.append({"spki_sha256": k, "not_before": i["not_before"], "not_after": i["not_after"],
                     "hosts": [n for n in i["dns_names"] if n.endswith(".hosts.near.ai")],
                     "certspotter_id": i["id"], "status": status, "instance_ids": instances})
    logged = {i["spki_sha256"] for i in issuances}
    not_logged = sorted(k for k in live if k not in logged)
    counts = {s: sum(1 for k in keys if k["status"] == s) for s in ("attested_today", "attested_earlier", "unplaced")}
    return {"keys": keys, "counts": counts, "mismatches": mismatches, "attested_not_in_ct": not_logged}


def update_seen(seen: Dict[str, Dict], observations: List[Dict], now: str) -> Dict[str, Dict]:
    for o in observations:
        if o["presented_spki_sha256"] != o["attested_spki_sha256"]:
            continue
        e = seen.setdefault(o["attested_spki_sha256"], {"first_seen": now, "instance_ids": [], "models": []})
        e["last_seen"] = now
        e["instance_ids"] = sorted(set(e["instance_ids"]) | {o["instance_id"]})
        e["models"] = sorted(set(e["models"]) | {o["model_name"]})
    return seen


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--write", action="store_true", help="write data/near-ct/ and the attested-key archive")
    a = ap.parse_args()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    seen = json.loads(SEEN_PATH.read_text()) if SEEN_PATH.exists() else {}
    issuances, observations = fetch_issuances(), observe_all()
    result = {"observed_at": now, "source": {"ct": CERTSPOTTER, "endpoints": ENDPOINTS_URL},
              **appraise(issuances, observations, seen), "observations": observations}
    print(json.dumps({"observed_at": now, **result["counts"], "mismatches": len(result["mismatches"]),
                      "attested_not_in_ct": len(result["attested_not_in_ct"])}))
    for k in result["keys"]:
        print(k["not_before"][:16], k["spki_sha256"][:16], ",".join(k["hosts"]) or "-", k["status"], ",".join(i[:8] for i in k["instance_ids"]))
    if a.write:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        body = json.dumps(result, indent=1) + "\n"
        (OUT_DIR / f"{now[:10]}.json").write_text(body)
        (OUT_DIR / "latest.json").write_text(body)
        SEEN_PATH.write_text(json.dumps(update_seen(seen, observations, now), indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
