"""Archive the Proof of Cloud machine whitelist from its public trust-server images.

The alliance keeps its whitelist in a members-only repository, but the trust-server
build copies it into the image it publishes at ghcr.io/proofofcloud/trust-server
(app/whitelist.csv, app/revoked.txt). For every image the registry lists, this reads
those two files from the image's layers, without running the image, and records the
machine IDs (Intel PPID or AMD chip ID) it held.

Labels that are IPv4 addresses are replaced by "ipv4"; other labels are kept.
An image already archived (by config digest) is not fetched again. A missing file,
an unexpected ID or a failed request fails the run; nothing is retried.

    python -m probes.poc_registry
"""
from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import json
import re
import sys
import tarfile
from pathlib import Path

import requests

from probes.observations import utc_now

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "proof-of-cloud"
REPO = "proofofcloud/trust-server"
REGISTRY = "https://ghcr.io"
FILES = ("app/whitelist.csv", "app/revoked.txt")
MAX_LAYER = 2_000_000
ACCEPT = ", ".join(["application/vnd.docker.distribution.manifest.v2+json",
                    "application/vnd.oci.image.manifest.v1+json"])
ID = {32: "intel-ppid", 128: "amd-chipid"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def label(raw: str) -> str:
    try:
        ipaddress.IPv4Address(raw)
        return "ipv4"
    except ValueError:
        return raw


def parse_whitelist(data: bytes) -> list[dict]:
    rows = []
    for n, line in enumerate(data.decode().splitlines(), 1):
        if not line.strip():
            continue
        machine_id, _, lab = (p.strip() for p in line.partition(","))
        if not re.fullmatch(r"[0-9a-f]+", machine_id) or len(machine_id) not in ID:
            raise ValueError(f"whitelist line {n}: not a PPID or chip ID: {machine_id[:40]!r}")
        rows.append({"machine_id": machine_id, "kind": ID[len(machine_id)], "label": label(lab)})
    return rows


def parse_revoked(data: bytes) -> list[str]:
    return [line.strip() for line in data.decode().splitlines() if line.strip()]


def files_from_layers(layers: list[tuple[str, bytes]]) -> dict[str, tuple[str, bytes]]:
    """Each wanted file from the topmost layer that holds it, with that layer's digest."""
    found = {}
    for digest, blob in reversed(layers):
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(blob))) as tf:
            for name in FILES:
                if name not in found and name in tf.getnames():
                    found[name] = (digest, tf.extractfile(name).read())
    return found


class Registry:
    def __init__(self):
        r = requests.get(f"{REGISTRY}/token", params={"scope": f"repository:{REPO}:pull"}, timeout=30)
        r.raise_for_status()
        self.s = requests.Session()
        self.s.headers["Authorization"] = "Bearer " + r.json()["token"]

    def get(self, path: str, **headers) -> requests.Response:
        r = self.s.get(f"{REGISTRY}/v2/{REPO}/{path}", headers=headers, timeout=120)
        r.raise_for_status()
        return r

    def tags(self) -> list[str]:
        return sorted(self.get("tags/list?n=1000").json()["tags"])

    def manifest(self, tag: str) -> tuple[str, dict]:
        r = self.get(f"manifests/{tag}", Accept=ACCEPT)
        return r.headers["Docker-Content-Digest"], r.json()

    def blob(self, digest: str) -> bytes:
        data = self.get(f"blobs/{digest}").content
        if "sha256:" + sha256(data) != digest:
            raise ValueError(f"blob {digest} does not hash to its digest")
        return data


def read_image(reg: Registry, manifest: dict) -> dict:
    config_digest = manifest["config"]["digest"]
    config = json.loads(reg.blob(config_digest))
    small = [(L["digest"], reg.blob(L["digest"])) for L in manifest["layers"] if L["size"] <= MAX_LAYER]
    found = files_from_layers(small)
    missing = [f for f in FILES if f not in found]
    if "app/whitelist.csv" in missing:
        raise ValueError(f"image {config_digest}: no app/whitelist.csv in any layer under {MAX_LAYER} bytes")
    wl = found["app/whitelist.csv"][1]
    rec = {"config_digest": config_digest, "created": config["created"],
           "whitelist_layer": found["app/whitelist.csv"][0], "whitelist_sha256": sha256(wl),
           "entries": parse_whitelist(wl)}
    if "app/revoked.txt" in found:
        rv = found["app/revoked.txt"][1]
        rec.update(revoked_sha256=sha256(rv), revoked=parse_revoked(rv))
    else:
        rec["revoked"] = None  # this image predates the revocation file
    return rec


def derive(images: list[dict], tags: dict) -> dict:
    images = sorted(images, key=lambda i: i["created"])
    machines = {}
    for img in images:
        for e in img["entries"]:
            m = machines.setdefault(e["machine_id"], {"kind": e["kind"], "first_image": img["created"],
                                                     "labels": []})
            m["last_image"] = img["created"]
            if e["label"] not in m["labels"]:
                m["labels"].append(e["label"])
    latest = tags.get("latest", {}).get("config_digest")
    latest_ids = {e["machine_id"] for i in images if i["config_digest"] == latest for e in i["entries"]}
    for mid, m in machines.items():
        m["in_latest"] = mid in latest_ids
    return {"repository": f"ghcr.io/{REPO}", "latest_config_digest": latest,
            "images": [{"created": i["created"], "config_digest": i["config_digest"],
                        "entries": len(i["entries"]),
                        "revoked": None if i["revoked"] is None else len(i["revoked"])} for i in images],
            "machines": dict(sorted(machines.items(), key=lambda kv: (kv[1]["first_image"], kv[0])))}


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=1, sort_keys=False) + "\n")


def main(argv=None) -> int:
    reg = Registry()
    captured_at = utc_now()
    tags = {}
    for tag in reg.tags():
        manifest_digest, manifest = reg.manifest(tag)
        cfg = manifest["config"]["digest"]
        tags[tag] = {"manifest_digest": manifest_digest, "config_digest": cfg}
        path = OUT / "images" / f"{cfg.removeprefix('sha256:')}.json"
        if path.exists():
            continue
        rec = read_image(reg, manifest)
        write_json(path, {**rec, "first_captured_at": captured_at, "manifest_digest": manifest_digest})
        print(f"{tag}: {cfg[:19]} created {rec['created'][:19]}, {len(rec['entries'])} machine IDs")
    log = OUT / "tags.jsonl"
    last = json.loads(log.read_text().splitlines()[-1])["tags"] if log.exists() else None
    if last != tags:
        with log.open("a") as f:
            f.write(json.dumps({"captured_at": captured_at, "tags": tags}) + "\n")
    images = [json.loads(p.read_text()) for p in sorted((OUT / "images").glob("*.json"))]
    write_json(OUT / "index.json", derive(images, tags))
    print(f"{len(tags)} tags, {len(images)} images archived, "
          f"{len({e['machine_id'] for i in images for e in i['entries']})} machine IDs ever listed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
