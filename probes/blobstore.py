"""Content-addressed store of gzipped compact JSON, shared by the machine archives.

`split` turns a document into a Merkle tree: every subtree or string whose compact
JSON exceeds MIN bytes becomes {"$blob": sha256} and is stored once, and a string
holding compact JSON is stored parsed as {"$json": ...}. Parts that repeat across
days (composes, event logs, certificates) are therefore stored once. `join` rebuilds
the exact compact encoding, so a provider's digest over its bytes can be rechecked.
"""
from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

BLOBS = Path(__file__).resolve().parents[1] / "data" / "blobs"
MIN = 1024
MARKS = {"$blob", "$json"}


def encode(value) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def path(h: str) -> Path:
    return BLOBS / h[:2] / f"{h}.json.gz"


def put(value) -> str:
    data = encode(value)
    h = hashlib.sha256(data).hexdigest()
    p = path(h)
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(gzip.compress(data, 9, mtime=0))
    return h


def get(h: str):
    data = gzip.decompress(path(h).read_bytes())
    if hashlib.sha256(data).hexdigest() != h:
        raise ValueError(f"blob {h} does not hash to its name")
    return json.loads(data)


def _compact_json(s: str):
    if s[:1] not in "[{":
        return None
    try:
        parsed = json.loads(s)
    except ValueError:  # not JSON: kept as a plain string
        return None
    return parsed if encode(parsed).decode() == s else None


def split(value):
    if isinstance(value, dict):
        if MARKS & value.keys():
            raise ValueError(f"document already uses a reserved key: {sorted(MARKS & value.keys())}")
        node = {k: split(v) for k, v in value.items()}
    elif isinstance(value, list):
        node = [split(v) for v in value]
    elif isinstance(value, str) and (parsed := _compact_json(value)) is not None:
        node = {"$json": split(parsed)}
    else:
        node = value
    return {"$blob": put(node)} if len(encode(node)) > MIN else node


def store(value) -> str:
    """Root hash of a document stored as a Merkle tree."""
    node = split(value)
    return node["$blob"] if isinstance(node, dict) and node.keys() == {"$blob"} else put(node)


def join(node):
    if isinstance(node, dict):
        if node.keys() == {"$blob"}:
            return join(get(node["$blob"]))
        if node.keys() == {"$json"}:
            return encode(join(node["$json"])).decode()
        return {k: join(v) for k, v in node.items()}
    if isinstance(node, list):
        return [join(v) for v in node]
    return node


def load(h: str):
    return join({"$blob": h})
