"""Offline checks for the Proof of Cloud whitelist archive (probes.poc_registry).

Layers are synthetic tar.gz blobs; the parser, layer precedence and derived
history are the real code. Live collection is `python -m probes.poc_registry`.
"""
import gzip
import io
import tarfile

import pytest

from probes import poc_registry as pr

PPID = "37db7e5b7f9e73db2a53a428a1cd45d0"
CHIP = "ab" * 64


def layer(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue())


def test_whitelist_kinds_and_ip_labels():
    rows = pr.parse_whitelist(f"{PPID},prod7\n{CHIP}, 10.0.0.1\n{PPID[::-1]}\n".encode())
    assert [r["kind"] for r in rows] == ["intel-ppid", "amd-chipid", "intel-ppid"]
    assert [r["label"] for r in rows] == ["prod7", "ipv4", ""]


@pytest.mark.parametrize("bad", ["XYZ,a", "abcd,a", PPID.upper() + ",a"])
def test_whitelist_rejects_non_ids(bad):
    with pytest.raises(ValueError):
        pr.parse_whitelist(bad.encode())


def test_topmost_layer_wins():
    old = layer({"app/whitelist.csv": f"{PPID},old\n".encode()})
    new = layer({"app/whitelist.csv": f"{CHIP},new\n".encode(), "app/revoked.txt": b""})
    found = pr.files_from_layers([("sha256:old", old), ("sha256:new", new)])
    assert found["app/whitelist.csv"] == ("sha256:new", f"{CHIP},new\n".encode())
    assert found["app/revoked.txt"] == ("sha256:new", b"")


def test_derive_tracks_first_last_and_latest():
    a = {"created": "2026-01-01T00:00:00Z", "config_digest": "sha256:a", "revoked": None,
         "entries": [{"machine_id": PPID, "kind": "intel-ppid", "label": "prod7"}]}
    b = {"created": "2026-02-01T00:00:00Z", "config_digest": "sha256:b", "revoked": [],
         "entries": [{"machine_id": CHIP, "kind": "amd-chipid", "label": "ipv4"}]}
    idx = pr.derive([b, a], {"latest": {"config_digest": "sha256:b"}})
    assert [i["config_digest"] for i in idx["images"]] == ["sha256:a", "sha256:b"]
    assert idx["machines"][PPID] == {"kind": "intel-ppid", "first_image": a["created"],
                                     "labels": ["prod7"], "last_image": a["created"], "in_latest": False}
    assert idx["machines"][CHIP]["in_latest"] is True
