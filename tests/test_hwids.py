"""probes.hwids on retained real evidence and on the encodings providers wrap it in.

Retained evidence (data/observations/evidence/sha256/):
  f22e8dde… Tinfoil router, SEV-SNP report gzipped in base64: AMD chip cfdce31f…
  fa4111e1… Chutes instance, TDX quote plus 8 NVIDIA GPU certificate chains: PPID 8a6630f8…
"""
import base64
import gzip
import json
import pathlib

from probes import hwids

EV = pathlib.Path(__file__).resolve().parents[1] / "data/observations/evidence/sha256"
SNP = json.loads((EV / "f22e8ddef3f22282619f9a188aa25cd92472adc7274936c3d8a1a1896d759edb.json").read_text())
TDX = json.loads((EV / "fa4111e1446eb08306e818be337934b6ca3b3ede18b7a4bfd0140c1afdad04aa.json").read_text())


def test_amd_chip_id_from_gzipped_report():
    [m] = hwids.extract(SNP).machines()
    assert m["kind"] == "amd-chipid" and m["id"].startswith("cfdce31f") and len(m["id"]) == 128


def test_ppid_and_linked_gpus():
    [m] = hwids.extract(TDX).machines()
    assert (m["kind"], m["id"], len(m["gpus"])) == ("intel-ppid", "8a6630f831872faa9361121c898dd262", 8)
    assert all(die.startswith("G") for _, die in m["gpus"])


def test_same_ids_through_data_url_and_multipart():
    blob = json.dumps(TDX).encode()
    data_url = "data:application/json;base64," + base64.b64encode(blob).decode()
    multipart = (b"--b\r\nContent-Type: application/json\r\n\r\n" + blob + b"\r\n--b--\r\n")
    for wrapped in ({"evidence": data_url}, {"x": base64.b64encode(gzip.compress(multipart)).decode()}):
        assert hwids.extract(wrapped).machines() == hwids.extract(TDX).machines()


def test_links_made_below_a_two_cpu_object_survive_it():
    f = hwids.extract({"a": SNP, "b": TDX})
    assert len(f.machines()) == 2 and len(f.unlinked_gpus()) == 0


def test_binary_that_starts_with_a_bracket_is_not_json():
    assert hwids.extract({"x": base64.b64encode(b"[\xe1" + bytes(400)).decode()}).machines() == []
