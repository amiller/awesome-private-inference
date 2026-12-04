"""probes.onchain_ppids.scan: quotes at any offset of calldata, and Taiko-style PEM-only chains.

Fixture: a TDX v4 quote uploaded to proof.t16z.com (raw/1d819677…), from Chutes machine 8a6630f8….
"""
import pathlib

from probes import hwids
from probes.onchain_ppids import scan

QUOTE = (pathlib.Path(__file__).parent / "fixtures/tdx-quote-8a6630f8.bin").read_bytes()
PPID = ("8a6630f831872faa9361121c898dd262", "90c06f000000")


def test_quote_inside_calldata_at_an_odd_offset():
    calldata = bytes.fromhex("a9059cbb") + b"\x04\x00\x02\x00junk" + bytes(37) + QUOTE + bytes(64)
    [q] = scan(calldata)
    assert (q["tee"], q["cert_type"], q["ppid"], q["fmspc"]) == ("tdx", 5, *PPID)


def test_pem_chain_without_a_quote_header():
    pem = b"".join(hwids.PEM.findall(QUOTE))
    [q] = scan(b"\x00" * 100 + pem)
    assert (q["ppid"], q["fmspc"], q["pem_chain"]) == (*PPID, True)


def test_blob_without_quotes():
    assert scan(bytes(5000)) == []
