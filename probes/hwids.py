"""Hardware identities found anywhere inside a piece of attestation evidence.

`extract(value)` walks JSON values and returns the machines it finds:
  - Intel TDX/SGX quotes: the PPID and FMSPC from the PCK certificate carried in the
    quote's certification data (SGX extension OID 1.2.840.113741.1.13.1).
  - AMD SEV-SNP attestation reports: the 64-byte CHIP_ID at offset 0x1A0.
  - NVIDIA GPUs: the serial number of each "GSP BROM" certificate, and the die named
    in its common name. A GPU is linked to a machine when the smallest JSON object
    containing both holds exactly one CPU ID.
Strings are tried as hex, base64 (standard or URL-safe), gzip, `data:` URLs, MIME
multipart bodies and nested JSON. Nothing here checks a signature: this records what
the evidence names, not whether it is genuine.
"""
from __future__ import annotations

import base64
import binascii
import gzip
import json
import re

from cryptography import x509

SGX_EXT = x509.ObjectIdentifier("1.2.840.113741.1.13.1")
PPID_OID = bytes.fromhex("060a2a864886f84d010d0101")
FMSPC_OID = bytes.fromhex("060a2a864886f84d010d0104")
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
HEX = re.compile(r"[0-9a-fA-F]+")
B64 = re.compile(r"[A-Za-z0-9+/_=-]+")
QUOTE_HEADERS = (b"\x04\x00\x02\x00", b"\x05\x00\x02\x00", b"\x03\x00\x02\x00")


def quote_ppid(q: bytes) -> tuple[str, str]:
    c = x509.load_pem_x509_certificate(PEM.search(q).group(0))
    der = c.extensions.get_extension_for_oid(SGX_EXT).value.value
    i, j = der.index(PPID_OID) + len(PPID_OID), der.index(FMSPC_OID) + len(FMSPC_OID)
    if der[i:i + 2] != b"\x04\x10" or der[j:j + 2] != b"\x04\x06":
        raise ValueError("PCK certificate SGX extension has an unexpected PPID or FMSPC encoding")
    return der[i + 2:i + 18].hex(), der[j + 2:j + 8].hex()


class Found:
    def __init__(self):
        self.intel: dict[str, str] = {}  # ppid -> fmspc
        self.amd: set[str] = set()
        self.gpus: dict[str, str] = {}  # serial -> die
        self.links: set[tuple[str, str]] = set()  # (cpu id, gpu serial)

    def merge(self, o: "Found") -> None:
        self.intel |= o.intel; self.amd |= o.amd; self.gpus |= o.gpus; self.links |= o.links

    def machines(self) -> list[dict]:
        out = []
        for mid, kind, fmspc in [(p, "intel-ppid", f) for p, f in self.intel.items()] + \
                                [(c, "amd-chipid", None) for c in self.amd]:
            gpus = sorted(g for m, g in self.links if m == mid)
            out.append({"id": mid, "kind": kind, "fmspc": fmspc, "gpus": [[g, self.gpus[g]] for g in gpus]})
        return sorted(out, key=lambda m: m["id"])

    def unlinked_gpus(self) -> list[list[str]]:
        linked = {g for _, g in self.links}
        return sorted([g, d] for g, d in self.gpus.items() if g not in linked)


def _certs(b: bytes, f: Found) -> None:
    for pem in PEM.findall(b):
        c = x509.load_pem_x509_certificate(pem)
        cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if cn and "BROM" in cn[0].value:
            sn = c.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)
            f.gpus[sn[0].value if sn else format(c.serial_number, "x")] = cn[0].value.split()[0]


def _bytes(b: bytes, f: Found) -> None:
    if b[:2] == b"\x1f\x8b":
        b = gzip.decompress(b)
    if b[:4] in QUOTE_HEADERS and len(b) > 1000 and b"-----BEGIN CERTIFICATE-----" in b:
        ppid, fmspc = quote_ppid(b)
        f.intel[ppid] = fmspc
    elif len(b) == 0x4A0 and b[0] in (2, 3, 5) and b[1:4] == b"\0\0\0" and any(b[0x1A0:0x1E0]):
        f.amd.add(b[0x1A0:0x1E0].hex())
    elif b[:2] == b"--" and b"\r\n\r\n" in b[:4000]:
        for part in b.split(b.split(b"\r\n", 1)[0])[1:]:
            body = part.partition(b"\r\n\r\n")[2].rstrip(b"\r\n-")
            if body:
                _bytes(body, f)
    elif b[:1] in (b"{", b"[") and (parsed := _json(b)) is not None:
        _walk(parsed, f)
    elif b"-----BEGIN CERTIFICATE-----" in b:
        _certs(b, f)


def _json(b: bytes):
    try:
        return json.loads(b)
    except ValueError:  # binary or text that merely starts with a bracket
        return None


def _string(s: str, f: Found) -> None:
    if s.startswith("data:") and ";base64," in s[:200]:
        return _bytes(base64.b64decode(s.split(",", 1)[1]), f)
    if "-----BEGIN CERTIFICATE-----" in s:
        return _certs(s.encode(), f)
    if len(s) < 200:
        return
    if s[:1] in "{[":
        parsed = _json(s.encode())
        return None if parsed is None else _walk(parsed, f)
    if HEX.fullmatch(s) and len(s) % 2 == 0:
        return _bytes(bytes.fromhex(s), f)
    if B64.fullmatch(s):
        try:
            b = base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_" if ("-" in s or "_" in s) else None,
                                 validate=True)
        except binascii.Error:  # a long token that is not base64 (a hash, an ID)
            return
        _bytes(b, f)


def _walk(v, f: Found) -> None:
    if isinstance(v, dict):
        sub = Found()
        for x in v.values():
            _walk(x, sub)
        cpus = set(sub.intel) | sub.amd
        if len(cpus) == 1:
            sub.links |= {(next(iter(cpus)), g) for g in sub.gpus}
        f.merge(sub)
    elif isinstance(v, list):
        for x in v:
            _walk(x, f)
    elif isinstance(v, str):
        _string(v, f)


def extract(value) -> Found:
    f = Found()
    _walk(value, f)
    return f
