import json, sys, base64, datetime, dcap_qvl
for p in sys.argv[1:]:
    b = json.load(open(p))
    q = base64.b64decode(b["cpu_report"])
    c = dcap_qvl.QuoteCollateralV3.from_json(json.dumps(b["collateral"]))
    t = int(datetime.datetime.fromisoformat(b["generated_at"][:19] + "+00:00").timestamp())
    try:
        r = dcap_qvl.verify(q, c, t)
        print(p.split("/")[-1], r.status, list(getattr(r, "advisory_ids", []) or []))
    except Exception as e:
        print(p.split("/")[-1], "ERROR", type(e).__name__, e)
    bad = bytearray(q); bad[568] ^= 1  # inside TD report body (report_data region)
    try:
        dcap_qvl.verify(bytes(bad), c, t); print("  tampered: ACCEPTED")
    except Exception as e:
        print("  tampered:", type(e).__name__, str(e)[:80])
