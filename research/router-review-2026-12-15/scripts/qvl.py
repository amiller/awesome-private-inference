import json,sys,base64,time,dcap_qvl
b=json.load(open(sys.argv[1]))
q=base64.b64decode(b['cpu_report'])
c=b['collateral']
print({k:(type(v).__name__, (v[:40] if isinstance(v,str) else '')) for k,v in c.items()})
try:
    col=dcap_qvl.QuoteCollateralV3.from_json(json.dumps(c))
except Exception as e:
    print('from_json failed', e); sys.exit(1)
now=int(time.time())
r=dcap_qvl.verify(q,col,now)
print('status',r.status,'advisories',r.advisory_ids)
print([x for x in dir(r) if not x.startswith('_')])
