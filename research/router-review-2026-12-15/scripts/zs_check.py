import json, sys, base64, hashlib, struct
f, op_id, node_id = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
b = json.load(open(f))
q = base64.b64decode(b['cpu_report'])
H = 48
body = q[H:H+584]
td_attr = body[120:128]; mrtd = body[136:184]; mrconfigid=body[184:232]
rtmr = [body[328+48*i:376+48*i] for i in range(4)]
rd = body[520:584]
print('quote len', len(q), 'version', struct.unpack('<H', q[0:2])[0], 'tee_type', hex(struct.unpack('<I', q[4:8])[0]))
print('td_attributes', td_attr.hex(), 'debug' if td_attr[0] & 1 else 'not-debug')
print('mrtd', mrtd.hex()); [print(f'rtmr{i}', r.hex()) for i, r in enumerate(rtmr)]
print('mrconfigid', mrconfigid.hex())
def lenstr(s): s=s.encode(); return struct.pack('>I', len(s)) + s
def hposture(p):
    x = b'zs-posture-v1\x00'
    if p is None: return hashlib.sha256(x + b'\x00').digest()
    x += b'\x01' + lenstr(p['plaintext_terminates']) + lenstr(p.get('upstream_base_url', '')) + bytes([1 if p.get('zero_retention') else 0, 1 if p.get('upstream_attested') else 0])
    return hashlib.sha256(x).digest()
def happ(es):
    es = sorted(es, key=lambda e: e['model_id'])
    x = b'zs-happ-v1\x00' + struct.pack('>I', len(es))
    for e in es: x += lenstr(e['model_id']) + lenstr(e.get('source', '')) + lenstr(e.get('weights_digest', '')) + bytes([e['weights_state']])
    return hashlib.sha256(x).digest()
def aux(nid, ha, hp, nonce):
    return hashlib.sha256(b'zs-aux-v2\x00' + struct.pack('>Q', nid) + ha + hp + (bytes.fromhex(nonce) if nonce else bytes(32))).digest()
key = hashlib.sha256(b['node_pubkey'].encode() + struct.pack('>Q', op_id)).digest()
print('key binding (rd[0:32]) matches sha256(node_pubkey||be64(op))', rd[:32] == key)
ha, hp = happ(b['app_models']), hposture(b.get('posture'))
print('aux binding (rd[32:64]) matches', rd[32:] == aux(node_id, ha, hp, b.get('nonce')))
p = b.get('posture')
if p:
    for k, v in [('upstream_attested', not p.get('upstream_attested')), ('upstream_base_url', 'https://api.x.ai/v1'), ('plaintext_terminates', 'in_enclave')]:
        p2 = dict(p); p2[k] = v
        print(f'  negative control: posture.{k} altered -> matches', rd[32:] == aux(node_id, ha, hposture(p2), b.get('nonce')))
    print('  negative control: posture removed -> matches', rd[32:] == aux(node_id, ha, hposture(None), b.get('nonce')))
print('  negative control: node_id+1 -> matches', rd[32:] == aux(node_id + 1, ha, hp, b.get('nonce')))
print('  negative control: other nonce -> matches', rd[32:] == aux(node_id, ha, hp, '00' * 31 + '01'))
print('  negative control: one model dropped -> matches', rd[32:] == aux(node_id, happ(b['app_models'][1:]), hp, b.get('nonce')))
# RTMR3 replay
ev = json.loads(b['event_log']) if isinstance(b['event_log'], str) else b['event_log']
r3 = bytes(48)
for e in ev:
    if e['imr'] == 3: r3 = hashlib.sha384(r3 + bytes.fromhex(e['digest'])).digest()
print('rtmr3 replay matches quote', r3 == rtmr[3])
named = {e['event']: e['event_payload'] for e in ev if e['imr'] == 3}
for k, v in named.items(): print('  rtmr3 event', k, v[:100])
for e in ev:
    if e['imr'] == 3 and e['event']:
        d = hashlib.sha384(struct.pack('<I', e['event_type']) + b':' + e['event'].encode() + b':' + bytes.fromhex(e['event_payload'])).hexdigest()
        if d != e['digest']: print('  event digest mismatch for', e['event'])
ac = b.get('app_compose')
if ac: print('sha256(app_compose) == compose-hash event', hashlib.sha256(ac.encode()).hexdigest() == named.get('compose-hash'))
print('upstream_attestation.enclaves count', len((b.get('upstream_attestation') or {}).get('enclaves') or []))
