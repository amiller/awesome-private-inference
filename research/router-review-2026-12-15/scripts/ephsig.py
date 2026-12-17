import json, sys, base64, hashlib, struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
cap = sys.argv[1]
boxes = json.load(open(f'{cap}/registry-boxes-20261215T222730Z.json'))
for node, f in [((1,3),'details-n1-3-20261215T222815Z.json'), ((1,4),'details-n1-4-20261215T222819Z.json')]:
    d = json.load(open(f'{cap}/{f}'))
    pk = base64.b32decode(d['signing_addr'] + '======')[:32]
    box = base64.b64decode(boxes[f'n:{node[0]}/{node[1]}']['value_b64'])
    print(node, 'details signing key in chain node box at offset', box.find(pk))
    msg = b'zs-ephemeral-v2\x00' + base64.b64decode(d['ephemeral_deployment']) + struct.pack('>QQ', *node) \
        + struct.pack('>I', len(d['ephemeral_age_pubkey'])) + d['ephemeral_age_pubkey'].encode() + struct.pack('>qq', d['ephemeral_expiry'], d['ephemeral_issued_at'])
    dig = hashlib.sha256(msg).digest()
    sig = base64.b64decode(d['ephemeral_sig_v2'])
    for label, m in [('raw', dig), ('MX', b'MX' + dig), ('wrong node', hashlib.sha256(msg.replace(struct.pack('>QQ', *node), struct.pack('>QQ', node[0], node[1]+1))).digest())]:
        try: Ed25519PublicKey.from_public_bytes(pk).verify(sig, m); print(' ', label, 'VALID')
        except Exception: print(' ', label, 'invalid')
    print('  lifetime s', d['ephemeral_expiry'] - d['ephemeral_issued_at'])
