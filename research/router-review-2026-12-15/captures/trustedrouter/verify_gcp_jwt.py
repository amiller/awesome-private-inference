import json,base64,sys
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
tok,jwks=open(sys.argv[1]).read().strip(),json.load(open(sys.argv[2]))
b=lambda x: base64.urlsafe_b64decode(x+'='*(-len(x)%4))
h,p,s=tok.split('.')
hdr=json.loads(b(h))
k=[k for k in jwks['keys'] if k['kid']==hdr['kid']][0]
pub=rsa.RSAPublicNumbers(int.from_bytes(b(k['e']),'big'),int.from_bytes(b(k['n']),'big')).public_key()
pub.verify(b(s),(h+'.'+p).encode(),padding.PKCS1v15(),hashes.SHA256())
c=json.loads(b(p))
print('signature OK kid',hdr['kid'])
print('nonce present:', sys.argv[3] in c['eat_nonce'])
