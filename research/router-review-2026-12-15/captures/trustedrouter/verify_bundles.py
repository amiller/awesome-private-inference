# Offline check: signing-cert identity and signature over each trust artifact. Does not verify the Fulcio chain or Rekor inclusion.
import json,base64,hashlib,sys
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
for f in sys.argv[1:]:
    b=json.load(open(f+'.bundle')); data=open(f,'rb').read()
    if 'cert' in b:
        cert=x509.load_pem_x509_certificate(base64.b64decode(b['cert'])); sig=base64.b64decode(b['base64Signature']); idx=b['rekorBundle']['Payload'].get('logIndex')
        cert.public_key().verify(sig,data,ec.ECDSA(hashes.SHA256()))
    else:
        cert=x509.load_der_x509_certificate(base64.b64decode(b['verificationMaterial']['certificate']['rawBytes'])); ms=b['messageSignature']
        assert base64.b64decode(ms['messageDigest']['digest'])==hashlib.sha256(data).digest()
        cert.public_key().verify(base64.b64decode(ms['signature']),data,ec.ECDSA(hashes.SHA256())); idx=b['verificationMaterial']['tlogEntries'][0]['logIndex']
    san=[str(x.value) for x in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value]
    print(f,'sig OK',san,'rekor',idx,'cert',cert.not_valid_before)
