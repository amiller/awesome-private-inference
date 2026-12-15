import json,sys,hashlib,re
c=json.loads(open(sys.argv[1]).read())
lines=c['docker_compose_file'].split('\n')
def ind(l): return len(l)-len(l.lstrip(' '))
for trail in (False,True):
    out=[];img=None;i=0
    while i<len(lines):
        l=lines[i]; s=l.strip()
        m=re.match(r'^(\s*)image:\s*(\S+)\s*$',l)
        if m and img is None:
            img=m.group(2); out.append(m.group(1)+'image: <ZS-IMAGE>'); i+=1; continue
        m=re.match(r'^(\s*)NODE_CONFIG_YAML:\s*\|\s*$',l)
        if m:
            d=len(m.group(1)); out.append(l.rstrip(' ')+'\n<ZS-CONFIG>'); j=i+1; last=i
            while j<len(lines) and (lines[j].strip()=='' or ind(lines[j])>d):
                if lines[j].strip()!='' or trail: last=j
                j+=1
            i=last+1; continue
        out.append(l); i+=1
    print('trail' if trail else 'notrail', img, hashlib.sha256('\n'.join(out).encode()).hexdigest())
