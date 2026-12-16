import json,sys
from collections import Counter,defaultdict
def load(p):
    d=json.load(open(p)); rows={}
    for r in d['Results']:
        for v in r.get('Vulnerabilities') or []:
            rows[(v['VulnerabilityID'],v['PkgName'])]=(v['Severity'],v['InstalledVersion'])
    return rows
a,b=load(sys.argv[1]),load(sys.argv[2])
sev=lambda r:dict(Counter(s for s,_ in r.values()))
print("baseline rows",sev(a)); print("candidate rows",sev(b))
rem=[k for k in a if k not in b]; add=[k for k in b if k not in a]
print("REMOVED",len(rem),dict(Counter(a[k][0] for k in rem)),"by pkg",dict(Counter(k[1] for k in rem)))
print("ADDED  ",len(add),dict(Counter(b[k][0] for k in add)),"by pkg",dict(Counter(k[1] for k in add)))
sevchg=[k for k in a if k in b and a[k][0]!=b[k][0]]; print("severity changes",len(sevchg))
for tag,rows,src in(("removed",rem,a),("added",add,b)):
    g=defaultdict(set)
    for k in rows:
        if src[k][0] in('CRITICAL','HIGH'): g[(k[0],src[k][0])].add(k[1])
    print(tag,"C/H distinct CVEs:",len(g),"critical:",sorted(c for (c,s) in g if s=='CRITICAL'))
    print(tag,"non-ffmpeg-family C/H:",sorted((c,s,sorted(p for p in ps if not(p.startswith('libav') or p.startswith('libsw') or p in('ffmpeg','libpostproc56')))) for (c,s),ps in g.items() if any(not(p.startswith('libav') or p.startswith('libsw') or p in('ffmpeg','libpostproc56')) for p in ps)))
if add: print("added sample:",sorted(add)[:5])
