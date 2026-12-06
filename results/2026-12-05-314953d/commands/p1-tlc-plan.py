import re, json, sys
rows=[]
for line in open(sys.argv[1]):
    m=re.match(r'\| (\S+) \| (.*?) \| (.*?) \| (.*?) \| (\d+|\?)s? \| (.*?) \|', line)
    if not m or m.group(1)=='config': continue
    name,checked,res,ds,t,tr=m.groups()
    mod={'KS':'KeyStore','KSF':'KeyStoreFrame','FS':'FrameSigner','MC':'MCAccount'}[name.split('_')[0]]
    t=int(t) if t.isdigit() else None
    if name=='KSF_AMONO': kind,budget='incomplete',1800
    elif res.startswith('VIOLATED'): kind,budget='violation',600
    elif res=='holds': kind,budget='holds',min(5400,max(600,2*t))
    else: kind,budget='other:'+res,1800
    rows.append(dict(name=name,module=mod,recorded=res,distinct=ds.replace(',',''),t=t,trace=tr.strip(),kind=kind,budget=budget,checked=checked.strip()))
order={'violation':0,'holds':1,'incomplete':2}
rows.sort(key=lambda r:(order.get(r['kind'],3), r['t'] or 0))
json.dump(rows,open(sys.argv[2],'w'),indent=1)
from collections import Counter
print(Counter(r['kind'] for r in rows)); print('budget sum h:',sum(r['budget'] for r in rows)/3600)
