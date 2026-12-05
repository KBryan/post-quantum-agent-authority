import json,re,sys
S=sys.argv[1]; plan=json.load(open(f'{S}/p1-tlc-plan.json'))
rows=[]
for r in plan:
    t=open(f"{S}/p1-results/tlc/{r['name']}.out",errors='replace').read()
    m=re.findall(r'([\d,]+) distinct states found',t); d=m[-1].replace(',','') if m else '?'
    dep=re.findall(r'depth of the complete state graph search is (\d+)',t)
    viol=re.findall(r'Error: (?:Invariant|Temporal property|Action property) (\S+) (?:is|was) violated',t)
    trace=len(re.findall(r'^State \d+:',t,re.M))
    done='Model checking completed. No error has been found.' in t
    deadlock='Deadlock reached' in t
    budget='BUDGET' in t or 'budget' in t.lower() and not done and not viol
    err=bool(re.search(r'^Error:',t,re.M)) and not viol
    if viol:
        obs='VIOLATED: '+','.join(viol)
        cls='EXPECTED VIOLATION' if r['kind']=='violation' and r['recorded'].startswith('VIOLATED') and all(v in r['recorded'] for v in viol if v!='(liveness)') else 'FAIL'
    elif done:
        obs='HOLDS'; cls='PASS' if r['kind']!='violation' else 'FAIL'
    elif deadlock: obs='DEADLOCK'; cls='FAIL'
    else: obs='NO VERDICT (budget)' if not err else 'ERROR'; cls='INCOMPLETE' if not err else 'FAIL'
    rows.append(dict(name=r['name'],recorded=r['recorded'],rec_distinct=r['distinct'],obs=obs,distinct=d,depth=dep[-1] if dep else '',trace=trace or '',cls=cls))
json.dump(rows,open(f'{S}/p1-results/tlc/classification.json','w'),indent=1)
from collections import Counter; print(Counter(x['cls'] for x in rows))
for x in rows:
    flag = '' if x['cls'] in('PASS','EXPECTED VIOLATION') and x['distinct']==x['rec_distinct'] else ' <<'
    print(f"{x['name']:34} {x['cls']:19} rec[{x['recorded'][:40]} {x['rec_distinct']}] obs[{x['obs'][:30]} {x['distinct']} d{x['depth']} t{x['trace']}]{flag}")
