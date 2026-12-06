import json, subprocess, time, shutil, os, sys
from concurrent.futures import ThreadPoolExecutor
S=sys.argv[1]; T=f'{S}/p1/tla'; OUT=f'{S}/p1-results/tlc'
plan=json.load(open(f'{S}/p1-tlc-plan.json'))
env=dict(os.environ, TLA2TOOLS=f'{S}/tlc-1.8.0-20261203/tla2tools.jar')
CAP=8*3600; t0=time.time(); log=open(f'{OUT}/runner.log','a')
def run(r):
    if time.time()-t0 > CAP:
        print(f"{r['name']} NOT RUN (budget)", file=log, flush=True); return
    s=time.time()
    p=subprocess.run([f'{S}/tlc-budget.sh',T,r['module'],r['name'],str(r['budget'])],env=env,capture_output=True,text=True)
    shutil.copy(f"{T}/results/{r['name']}.out", f"{OUT}/{r['name']}.out")
    print(f"{r['name']} done in {int(time.time()-s)}s budget_hit={'BUDGET HIT' in p.stdout}", file=log, flush=True)
print(f"start {time.ctime(t0)}", file=log, flush=True)
with ThreadPoolExecutor(4) as ex: list(ex.map(run, plan))
print(f"end {time.ctime()} total {int(time.time()-t0)}s", file=log, flush=True)
