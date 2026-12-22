import json,urllib.request
def rpc(p,m,a):
    r=urllib.request.Request(f"http://127.0.0.1:{p}",json.dumps(dict(jsonrpc="2.0",id=1,method=m,params=a)).encode(),{"Content-Type":"application/json"})
    return json.load(urllib.request.urlopen(r,timeout=20)).get("result")
A,B=32806,32810
for n in (15,16):
    a,b=(rpc(p,"eth_getBlockByNumber",[hex(n),True]) for p in (A,B))
    print("block",n,"header fields that differ:")
    for k in sorted(set(a)|set(b)):
        if k!="transactions" and a.get(k)!=b.get(k): print("  ",k,str(a.get(k))[:70],"|",str(b.get(k))[:70])
print("tx presence on both chains, receipts that differ (blocks 16+):")
def txs(p):
    d={}
    for n in range(16,int(rpc(p,"eth_blockNumber",[]),16)+1):
        for t in rpc(p,"eth_getBlockByNumber",[hex(n),True])["transactions"]: d[t["hash"]]=t
    return d
ta,tb=txs(A),txs(B); common=[h for h in ta if h in tb]
print("N",len(ta),"E",len(tb),"common",len(common))
import collections; seen=collections.Counter()
for h in common:
    ra,rb=rpc(A,"eth_getTransactionReceipt",[h]),rpc(B,"eth_getTransactionReceipt",[h]); t=ta[h]
    fr=t.get("frames") or []
    shape=tuple((f["mode"],(len(f["data"])-2)//2) for f in fr)
    fa=[(f["status"],{k:v for k,v in f.items() if "as" in k and "Used" in k}) for f in ra.get("frameReceipts") or []]
    fb=[(f["status"],{k:v for k,v in f.items() if "as" in k and "Used" in k}) for f in rb.get("frameReceipts") or []]
    d=int(rb["gasUsed"],16)-int(ra["gasUsed"],16); key=(t["type"],shape,ra["status"],rb["status"],d); seen[key]+=1
    if seen[key]==1 and (d or ra["status"]!=rb["status"]): print(h[:14],key,"\n   N",fa,"\n   E",fb)
print("--- counts"); [print(v,k) for k,v in seen.items()]
