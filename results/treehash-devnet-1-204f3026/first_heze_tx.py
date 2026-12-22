import json,urllib.request
def rpc(p,m,a):
    r=urllib.request.Request(f"http://127.0.0.1:{p}",json.dumps(dict(jsonrpc="2.0",id=1,method=m,params=a)).encode(),{"Content-Type":"application/json"})
    return json.load(urllib.request.urlopen(r,timeout=20)).get("result")
A,B=32806,32810
b=rpc(B,"eth_getBlockByNumber",["0x10",True]); t=b["transactions"][0]
print("nimbus block 16 tx 0:",t["hash"],"type",t["type"],"from",t.get("from") or t.get("sender"))
ra,rb=(rpc(p,"eth_getTransactionReceipt",[t["hash"]]) for p in (A,B))
g=lambda r:r and int(r["gasUsed"],16)
print("gasUsed N",g(ra),"E",g(rb),"| N block",ra and ra["blockNumber"])
f=t.get("frames")
print("sum of frame gas",sum(int(x["gasUsed"],16) for x in rb["frameReceipts"]),"frames",len(f),"=> remainder N",g(ra)-sum(int(x["gasUsed"],16) for x in ra["frameReceipts"]),"E",g(rb)-sum(int(x["gasUsed"],16) for x in rb["frameReceipts"]))
