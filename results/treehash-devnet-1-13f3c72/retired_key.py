import json, sys, time, urllib.request
def rpc(u, m, *p):
    r = urllib.request.Request(u, json.dumps(dict(jsonrpc="2.0", id=1, method=m, params=p)).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20))
plan, U = json.load(open(sys.argv[1])), dict(A=sys.argv[2], B=sys.argv[3])
old, new = plan["transactions"][2:4]
def state(tag):
    print(tag, {k: dict(head=int(rpc(u,"eth_blockNumber")["result"],16), nonce=rpc(u,"eth_getTransactionCount",plan["account"],"latest")["result"],
        oldReceipt=rpc(u,"eth_getTransactionReceipt",old["txHash"]).get("result"),
        oldBlock=((rpc(u,"eth_getTransactionByHash",old["txHash"]).get("result")) or {}).get("blockNumber", "unknown tx")) for k,u in U.items()})
state("before")
bs = [rpc(U["B"],"eth_getBlockByNumber",hex(n),False)["result"] for n in range(26, int(rpc(U["B"],"eth_blockNumber")["result"],16)+1)]
print("producers since 26:", [(int(b["number"],16), bytes.fromhex(b["extraData"][2:]).decode(errors="replace"), len(b["transactions"])) for b in bs])
print("new key to B again:", rpc(U["B"],"eth_sendRawTransaction",new["raw"]))
print("new key to A:", rpc(U["A"],"eth_sendRawTransaction",new["raw"]))
end = time.time()+60
while time.time()<end:
    rs = {k: rpc(u,"eth_getTransactionReceipt",new["txHash"]).get("result") for k,u in U.items()}
    if all(rs.values()): break
    time.sleep(1)
print("new key receipts:", {k: r and (r["status"], int(r["gasUsed"],16), int(r["blockNumber"],16), r["blockHash"], [f["status"] for f in r["frameReceipts"]]) for k,r in rs.items()})
print("slots:", {k: [int(rpc(u,"eth_getStorageAt",plan["account"],hex(j),"latest")["result"],16) for j in range(3)]==[int(x,16) for x in new["slots"]] for k,u in U.items()})
state("after")
