#!/usr/bin/env python3
"""Tells the story of one demo.py result. usage: story.py FILE"""
import json
import sys

r = json.load(open(sys.argv[1]))
m = lambda a: "total {total}, reserved {reserved}, settled {settled}, available {available}".format(**a["mandate"])
print("\nA. Discovery")
for n, s in r["discovery"]["services"].items():
    print(f"   {n}: {s['record']['pricing']['list']}, trusted onchain: {s['trusted']}, registration: {s['continuity'][0]} -> {'eligible' if s['eligible'] else 'not eligible'}")
print(f"   {m(r['accountingBefore'])}")
print("B. First order\n   " + "{tokens:,} tokens in {days} days for 100".format(**r["order"]["document"]) + f"; both accepted intent {r['order']['orderId'][:18]}…\n   {m(r['order']['accounting'])}")
a = r["amendment"]
print("C. Amendment\n   " + "{tokens:,} tokens for 220".format(**a["document"]) + f": {a['supplement']} more, revision {a['revision']}\n   {m(a['accounting'])}")
print("D. Refused")
for x in r["refusals"]["refusals"]:
    print(f"   {x['attempt']}: {x['error']}")
print(f"   {m(r['refusals']['accountingUnchanged'])}")
s = r["settlement"]
print(f"E. Settlement (the delivery is synthetic)\n   provider paid {s['accounting']['tokens']['provider']}, escrow {s['accounting']['tokens']['orderContract']}\n   {m(s['accounting'])}")
print("   evidence: " + ", ".join(e["outcome"] + (f" ({e['reason']})" if "reason" in e else "") for e in r["evidence"]["withPreimages"]))
