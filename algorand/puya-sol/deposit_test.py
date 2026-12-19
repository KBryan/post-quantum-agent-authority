"""Deploy and call the verified deposit contract compiled by puya-sol, on the pinned v43 localnet.

    python deposit_test.py MNEMONIC_DEPOSITOR MNEMONIC_OTHER

Localnet only, with throwaway funded accounts. Needs algokit-utils 4; expects algod on localhost:8080 and the
compiled contract in /out. Results: docs/algorand-outreach.md section 1.
"""
import sys
from pathlib import Path
from algokit_utils import *
from algosdk.transaction import OnComplete
out=Path("/out"); a=AlgorandClient(AlgoClientConfigs(algod_config=AlgoClientNetworkConfig(server="http://localhost",port=8080,token="a"*64),indexer_config=None,kmd_config=None))
a.set_default_validity_window(900)
dep=a.account.from_mnemonic(mnemonic=sys.argv[1]); oth=a.account.from_mnemonic(mnemonic=sys.argv[2])
ap=(out/"ReachContract.approval.bin").read_bytes(); cl=(out/"ReachContract.clear.bin").read_bytes(); spec=(out/"ReachContract.arc56.json").read_text()
import json; sch=json.loads(spec)["state"]["schema"]["global"]
import itertools
N=itertools.count(); note=lambda: b"n%d"%next(N)
import base64
noop=base64.b64decode(a.client.algod.compile("#pragma version 13\npushint 1")["result"])
budget=a.send.app_create(AppCreateParams(sender=dep.address,approval_program=noop,clear_state_program=noop,note=note())).app_id
def bal(x):
    i=a.account.get_information(x); return i.amount.micro_algo, i.min_balance.micro_algo
def attempt(label,f):
    try: r=f(); print("  OK    ",label); return r
    except Exception as e:
        m=str(e).replace("\n"," "); print("  FAILED",label,"::",m[:230]); return None
def case(name,amt,prefund,after=0):
    print("==",name,"deposit",amt,"prefund",prefund)
    c=a.send.app_create(AppCreateParams(sender=dep.address,approval_program=ap,clear_state_program=cl,schema={"global_ints":sch["ints"],"global_byte_slices":sch["bytes"],"local_ints":0,"local_byte_slices":0},extra_program_pages=3,note=note()))
    app=AppClient(AppClientParams(app_spec=spec,algorand=a,app_id=c.app_id,default_sender=dep.address))
    if prefund: a.send.payment(PaymentParams(sender=dep.address,receiver=app.app_address,amount=AlgoAmount(micro_algo=prefund),note=note()))
    def grp(method,args,pay=None,sender=None):
        g=a.new_group()
        if pay is not None: g.add_payment(PaymentParams(sender=(sender or dep).address,receiver=app.app_address,amount=AlgoAmount(micro_algo=pay),note=note()))
        g.add_app_call_method_call(app.params.call(AppClientMethodCallParams(method=method,args=args,sender=(sender or dep).address,extra_fee=AlgoAmount(micro_algo=3000),note=note())))
        for _ in range(6): g.add_app_call(AppCallParams(sender=(sender or dep).address,app_id=budget,on_complete=OnComplete.NoOpOC,note=note()))
        return g.send(SendParams(populate_app_call_resources=True))
    if attempt("constructor with wrong payment (must fail)",lambda:grp("__postInit",[(0,amt)],amt-1)): print("  !! accepted")
    if not attempt("constructor, pays deposit",lambda:grp("__postInit",[(0,amt)],amt)): return
    print("   app balance, min balance:",bal(app.app_address))
    attempt("withdraw by another account (must fail)",lambda:grp("_reachp_1",[(0,)],None,oth))
    b0=bal(dep.address)[0]; r=attempt("withdraw by depositor",lambda:grp("_reachp_1",[(0,)]))
    if r: print("   depositor change:",bal(dep.address)[0]-b0)
    print("   app balance, min balance:",bal(app.app_address))
    if not r and after:
        a.send.payment(PaymentParams(sender=dep.address,receiver=app.app_address,amount=AlgoAmount(micro_algo=after),note=note()))
        attempt(f"withdraw after topping up {after}",lambda:grp("_reachp_1",[(0,)])); print("   app balance, min balance:",bal(app.app_address))
    else: attempt("second withdraw (must fail)",lambda:grp("_reachp_1",[(0,)]))
case("prefunded",5_000_000,1_000_000)
case("not prefunded",5_000_000,0,1_000_000)
