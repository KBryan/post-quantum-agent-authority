"""Can the signer choose the bytes of a secp256k1 protocol-verifier proof? Checked with the EELS verifier.

The claim has an explicit msg, so the key does not feed back into it: fix r and s, then recover the address.
Run: <eels venv>/bin/python frame/secp_proof_bytes.py
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import nethermind_recovery_floor as rf, txid
from ethereum.forks.bogota.vm.protocol_verifiers.secp256k1 import secp256k1_verifier
from ethereum_types.bytes import Bytes
text=b"arbitrary data, not a signature!"  # 32 bytes, used as s after clearing its top bit
assert len(text)==32
s=int.from_bytes(text,"big"); assert 0<s<=rf.N//2
for pad in range(256):
    rb=b"thirty-one chosen bytes go here"+bytes([pad]); assert len(rb)==32
    x=int.from_bytes(rb,"big"); y2=(pow(x,3,rf.P)+7)%rf.P; y=pow(y2,(rf.P+1)//4,rf.P)
    if y*y%rf.P==y2: break
msg=txid.keccak(b"any explicit message"); v=y&1
ri=pow(x,-1,rf.N); R=(x,y)
a=rf.mul(s*ri%rf.N,R); b=rf.mul((-int.from_bytes(msg,"big")*ri)%rf.N); q=rf.padd(a,b)
addr=txid.keccak(q[0].to_bytes(32,"big")+q[1].to_bytes(32,"big"))[12:]
proof=bytes([v])+rb+text
print(proof, "accepted:", secp256k1_verifier(Bytes(bytes([32,32])+bytes(12)+addr+msg+proof)), "tries", pad+1)
bad=bytes([v])+rb+text[:-1]+b"?"
print("control, last byte changed:", secp256k1_verifier(Bytes(bytes([32,32])+bytes(12)+addr+msg+bad)))
