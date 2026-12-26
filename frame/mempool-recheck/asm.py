# Prints the shared bytecode. {N} (PUSH3) is the number of 4 KiB Keccak hashes.
OP=dict(STOP=0,SUB=3,ADD=1,LT=0x10,ISZERO=0x15,KECCAK=0x20,CALLDATALOAD=0x35,CALLDATASIZE=0x36,POP=0x50,MSTORE=0x52,MLOAD=0x51,SLOAD=0x54,SSTORE=0x55,JUMP=0x56,JUMPI=0x57,GAS=0x5a,JUMPDEST=0x5b,DUP1=0x80,DUP2=0x81,SWAP1=0x90,APPROVE=0xaa,CALL=0xf1,RETURN=0xf3,STATICCALL=0xfa,REVERT=0xfd)
def asm(src):
    out=[];lab={};fix=[]
    for t in src.split():
        if t.endswith(':'): lab[t[:-1]]=len(out); out.append(0x5b)
        elif t.startswith('@'): out+=[0x61,0,0]; fix.append((len(out)-2,t[1:]))
        elif t=='{N}': out+=[0x62,0xEE,0xEE,0xEE]
        elif t.startswith('#'):
            b=bytes.fromhex(t[1:]); out+=[0x5f+len(b)]+list(b)
        else: out.append(OP[t])
    for p,l in fix: out[p:p+2]=lab[l].to_bytes(2,'big')
    return bytes(out).hex().upper().replace('EEEEEE','{N}')
WRITE='write: #00 CALLDATALOAD #00 SSTORE STOP'
LOOP='CALLDATASIZE @write JUMPI {N} loop: #1000 #00 KECCAK POP #01 SWAP1 SUB DUP1 @loop JUMPI POP '
# own slot must be non-zero, then approve execution and payment (scope 3)
own=asm(LOOP+'#00 SLOAD ISZERO @bad JUMPI #03 #00 #00 APPROVE bad: #00 #00 REVERT '+WRITE)
# same, but the slot lives in the helper contract, read by STATICCALL
HELPER='00000000000000000000000000000000000AAAAA'
shared=asm(LOOP+f'#20 #00 #00 #00 #{HELPER} GAS STATICCALL POP #00 MLOAD ISZERO @bad JUMPI #03 #00 #00 APPROVE bad: #00 #00 REVERT '+WRITE)
helper=asm('CALLDATASIZE @write JUMPI #00 SLOAD #00 MSTORE #20 #00 RETURN '+WRITE)
# toucher(first address, last address + 1, value): calls each address with the 32-byte value
OP['DUP6']=0x85
touch=asm('#40 CALLDATALOAD #00 MSTORE #00 CALLDATALOAD next: #00 #00 #20 #00 #00 DUP6 GAS CALL POP #01 ADD #20 CALLDATALOAD DUP2 LT @next JUMPI STOP')
print('own',own);print('shared',shared);print('helper',helper);print('touch',touch)
