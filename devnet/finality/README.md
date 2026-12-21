# A private chain that finalises

For the recovery signer's end-to-end test (`frame/lean_signer_e2e.py`): the signer trusts what the final block says, and the
development chain finalises nothing. `run.sh` starts:

- Nethermind `pqaa-nethermind:pr17101-cd4c64c` (EIP-8141), RPC on 127.0.0.1:8547;
- one Nimbus beacon node, `ethpandaops/nimbus-eth2:8141-treehash-minimal`, with all 64 validators;
- a genesis from `ethpandaops/ethereum-genesis-generator:6.2.15`: minimal preset, Gloas at genesis, 6 s slots, chain id 99,
  and the test account preloaded.

The generator does not turn on EIP-8141 for this Nethermind. `run.sh` therefore makes the EL genesis first, adds
`eip8141PrototypeTime` (Nethermind's switch for frame transactions on top of Amsterdam), and makes the CL genesis from that file.
Heze stays off: Nimbus's Heze and this Nethermind's Bogota are different forks. Blocks become final about 100 s after they are made.

```sh
S=<a fresh directory outside ~/Documents (Docker on macOS cannot mount it)>
eels/.venv/bin/python frame/lean_signer_e2e.py prepare --run-dir $S        # $S/preload.json
devnet/finality/run.sh up $S
eels/.venv/bin/python frame/lean_signer_e2e.py run --run-dir $S --pqaa-lean <pqaa-lean> --final-tag finalized
devnet/finality/run.sh down $S
```

Each run needs a fresh chain: the test moves the account through its keys. Results and what the run showed:
`docs/lean-recovery-signer.md` §6. Test keys only.
