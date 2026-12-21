<!-- DRAFTS for human review. None has been posted. Each is short and self-contained. -->

# Draft GitHub comments

## 1. ethereum/EIPs — EIP-8081 (Hegotá meta): EIP-7851 status

> EIP-8081 lists EIP-7851 under *Declined for Inclusion*, but EIP-8141 (SFI) has `requires: … 7851`, and its
> set-delegate operation "gives `tx.sender` an ECDSA-disabled delegation, as defined in EIP-7851". devnet-0
> (`devnets/hegota/0`) implements both set-delegate and `SETSELFDELEGATE`.
>
> Could the meta EIP state whether the `0xef0101` indicator and its validation rule ship through EIP-8141 while the
> `SETSELFDELEGATE` instruction does not (or both)? Wallet authors need to know whether a migrated account can ever
> change its delegate.

## 2. ethereum/EIPs — EIP-8151: interaction with set-delegate

> We tested EIP-8141's set-delegate end to end on devnet-0 with application contracts. With EIP-8151, ERC-2612
> `permit`, raw `ecrecover` checks and ECDSA-first signature checkers refuse the retired key, including signatures
> made before migration. In a simulation without EIP-8151 all three accept it, so a broken key could still grant
> allowances over the migrated account's tokens. EIP-8141 already says this ("Without EIP-8151, these signatures
> stay valid, also for anyone who breaks the key").
>
> Data point for the CFI/SFI discussion: without EIP-8151, set-delegate retires the key for transactions only.
> Fixtures and the counterfactual are at `<link>`.

## 3. ethereum/ERCs — ERC-8107 (in Review): ECDSA-first rule and ECDSA-disabled accounts

> *Signature Authority* requires ECDSA before ERC-1271, for EIP-7702 EOAs. For an account whose code is the
> EIP-7851 indicator `0xef0101 ‖ wallet` (after EIP-8141 set-delegate), this lets the retired key keep attesting
> whenever EIP-8151 is not active.
>
> Proposed: attempt ECDSA only when the controller's code is empty or exactly `0xef0100 ‖ address`; otherwise use
> ERC-1271 alone. This matches EIP-8151's code classes and the ERC-8001 errata (ERCs#2258). Plain and EIP-7702 EOAs
> are unaffected. Cost: one code read.

## 4. ethereum/EIPs — EIP-8209: no new comment

The two findings (proof frames in reveals; commitment over all frames) were already posted on Ethereum Magicians
(28105/11). This study re-ran that experiment with identical results; no further comment is proposed.
