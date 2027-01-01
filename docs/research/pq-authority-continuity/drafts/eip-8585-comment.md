# Draft: EIP-8585 thread (Ethereum Magicians 30949). NOT POSTED

> I think a retired ECDSA key can come back in one case. `ECRECOVER` returns empty output "if `signer` has a keystore
> record and is an EOA". If the account later moves to `0xef0101` code, through EIP-8141's set-delegate operation or a
> delegate that runs `SETSELFDELEGATE`, it is no longer an EOA. `ECRECOVER` then returns it for its old ECDSA
> signatures again, unless EIP-8151 is active. EIP-8585 does not require EIP-8151.
>
> I tested this by adding EIP-8585 to EELS devnet-0. It is my reading of the text, not a client team's. A `permit`
> signed before `setKey` is refused while the account is codeless. After the move, the same `permit` is accepted and
> the tokens can be transferred. With EIP-8151 active it stays refused. The old key does not get transactions or 7702
> authorizations back, since those rules look only at the record.
>
> Dropping "and is an EOA" from that sentence fixes it, and I saw no change for accounts that stay EOAs. As far as I
> can tell, `0xef0101` is the only way an account with a record stops being an EOA, so the condition has no other effect.
> It would also save the account access. Is there a case the condition is there for?
>
> Patch, tests and results: LINK

Before posting: replace LINK with the merged commit, and check that the EIP's sentence has not changed.
