# EIP-8585 thread comment (posted)

Posted 2027-01-01 as [Ethereum Magicians 30949/12](https://ethereum-magicians.org/t/30949/12). Text as posted:

> I think I found a case where a retired ECDSA key starts working again.
>
> `ECRECOVER` ignores the old key only while the account "is an EOA". If the account later moves to a smart wallet (`0xef0101` code), that's no longer true, and its old ECDSA signatures are accepted again unless EIP-8151 is active.
>
> I added EIP-8585 to EELS, based on my own reading of the text, and tried it with a `permit` signed before `setKey`. It was refused at first, then accepted after the move, and the tokens could be transferred. The old key still can't send transactions.
>
> Dropping "and is an EOA" fixed it in my tests, with no change for accounts that stay EOAs. Is there a reason for that condition that I'm missing?
>
> Patch and results: https://github.com/KBryan/post-quantum-agent-authority/tree/d50bb5a95da2978ada0f7b12bdb0b2be9b0c6787/frame/results/eip8585-codeless
