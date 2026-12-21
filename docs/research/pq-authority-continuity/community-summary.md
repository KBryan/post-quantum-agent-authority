# Moving an Ethereum account to post-quantum keys: what survives?

*An accessible summary of a research study. Draft for review; not published.*

Ethereum accounts today are controlled by ECDSA keys, which a large enough quantum computer could break. The
proposals for the Hegotá upgrade (EIP-8141 frame transactions with its "set-delegate" step) let an existing
account switch to a post-quantum key — here leanSPHINCS — **without changing its address**.

We tried it end to end on the devnet specification, with tokens, NFTs, an ENS name, and two agent standards
(ERC-8001 for multi-party agreements, ERC-8107 for trust between ENS names). Here is what we found.

**What survives the switch**
- The address, ETH, tokens and NFTs. Nothing moves.
- Approvals you gave (token allowances, NFT operator rights). They keep working — for whoever holds them.
- Your ENS name.
- Agreements and trust already recorded on-chain.

**What stops working**
- Your old key can no longer send transactions for the account. This part is permanent.
- Signatures you made with the old key but never submitted — a token "permit", an agreement, a trust statement — are
  refused afterwards. *Submit or cancel them before you switch.*

**The catch: EIP-8151**
Many contracts check signatures with `ecrecover`. Only a separate proposal, EIP-8151, makes `ecrecover` refuse a
retired key. It is under consideration but not scheduled. Without it, someone who breaks your old key could still
sign token permits for your account. We confirmed both outcomes. And even with EIP-8151, contracts that accept your
old key through the new "claim" mechanism (for example a paymaster you deposited in) keep accepting it — withdraw
first.

**Recovery with an empty wallet**
If your post-quantum key is stolen, a separate recovery key can install a new one. The account does not need any
ETH: a friend or service can send the recovery transaction and pay for it, without being able to choose your new key.

**But recovery does not undo the past**
Anything the thief signed on-chain before you recovered — agreeing to a coordination, vouching for someone — stays
recorded. ERC-8001 has no "withdraw my consent" function; ERC-8107 lets you revoke trust, but only by hand. To the
chain, a recovery looks exactly like a routine key change.

**Cost**
On the devnet, switching costs about 1.1 M gas once, and each post-quantum transaction about 390 k gas — mostly
for carrying the 5.7 kB signature.

**Bottom line**
The account itself makes the move cleanly. What needs attention is everything *around* the account: EIP-8151, how
wallets handle old keys, and how applications treat consent and trust recorded before a compromise.
