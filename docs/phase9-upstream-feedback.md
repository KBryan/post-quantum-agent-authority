# Phase 9: upstream feedback (#12845 and #12991 posted; #12974 draft held)

Stage 8. The owner decides whether and when to post.

- **#12845:** posted on the owner's instruction on 2026-12-19 at 01:39 UTC as
  [issuecomment-7858569262](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7858569262).
  The text is in §2a. Etan answered, and a second comment was posted on the owner's instruction at 2026-12-19T20:38:20Z as
  [issuecomment-7874316317](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7874316317). The text is in §6.
- **#12974:** the draft (§3) is held and has not been posted.
- **#12991:** posted on the owner's instruction at 2026-12-19T18:39:56Z as
  [issuecomment-7872630867](https://github.com/ethereum/EIPs/pull/12991#issuecomment-7872630867). The text is in §5.

No pull request was opened upstream, and no contributor was contacted by any other route.

Report: [`phase9-report.md`](phase9-report.md). Threads read (read-only) on 2026-12-18 at about
21:00 UTC:
- **EIPs #12845:** head `63e36f07`, open. The last items are the owner's hash-width question
  (12-10), Etan's answer (12-17), and Ben Adams's review 6409573710 (12-18), which asks what a wallet
  tracks when a proof is replaced.
- **EIPs #12974:** head `8fa14ad8`. It is a **draft** by lightclient with no comments.

## 1. Brief: what is fed back, and where

| Point | Evidence | Goes to |
|---|---|---|
| Independent reproduction of the identity vectors: 90/90 (#12845), 60/60 (master), 48/48 (#12974) | [TEST] `frame/txid.py`, `identity_vectors.py` | #12845; #12974 |
| Proof-only changes keep the signature hash and the signed message, and change #12845's (and master's) tx hash. Under #12974 they keep the tx hash, including an invalid variant | [TEST] 25-case matrix | #12845; #12974 |
| Neither identifier tells a stateful signer that a one-time key is unused. Releasing a key on a lookup miss breaks one-time use under every identifier. The binding rule holds under all of them | [MC], bounded | #12845 |
| What a wallet can conclude from a hit or a miss, per identifier | [MC] `PR_Infer_*`; [TEST] Nethermind R2 | #12845, as the answer to Ben's question |
| For LMS, only the key holder can make a second valid proof of a claim, and doing so spends a one-time key. Re-signing with a fresh randomiser is OTS reuse | [TEST] cases 2, 2c | #12845, with a question on the Proof Malleability text |
| Under #12974, JSON-RPC exposes no hash that names the included proof | [SPEC] | #12974 |

**Held back** (owner's call; the evidence is in `phase9-measurements.md`):
- **Master's mempool and LMS.** At `MAX_VERIFY_GAS = 100,000`, LMS proof frames are admitted only from
  a wallet that counts chain hashes before signing. This is about master, not about either PR. It is a
  candidate for the Magicians thread.
- **The claim format.** EELS #4209's plan to remove variable-length claims would affect design D. It
  is not a question for these PRs.
- **Nethermind agreement.** It holds for an open client PR at one commit, so it is cited only as
  supporting evidence.

**Recommendation.**
- **#12845:** post §2 when the owner chooses. It answers an open review question, and it stays valid
  whichever identifier is chosen.
- **#12974:** hold §3 until the PR leaves draft, or fold its question into §2 if #12974 is closed in
  favour of #12845.

## 2. Draft comment for EIPs #12845 (as drafted, superseded by §2a)

> Following up on @benaadams's question in his review, about what a wallet tracks when a proof is
> replaced. Thanks @etan-status for the hash-width answer above. We looked at it from the side of a
> stateful hash-based signer (LMS, RFC 8554) behind a proof frame. Everything below is pinned at
> [`PIN`](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/docs/phase9-report.md).
>
> **Reproduced.** An independent implementation, using hashlib only and no remerkleable, matches
> every field of the transaction-hash vectors:
> - at `63e36f07`: 90/90, including the raw serialization and the partial reconstruction;
> - master's at `d2bd6d42`: 60/60;
> - #12974's at `8fa14ad8`: 48/48.
>
> The script and output are
> [`txid.py`](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/frame/txid.py) and
> [`upstream-crosscheck.csv`](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/frame/results/phase9-identity/upstream-crosscheck.csv).
>
> **Executed.** We ran 25 variants of one transaction from an LMS account, each changing one thing
> ([matrix](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/docs/phase9-proof-replacement.md#3-the-replacement-matrix-test)).
> They ran on master's rules: EELS #4209 with #12958 patched in, and all identities were computed for
> this PR as well. Every proof-only change kept the signature hash and the signed message, and changed
> this PR's transaction hash, as on master. The changes covered:
> - a second valid proof from another one-time key;
> - two proofs swapped;
> - a corrupted proof.
>
> Under #12974's identifier, all of them kept the transaction hash, including the invalid one.
>
> **For a stateful signer, neither identifier is evidence that a one-time key is unused.** We checked
> this in a bounded TLA+ model
> ([results](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/tla/results/PR_SUMMARY.md)).
> - **Releasing on a miss fails.** Suppose a signer releases a key when a lookup of its transaction
>   misses. It then signs two messages with one key, under master's, this PR's and #12974's
>   identifiers. No relayer is needed, only two payloads competing for one nonce.
> - **Binding first holds.** Suppose a signer binds each key durably to its message before the
>   signature leaves, and never releases it. It keeps one-time use under all of them.
>
> So the choice Ben raises doesn't affect signer safety. What it changes is what a wallet can
> conclude:
>
> | | master / this PR | #12974 / Ben's suggestion |
> |---|---|---|
> | lookup hits | this exact proof was included | this payload was included, with some proof of these lengths |
> | lookup misses, nonce used | another transaction took the nonce, possibly this payload with another proof | another payload took the nonce |
>
> In both columns a wallet has to resolve a miss by `(sender, nonce)`.
>
> **One more stateful point, on Proof Malleability.** For LMS, only the key holder can make a second
> valid proof of a claim, and doing so spends a one-time key. A signer can also re-sign an unchanged
> message on the same key with a fresh randomizer, which RFC 8554's random `C` allows. That reuses the
> one-time key. We executed this: both proofs were valid, and both were included in separate blocks
> (case 2c).
>
> Questions:
> 1. Whichever identifier this PR settles on, could the Transaction Hash section say what a lookup
>    miss means once the nonce has been used? Under the current text it doesn't show that the payload
>    was left out.
> 2. Would a non-normative sentence in Proof Malleability be welcome? For example: "A stateful signer
>    must not infer from a transaction hash that a one-time key is unused, and must not re-sign a
>    message with a fresh randomizer."
> 3. We'll re-run the vectors after the re-base onto merged EIP-8526. Is the re-base expected to change
>    the transaction-root layout (payload root beside proofs root) beyond the hasher?
>
> The model results hold within bounds and are not proofs. Strong unforgeability of LMS against
> third parties is assumed, not shown.

About 570 words. Links resolve only after the branch is pushed (§4).

## 2a. Comment as posted on EIPs #12845

Posted 2026-12-19 01:39 UTC by KBryan:
[issuecomment-7858569262](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7858569262).
The checks in §4 were re-run just before posting.

**Changes from the §2 draft:**
- **Head.** #12845 had moved from `63e36f07` to `28729d6a`, through two merges of master. The
  vectors file there is byte-identical to the pinned copy: sha256 `5acb5229…79fe` for both.
  `frame/identity_vectors.py` was re-run and gave 90/90, 60/60 and 48/48, identical to the committed
  `upstream-crosscheck.csv`. The comment quotes `28729d6a`.
- **Question 3.** The branch now includes merged EIP-8526, while the vectors are unchanged. The
  question asks whether the transaction-root layout changes when the frame transaction text moves to
  EIP-8526.
- **Links.** `PIN` is now `6112dac98e3719a1c09da1f04b0171fce9ab9e3d`, the merge of PR #153. All five
  linked files resolve at that commit.
- **Line breaks.** Hard-wrapped lines were joined, because GitHub renders single newlines in comments.

The text below is the comment body as GitHub returns it, byte for byte:

```markdown
Following up on @benaadams's question in his review, about what a wallet tracks when a proof is replaced. Thanks @etan-status for the hash-width answer above. We looked at it from the side of a stateful hash-based signer (LMS, RFC 8554) behind a proof frame. Everything below is pinned at [`6112dac`](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/docs/phase9-report.md).

**Reproduced.** An independent implementation, using hashlib only and no remerkleable, matches every field of the transaction-hash vectors:
- at `28729d6a` (the vectors are unchanged since `63e36f07`): 90/90, including the raw serialization and the partial reconstruction;
- master's at `d2bd6d42`: 60/60;
- #12974's at `8fa14ad8`: 48/48.

The script and output are [`txid.py`](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/frame/txid.py) and [`upstream-crosscheck.csv`](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/frame/results/phase9-identity/upstream-crosscheck.csv).

**Executed.** We ran 25 variants of one transaction from an LMS account, each changing one thing ([matrix](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/docs/phase9-proof-replacement.md#3-the-replacement-matrix-test)). They ran on master's rules: EELS #4209 with #12958 patched in, and all identities were computed for this PR as well. Every proof-only change kept the signature hash and the signed message, and changed this PR's transaction hash, as on master. The changes covered:
- a second valid proof from another one-time key;
- two proofs swapped;
- a corrupted proof.

Under #12974's identifier, all of them kept the transaction hash, including the invalid one.

**For a stateful signer, neither identifier is evidence that a one-time key is unused.** We checked this in a bounded TLA+ model ([results](https://github.com/KBryan/post-quantum-agent-authority/blob/6112dac98e3719a1c09da1f04b0171fce9ab9e3d/tla/results/PR_SUMMARY.md)).
- **Releasing on a miss fails.** Suppose a signer releases a key when a lookup of its transaction misses. It then signs two messages with one key, under master's, this PR's and #12974's identifiers. No relayer is needed, only two payloads competing for one nonce.
- **Binding first holds.** Suppose a signer binds each key durably to its message before the signature leaves, and never releases it. It keeps one-time use under all of them.

So the choice Ben raises doesn't affect signer safety. What it changes is what a wallet can conclude:

| | master / this PR | #12974 / Ben's suggestion |
|---|---|---|
| lookup hits | this exact proof was included | this payload was included, with some proof of these lengths |
| lookup misses, nonce used | another transaction took the nonce, possibly this payload with another proof | another payload took the nonce |

In both columns a wallet has to resolve a miss by `(sender, nonce)`.

**One more stateful point, on Proof Malleability.** For LMS, only the key holder can make a second valid proof of a claim, and doing so spends a one-time key. A signer can also re-sign an unchanged message on the same key with a fresh randomizer, which RFC 8554's random `C` allows. That reuses the one-time key. We executed this: both proofs were valid, and both were included in separate blocks (case 2c).

Questions:
1. Whichever identifier this PR settles on, could the Transaction Hash section say what a lookup miss means once the nonce has been used? Under the current text it doesn't show that the payload was left out.
2. Would a non-normative sentence in Proof Malleability be welcome? For example: "A stateful signer must not infer from a transaction hash that a one-time key is unused, and must not re-sign a message with a fresh randomizer."
3. The branch now carries merged EIP-8526, and the vectors are unchanged. When the frame transaction text moves to it, is the transaction-root layout (payload root beside proofs root) expected to change beyond the hasher? We'll re-run the vectors then.

The model results hold within bounds and are not proofs. Strong unforgeability of LMS against third parties is assumed, not shown.
```

## 3. Draft comment for EIPs #12974 (hold while it is a draft)

> Two data points from the stateful-signer side, for when this is ready for review.
> - **Vectors.** An independent implementation matches the vectors at `8fa14ad8`, 48/48 fields
>   ([csv](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/frame/results/phase9-identity/upstream-crosscheck.csv)).
> - **Executed.** These ran on master's rules with an LMS account
>   ([matrix](https://github.com/KBryan/post-quantum-agent-authority/blob/PIN/docs/phase9-proof-replacement.md#3-the-replacement-matrix-test)).
>   Every variant that differs only in a proof keeps this PR's transaction hash, and a corrupted proof
>   does too. That is as the Networking rationale says, and it is why announcing by the full hash
>   matters.
> - **Model.** In a bounded TLA+ model, signer safety doesn't depend on the identifier. A signer that
>   frees a one-time key when a lookup misses breaks one-time use under this PR's identifier, as under
>   master's (`PR_Rpc_A_74`). This PR therefore needs nothing extra for stateful signers.
>
> The difference falls on applications. A receipt no longer says which proof was included, and
> JSON-RPC exposes only the transaction hash.
>
> Question: an application may need to know which proof was included, for example to audit which
> one-time key signed. Is reading the block the intended route, or would you consider exposing the
> full hash on transaction objects returned by RPC?

About 180 words.

## 4. Before posting (checklist for the owner; applied to #12845 on 2026-12-19, see §2a)

1. **Push the branch** (or merge it), so the evidence is public. Replace every `PIN` with that commit's
   hash. Every link must use a commit, not a branch.
2. **Re-check the heads.** These are #12845 `63e36f07`, #12974 `8fa14ad8` and master `d2bd6d42`. If
   any has moved, re-run `frame/identity_vectors.py` against the new vectors before quoting 90/90 or
   48/48.
3. **Re-read the threads.** If #12845 has been re-based onto merged EIP-8526, drop question 3. Instead,
   either quote the re-run, or say the vectors were not yet re-run.
4. **Leave out** "first", "novel" or any priority claim, and any security claim stronger than the
   labels in [`assurance-ledger.md`](assurance-ledger.md) §8a.
5. **No tool or AI attribution** in the comment (repository rule).

## 5. Comment as posted on EIPs #12991

Posted 2026-12-19T18:39:56Z by KBryan: [issuecomment-7872630867](https://github.com/ethereum/EIPs/pull/12991#issuecomment-7872630867), against head `4e6d4ef7`, a draft by
lightclient with no comments then. The link is pinned to `2134c16`.

```markdown
I think removing sponsors leaves one case without a good answer: recovering an account after it's been robbed.

If the main key is stolen, the thief empties the account. The owner still has a recovery key, but there's no ETH left to pay for the key change. Send some in, and the thief can spend it first. So someone else has to pay.

We tried this on EELS and Nethermind, before proof frames. With no balance, the key change is rejected. With an EOA paying, it goes through ([details](https://github.com/KBryan/post-quantum-agent-authority/blob/2134c161982610f164a743ec495cb6b9793727cc/frame/ROTATION.md)). Our test used LMS, which is over the 100k limit, but you'd hit the same problem with any signature scheme.

Under this draft, the owner would need a private route to a builder while racing the thief.

I see why you don't want one payer to be able to invalidate many transactions. Maybe limiting each payer to one pending transaction is enough, if the payer has no code and uses a protocol verifier? We haven't tested that, but I'm happy to if it would help. I may also be missing a reason it doesn't work.

If it's better left for later, a short note in the mempool section would help wallet authors plan for it.
```

**Notes:**
- The test is `drained_rotation_eoa_sponsored` (EELS and Nethermind, EIP-8141 `dc5d5fa6`). It declared 290,000 gas of
  validation, under Nethermind's 300,000 default.
- "Any signature scheme" is reasoning, not a test: the missing balance does not depend on the scheme. No leanSPHINCS
  recovery was run.
- The comment offers to test the narrower payer rule. That is open work if the authors ask for it.
- Not mentioned: LMS through a contract verifier would be excluded too, which the draft intends; and our accounts refuse
  plain transfers, which is our design.

**Correction to both comments, not posted.** We wrote that under this draft the owner "would need a private route to a
builder", and that the draft "removes that path". That holds only when the account itself must be the sender. If the
sponsor is the sender and the account tests the recovery proof with `HASCLAIM`, the transaction fits the draft's rules:
go-ethereum #36447 admits it, and it changes the key [TEST]
([results](../frame/results/sponsor-sender/README.md)). An account has to be written for this; ours is not yet.

The owner decided on 2026-12-19 to hold the correction, because we are the only ones commenting on #12991. Reconsider if
someone replies there, or if the draft is about to merge. Held draft:

```markdown
A correction to my comments above. I said a drained account would need a private route under this draft. That's only true if the account has to be the sender.

If the sponsor sends the transaction and the account checks the recovery proof with `HASCLAIM`, it fits your rules. We tried it against the pool in go-ethereum #36447: it was admitted, and the key change went through. The account has to be written to allow this, so a short note for wallet authors could still help. I no longer think this case needs an exception.
```

## 6. Second comment as posted on EIPs #12845

Posted 2026-12-19T20:38:20Z by KBryan: [issuecomment-7874316317](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7874316317),
against head `0bbcebe8`. It answers [Etan's reply](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7873918120)
to our three questions, which also asked for feedback on the SSZ types.

```markdown
Thanks, this helps a lot. With the hash covering only the payload, swapping a proof no longer makes a transaction look like it went missing. That was our main worry.

We ran our own code against the new vectors at `0bbcebe8`, including the `partial` one, and everything matches.

One small thing on lookup misses: the nonce may also have been used by a different transaction. That's the case a wallet has to watch for.

On the types, I like having the proofs next to the payload. You can drop or swap one without touching what was signed.

The bit I wasn't sure about is the proof length sitting at the end of `data`, after the claim. Anyone who wants to prove which key was used has to parse `data` to find it. Would a separate proof frame type be cleaner, with the verifier, key, message and proof length as their own fields? You may have already tried that and dropped it for a reason. It could also wait, since the union leaves room to add it later.
```

**Notes:**
- "Everything matches" means the transaction vectors: roots, hashes, resolved claims and the `partial` vector. The
  receipt root was not checked.
- The separate proof frame type is a question, not a request. An earlier head of the PR had one.

**Answer.** Etan [replied](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7874395944) at 2026-12-19T20:43:58Z:
- `ProofFrame` was in the first commit and "would indeed make it easier to reason about", but a reviewer
  [preferred a single frame type](https://github.com/ethereum/EIPs/pull/12845#discussion_r4851022993).
- A nonce used by a different transaction is already possible today with RLP.

The owner decided on 2026-12-19 not to reply, and to leave the frame type to Etan and lightclient.

**Corrections to the comment, not posted.** We measured the layouts afterwards [TEST]
([results](../frame/results/frame-layout-12845/README.md)):
- "Has to parse `data`" overstates the cost. The key starts at byte 2, and proving a 32-byte key takes 560 bytes in the
  current layout against 600 in the original `ProofFrame`, adapted to today's claims. What a separate type gives is
  clarity: today a verifier must also check `mode == PROOF`.
- "It could also wait" understates the cost. A later proof frame type would change the signature hash of every
  transaction with a proof frame, so it needs a fork and a change in wallets, clients and proof verifiers.
