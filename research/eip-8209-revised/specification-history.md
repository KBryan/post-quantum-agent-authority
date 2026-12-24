# Specification history

Read from GitHub, the forum and eips.ethereum.org at 2026-12-23 02:00 to 02:30 UTC. ethereum/EIPs HEAD: `255a0b12`.
Rows after post #14, and #13026 below, were added on 2026-12-24.

| Date (UTC) | Commit, PR | Author | Reviewer | Change |
|---|---|---|---|---|
| 2026-03-31 | `03c850fa`, #11466 | forshtat | SamWilsn | EIP-8209 added |
| 2026-10-15 | `930003c5`, #12509 | AnkushinDaniil | forshtat | modes 5 and 6, EIP-8141's frame layout |
| 2026-10-16 | `deb8f0d3`, #12532 | forshtat | none (author's own change) | highest base fee; a reveal's caller is `ENTRY_POINT` |
| 2026-10-20 | `cae82202`, #12539 | AnkushinDaniil | forshtat | how a reveal pays without a payer. **The text of our first study** |
| 2026-12-20 14:26 | [post #11](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/11) | KBryan | | our findings, and an offer to draft the change |
| 2026-12-21 08:07 | [post #12](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/12) | alex-forshtat-tbk | | "allowing a PROOF frame in the reveal part is becoming essential in the PQ model! I will be glad to review the changes" |
| 2026-12-21 10:22 | #13000 opened | KBryan | | |
| 2026-12-22 12:01 | **`643ad71e`, [#13000](https://github.com/ethereum/EIPs/pull/13000)** | **KBryan** | forshtat, no comments | **`PROOF` frames in a reveal, and the elided commitment, in one commit** |
| 2026-12-23 02:44 | [post #14](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/14) | KBryan | | we report the `sender` gap and propose the signature hash |
| 2026-12-23 10:13 | [post #15](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/15) | siriusthemaster | | supports the signature hash; a reveal over its reservation should be invalid; wallets should choose their confirmation margin |
| 2026-12-24 06:02 | [#13026](https://github.com/ethereum/EIPs/pull/13026) opened | KBryan | none yet | the commitment becomes `compute_sig_hash(tx)`; a reveal's nonce is not checked |
| 2026-12-24 06:12 | [post #16](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/16) | KBryan | | announces #13026; leaves the reservation and reorganisations to the thread |
| 2026-12-24 11:29 | [post #17](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/17) | siriusthemaster | | supports #13026; repeats both views of post #15 |
| 2026-12-24 12:48 | [post #18](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/18) | KBryan | | the reservation check should be on the maximum charge, before execution; wallets cannot wait for finality, since a commitment expires after block N; asks the author about a longer window or clearer wording, and offers a separate draft |

## Is there a link between our feedback and the revision?

Yes, and it does not rest on timing. The commit's author is KBryan, its pull request cites post #12, and post #12 quotes our request. One
commit (`bd0d4880`, merged as `643ad71e`) introduced both changes. The EIP's text does not mention our study.

So the EIP's authors accepted our wording; they did not reach it separately. The review left no comments.

## Original text, findings, revised text

| Topic | 2026-10-20 | Our finding, 2026-12-20 and 21 | 2026-12-22 |
|---|---|---|---|
| Frames of a reveal | `REVEAL` only | `rotate` needs a proof frame for `HASCLAIM` | may begin with `PROOF` frames |
| Commitment | "`keccak256` hash of the execution payload" | a proof can be stripped or swapped | `keccak256(rlp([elide(frame) for frame in tx.frames]))` |
| Several `REVEAL` frames | one commitment for each | a copy can land some of them | one commitment per transaction |
| Gas of proof frames | not mentioned | must count | inside the 1,000,000 |
| `sender`, `nonce` | not mentioned | noted as unauthenticated, thought harmless | not mentioned. **Harmful: [findings.md](findings.md) §1** |

## Published page and open changes

- **eips.ethereum.org** carried the revised text when read (built 2026-12-23 02:06 UTC). It does not differ from HEAD in the parts checked.
- **[#12869](https://github.com/ethereum/EIPs/pull/12869), open:** moves `COMMIT` and `REVEAL` to modes 6 and 7, because EIP-8288 also uses 5. It would change
  every commitment, since the hash covers the mode.
- **[#12845](https://github.com/ethereum/EIPs/pull/12845), open, head `be55bc25`:** makes the commitment a 40-byte `hash_tree_root` of the frames, and sets a reveal
  receipt's `payer` to the zero address. It also leaves `sender` out.
- **[#13026](https://github.com/ethereum/EIPs/pull/13026), open, head `fa53667b`:** our fix for the gap of §1. No reviews as of 2026-12-24.
