# Who can see what

"Public" means anyone; "no" means that nothing published shows it. From the text and the bytes of the transactions (CR-01, EN-05, EN-06).
A real network was not observed.

| | 1 Before the commit | 2 Commit in the mempool | 3 Commit in block N-1 | 4 Reveal in the mempool | 5 After block N |
|---|---|---|---|---|---|
| Account | public, but not that it will act | no | no | **public** | public |
| Sponsor | no | **public** | public | public | public |
| Current operational key | public: storage | public | public | public | public, retired |
| Recovery key | public: the account's code | public | public | public | public |
| Replacement key | no | no | no | **public** | public |
| Rotation calldata | no | no | no | **public** | public |
| Proof claims | no | no | no | **public** | public |
| Proof bytes | no | no | no | **public** | public |
| Gas needed | no | at most 1,000,000 per commitment | same | **public** | public |
| Commitment hash | no | **public** | public | public | public |
| Outcome | no | no | no | anyone can simulate it | public |

The owner can give the sponsor the hash alone. The sponsor then knows as little as everyone else, and pays blind.

## Is the rotation hidden until its place is fixed?

**Until the reveal is broadcast, yes.** After that it depends on block N-1 staying in the chain and on block N including the reveal. When both hold, no ordinary
transaction can come before the rotation, and the retired key fails right after it (CR-04).

## What remains exposed

- **Who pays.** A sponsor known to serve one account gives it away.
- **That something is coming.** A thief who guesses can empty the account in block N-1 (CR-04, third case).
- **Guessing.** The hash has no salt. Everything but the new key is public or guessable: with the new key known, 3,600 tries at the deadline found the commitment (EN-06).
  Use a fresh key and show it to nobody.

## Order, reorganisation, liveness

- **If block N-1 is replaced after the reveal was sent,** the commitment is gone and the thief is warned. In the test the thief's transfer came first
  (EN-05). The recovery signature stays valid, so anyone can still send the rotation in public.
- **The text says revealing carries no risk "once block N-1 is confirmed"**, but the reveal is due two seconds into slot N, when block N-1 is not final.
- **An altered copy** can use up the commitment: [findings.md](findings.md) §1.
- **A builder that drops the reveal** exposes it and burns the escrow. Only the attesters' rule prevents that, and nothing here tests it.
- **A missed slot** keeps the commitment alive, but not the signature's deadline (CR-11).
