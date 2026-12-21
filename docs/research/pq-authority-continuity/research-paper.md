# Authority continuity under post-quantum account migration on Ethereum

*Draft research paper, 2026-12-20. Not submitted or published.*

**Disclosure.** The repository's author co-authored ERC-8001 and ERC-8107, which serve here as case studies.

## Abstract

EIP-8141's set-delegate operation lets an Ethereum account replace ECDSA with a post-quantum wallet while keeping
its address. We ask which parts of an account's on-chain relationships survive that change and its sequels —
rotation and recovery — and on what layer each guarantee rests. We model account state as
`S = (A, B, D, K, R, I, T, C, N)`, define a continuity predicate per component, and test them on the unmodified
Hegotá devnet-0 execution specification with a leanSPHINCS wallet, token contracts, ENS, and the ERC-8001 and
ERC-8107 reference implementations. Twenty-three test chains with 174 self-checked application outcomes replay
identically on an independent client. A counterfactual covers the absence of EIP-8151, and a bounded TLA+ model
checks 14 safety and 3 liveness properties, with each safeguard shown necessary. Address, assets, permissions,
identity, recorded consent and recorded trust are preserved. Protocol-level retirement of ECDSA is permanent, but
application-level retirement depends on EIP-8151, which is not scheduled, and secp256k1 claims remain usable in
either case. Zero-ETH recovery works with a sponsor, but consent a thief recorded survives it. Post-quantum cost
on the devnet is dominated by proof bytes.

## 1. Introduction

Post-quantum migration plans for Ethereum accounts usually ask whether *the account* can change key. Applications
see more than the key: allowances, signatures waiting to be submitted, recorded agreements, trust attached to names.
None of these is defined in terms of the key, and none is touched by an account-level migration. Whether that is
desirable depends on the case: an honest migration should carry them; a recovery from theft perhaps should not.
This paper separates the two and measures them.

## 2. Model

Section 3 of [authority-model.md](authority-model.md) gives the predicates. The central distinction is between
*address continuity* (`A' = A`) and *authority continuity* (the set of parties able to act for `A` is the intended
one). The first holds for every transition; the second depends on three layers: the protocol (what the ECDSA key
can still do), the wallet (which post-quantum keys sign) and each application (which signature path it trusts).
Identity, trust and consent continuity are similar but are decided by ENS governance and application rules.

## 3. Method

Unmodified EELS `devnets/hegota/0` (`f3ca78c8`) fills blockchain fixtures; every application outcome is captured in
a probe contract's storage and pinned in the post-state, so a fixture checks itself on any client. Inverting each
of the 174 expectations made the fill fail with a storage mismatch in every case. The fixtures replay on geth
(`lightclient/go-ethereum` `52f72c8`). Foundry simulates the absence of EIP-8151. TLC checks a bounded model with
switches for each protocol and policy safeguard ([research-methodology.md](research-methodology.md)).

## 4. Results

**Migration** is one frame transaction: a secp256k1 claim authorises set-delegate, two leanSPHINCS claims prove
possession of the operational and recovery keys, and set-delegate and wallet set-up form an atomic batch
(1,100,118 gas; 1,112,662 if a sponsor pays for an empty account).

**Legacy compatibility** splits five ways (table in [legacy-compatibility.md](legacy-compatibility.md)): protocol
transaction authority ends; account-level validation becomes the wallet's ERC-1271; application acceptance depends
on the code path and on EIP-8151; on-chain permissions persist; historical records persist. Without EIP-8151,
permit, raw `ecrecover` and ERC-8107's mandatory ECDSA-first check accept the retired key. With it they refuse it,
but a contract testing secp256k1 claims through `HASCLAIM` still accepts it, as EIP-8141 states.

**Consent (ERC-8001).** Recorded acceptances survive migration, rotation and recovery; unsubmitted ECDSA acceptances
die at migration; unsubmitted post-quantum acceptances with a rotated-out key are refused by the wallet. Consent
recorded by a thief survives recovery and is executed once the others accept. The standard has no retraction.
Mixed participants (EOA, post-quantum, recovered, ERC-1271, EIP-7702) coordinate under the errata; the Final
reference refuses EIP-7702 EOAs whose delegate lacks ERC-1271.

**Trust (ERC-8107).** Records survive every key change. A coordinator gate evaluated at execution rejects expired or
revoked trust and changed address records, and admits the account after a parent reassigns its name: trust follows
the name and its address record, not the controller, as the standard intends.

**Recovery.** A sponsor-sent rotation, authorised by the recovery key over the epoch, new key and deadline, restores
control without the account holding ETH or using its nonce. Without a sponsor, recovery never completes.

**Formal model.** All 14 safety properties hold under the design. Removing EIP-8151 or adding a claim consumer
breaks legacy retirement; removing atomicity locks the account; removing the epoch allows reinstatement; letting
the operational key rotate hands the account to its thief; evaluating trust only at proposal executes on stale
trust; omitting the registration check lets trust pass to a re-registration; breaking ECDSA before migration lets
the attacker take the account. The thief-consent property fails under ERC-8001's rules and holds with epoch-bound
consent ([formal-verification.md](formal-verification.md)).

**Cost.** A post-quantum transfer costs 389,664 gas on the devnet against 48,671 for a default-code frame transfer;
85% is intrinsic gas for the 5,746-byte proof, 5% verification ([economic-analysis.md](economic-analysis.md)).

## 5. Discussion

The account-level mechanism works as specified. The open questions are at the edges: a protocol dependency not
yet scheduled (EIP-8151), residual claim authority that the specification already flags, and application records
that cannot distinguish an honest key change from recovery after compromise. For the two agent standards, ERC-8001
needs no amendment for post-quantum accounts but offers no way to withdraw compromised consent; ERC-8107 would
benefit from restricting its ECDSA-first rule to accounts whose code is empty or an EIP-7702 indicator. Most
remaining risk is best handled by wallet guidance rather than new standards
([standards-gap-analysis.md](standards-gap-analysis.md)).

## 6. Limitations

devnet-0 predates the EIP-8141 text read; gas is not transferable. Two clients; no mempool; ENS stand-in; one wallet;
bounded model ([limitations.md](limitations.md)).

## 7. Conclusion

Address continuity does not imply authority continuity, and neither implies that an account's past commitments
remain the owner's. A post-quantum migration on Ethereum preserves everything keyed by address; whether it also ends
everything keyed by the old signature depends on EIP-8151, and whether recovery ends what a thief committed to depends
on application policy.
