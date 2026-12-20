# On-chain agent: confirmed facts

Ticket 1 of [the plan](../specs/onchain-agent-openrouter.md), **in progress**. This file records what was checked about
Lit Protocol on 2026-12-20. The normative rules, report format and threat analysis are still to be written here.

Nothing is deployed, and no Lit account exists. Evidence tags are those of [assurance-ledger.md](assurance-ledger.md).

**Result so far: continue with Lit, provisionally.** No check rules Lit out, but three parts of the plan had to change (below), and
four checks need a Lit account.

## What was inspected

The running API release is v1.1.23. Its two Lit-built images are signed by Lit's GitHub workflow at commit
`e1b895227cfa88f01a058d722a4417ce88aa13f3`, which is the commit tagged v1.1.23 [TEST: `cosign verify`]. Source claims below are
about that commit. Lit Triggers is a separate hosted service. It publishes no version, so claims about it assume
that it runs the same source [ASSUMED].

## Checks that can block Lit

| Check | Result | Evidence |
|---|---|---|
| `fetch` ends TLS inside the enclave | Yes, from source. The runtime makes the connection itself, with certificate checks on, in a container of the attested release | [INSP] |
| Another account cannot decrypt with our vault | Yes, in the contract and from source. Lit's 12 permission tests pass at v1.1.23, including one for this case. The server also checks that the derived key matches the vault | [TEST] contract, [INSP] server |
| The same, on the live service with two accounts | Not tested | Needs a Lit account |
| The OpenRouter key never has to be sent in plaintext | Yes, by design: it can be encrypted to an action's own key first. Not run | [SPEC], needs a Lit account |
| An action can refuse redirects | Documented (`redirect: "error"`); not run | [SPEC], needs a Lit account |
| An action can reach OpenRouter and two Sepolia providers | Not tested from Lit | Needs a Lit account |

## Other facts

| Fact | Value | Evidence |
|---|---|---|
| Release approved on Base | `allowedComposeHashes` is true for the running hash `0x53dcf787…951c3a`, which also matches the published configuration | [TEST], block 72942048 |
| Who approves releases and rules | One Safe, 2 of 4 signers, owns both contracts. A separate Phala Safe, 2 of 3, owns the key service contract | [TEST] |
| Hostname | `api2.chipotle.litprotocol.com`. The old one is retired on 2026-12-31 | [SPEC] |
| Limits | 15 minutes, 64 MB, 50 fetches, 10 key requests, 1 MB response | [TEST], live configuration |
| Price | $0.01 per second, $5 minimum top-up | [SPEC] |
| CID before the first run | Yes. A public endpoint computes it from the source, with no account | [TEST] |
| Wallet address before the first run | Yes, but only from inside another action | [SPEC], needs a Lit account |
| Lit Triggers: attempts | 3 in total, not 3 retries after the first | [INSP] |
| Lit Triggers: timeout | 30 seconds per attempt. A timeout counts as a temporary failure and is retried | [INSP] |
| Licence | No licence file. Some packages declare Apache-2.0, and the runtime and examples mostly declare none | [INSP] |
| Independent audit | None found in the documentation or repository | [INSP] |
| Sepolia providers | `ethereum-sepolia-rpc.publicnode.com` and `sepolia.drpc.org` both serve finalized blocks | [TEST], from this computer |
| CRE forwarder on Sepolia | Code exists at `0xF8344CFd5c43616a4366C34E3EEE75af79a74482`, the address in CRE's directory | [TEST] |

The attestation itself (the AMD evidence, and the binding of the TLS certificate to it) was **not** verified.

## Changes to the plan

1. **The run must finish within 25 seconds.** The plan allowed 80 seconds for inference alone. Lit Triggers gives up after 30
   and tries again, while the first attempt may still be running. The contract would still accept only one decision,
   but one scheduled run could pay for inference three times. The model must therefore be fast enough.
2. **The OpenRouter key is encrypted before it is sent to Lit.** The plan sent it once in plaintext, as a parameter.
   `encrypt.js` now receives it encrypted to its own public key, so the plan does not depend on how Lit handles parameters.
3. **The action never throws.** The plan caught errors only after inference. Error text can leave the enclave, so the
   action now catches every error from its first line.

## Still open

- With a Lit account: the live two-account test, redirects, reaching the providers and OpenRouter, the wallet address, and
  whether a run continues after Lit Triggers gives up.
- Without one: the model choice, CRE's remaining fallback facts, the attestation, and the normative rules.
