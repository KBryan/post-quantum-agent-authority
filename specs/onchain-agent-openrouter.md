# Feature: On-chain agent that decides with OpenRouter inference

> **Status, 2026-12-20.** Plan only. Nothing is built or deployed. Revised to run on Lit Protocol first, with
> Chainlink CRE as the fallback. Sepolia deployment, a Lit account, CRE access and OpenRouter spending each
> need the owner's approval (Notes, "Owner decisions").

## Feature Description

`OnchainAgent` is a contract that holds an agent: its goal, memory, funds, permitted actions and
decision history. On a schedule, a Lit Action (JavaScript that runs inside Lit Protocol's secure hardware)
reads that state, asks a model on OpenRouter what to do next, and sends the answer to the contract. The
contract checks the answer and, if it is allowed, performs the chosen action itself.

The contract does not know about Lit. It accepts decisions from one `reporter` address, which the owner
sets. If Lit proves unsuitable, a Chainlink CRE workflow and a small adapter contract take its place, and the
agent keeps its address, funds and memory.

**What "lives on chain" means here.** A contract cannot make an HTTP request, and OpenRouter runs
models on ordinary servers, so the inference itself cannot be on chain. Everything else is:

| On chain | Off chain |
|---|---|
| Identity (the contract address), goal, model name, memory | The model's computation (OpenRouter and its providers) |
| Funds, and the only code path that spends them | The HTTP call (a Lit Action in an AMD SEV-SNP enclave) |
| The menu of permitted actions, and their limits | The schedule (Lit Triggers, a hosted service) |
| Every accepted decision, as an event | The OpenRouter API key (encrypted; only the permitted action can decrypt it) |

There is no server or bot of ours to keep running. The action has its own wallet, whose key comes from the
hash of its code; it holds only gas money. If Lit or OpenRouter stops, the agent stops deciding, but keeps its
state and funds, and its owner keeps control.

**The model chooses; it does not compose.** The owner registers a menu of complete calls (target,
value, calldata, number of uses). The model returns a menu number, or 0 for "do nothing", and a short
memory note. It can never supply an address, an amount or calldata.

The owner can be a `PQAuthorityAccount`, so control of the agent can rest on post-quantum keys.

## User Story

As the owner of an autonomous agent
I want its state, funds and permissions held by a contract, with its decisions made by an OpenRouter model
So that it runs without a server of mine, and a wrong or manipulated decision can only do what I allowed in advance

## Problem Statement

Agents usually run as a server holding an API key and a wallet key. Whoever controls the server
controls the funds, and limits live in code that the chain cannot check. This repository bounds an
agent's *key* (`PQAuthorityAccount` grants), but has no agent: nothing here turns a model's output into
an on-chain action. Doing so raises three problems:

1. A contract cannot call an HTTP API, and an API key cannot be stored on a public chain.
2. A model's output is untrusted. It can be wrong, or steered by prompt injection.
3. Whoever delivers the output could forge, replay, delay or choose between answers.

## Solution Statement

One contract and one Lit Action:

1. **Schedule.** A Lit Triggers cron schedule starts the action (hourly by default).
2. **Read.** The action calls the view `nextPrompt()` at a finalized block, through two independent RPC
   providers that must agree. It returns the nonce, the configuration version, the model and the prompt. The
   prompt holds the goal, memory, menu, balance and up to four observations. If the agent is paused or not yet
   due, or the action's wallet is short of gas, the action stops before it spends anything on inference.
3. **Infer.** It decrypts the API key inside the enclave and makes one request to
   `https://openrouter.ai/api/v1/chat/completions`. A strict JSON schema asks for `{choice, memory}`.
4. **Deliver.** The action's wallet sends a transaction that calls `OnchainAgent.decide(report)`.
5. **Enforce.** The contract checks the sender, chain, agent address, nonce, configuration version and age.
   It then consumes the nonce, stores the memory and performs the menu action.

Why Lit first:

- The pages read describe no approval step for running an action. CRE deployment needs Chainlink's approval.
- The action signs with a key derived from its own code hash (CID). Change one byte and the address changes, so
  `reporter` names exact code, not an operator.
- The action can send its own transaction, so delivery needs no forwarder contract and no relayer.
- It does not substitute secrets into request bodies, which removes the template leak that CRE has (see Contract).

What Lit costs us, compared with CRE: trust in one vendor's hardware and release process instead of a network
of nodes. "What has to be trusted" sets this out.

Why a schedule rather than a public `tick()` that emits a request event:

- Anyone could call `tick()` inside a transaction that also distorts an observed price, for example
  with a flash loan. A read of a finalized block sees only end-of-block state.
- It also needs no keeper and no pending-request state.

### Fallback: Chainlink CRE

Use CRE if any of these holds, and record which one:

- **F1.** A step 1 check marked "blocks Lit" fails.
- **F2.** Lit is unavailable, or withdraws the service, for longer than the owner accepts.
- **F3.** The owner decides that the agent needs several independent nodes rather than one enclave vendor. Ask
  this again before any plan that puts real funds at risk.

The change is limited to delivery:

| | Lit (first) | CRE (fallback) |
|---|---|---|
| Runs | `agent/action/action.js` | A TypeScript workflow in `agent/cre/` |
| Schedule | Lit Triggers | CRE cron trigger |
| Chain read | Two RPC providers must agree | Consensus read at a finalized block |
| OpenRouter request | `fetch` in the enclave | One Confidential HTTP request |
| `reporter` is | The action's wallet | `CREReporter`, an adapter contract |
| Report, menu, limits, owner | Same | Same |

`CREReporter` implements CRE's `onReport`. It checks that the caller is Chainlink's `KeystoneForwarder` and that
the metadata names the right workflow, then calls `decide(report)` and lets any revert through. Its forwarder and
agent are immutable. The agent's owner sets its workflow ID once, and it refuses everything until then: the ID
depends on the adapter's address, so it cannot be a constructor argument. An updated workflow gets a new adapter.

Regular CRE HTTP runs on every node, so model output would disagree and each node could be billed. Confidential
HTTP is documented to make exactly one request. Chainlink Functions, the older route, is being retired.

The fallback is designed here but not built unless F1, F2 or F3 occurs. Step 4 tests the contract with a
contract as `reporter`, so the switch does not depend on an untested path.

## Relevant Files

Use these files to implement the feature:

- `contracts/src/PQAuthorityAccount.sol`: the conventions to follow (custom errors,
  `ReentrancyGuardTransient`, effects before calls). Its `execute` has the `callGas`, `CALL_OVERHEAD`
  and `InsufficientGas` rule that stops a relayer burning an action by under-funding it. It is not changed.
- `contracts/test/utils/PQAABase.sol`: LMS keys and signed requests, for the test with a
  post-quantum owner.
- `contracts/test/PQAuthorityInvariant.t.sol`, `contracts/test/GasGrief.t.sol`: the patterns for
  invariant and gas-griefing tests.
- `contracts/script/DeploySepolia.s.sol`, `scripts/sepolia/README.md`, `scripts/sepolia/smoke.sh`: the
  Sepolia-only deployment guard, rehearsal mode and record-keeping to repeat.
- `contracts/foundry.toml`: solc 0.8.30, Osaka, via-IR. No change expected.
- `.github/workflows/ci.yml`: gains one job for the action's tests. It must stay free of secrets.
- `.gitignore`: gains the action's `node_modules` and build output. `.env` is already ignored.
- `docs/threat-model.md`, `docs/quantum-dependencies.md`, `README.md`: documentation to extend.

### New Files

- `contracts/src/OnchainAgent.sol`: the agent.
- `contracts/test/OnchainAgent.t.sol`: unit, refusal and post-quantum-owner tests.
- `contracts/test/OnchainAgentInvariant.t.sol`: invariant tests.
- `contracts/script/DeployAgentSepolia.s.sol`: deployment, Sepolia only.
- `agent/action/action.js`: the Lit Action. One file with no imports, so its hash covers everything it runs.
- `agent/action/build.mjs`: stamps the settings (agent, chain, RPC hosts, vault ID, encrypted key, gas limits) into
  the source as constants, and prints the resulting CID.
- `agent/action/encrypt.js`: the one-time action that encrypts the OpenRouter key.
- `agent/action/action.test.mjs`, `agent/action/package.json`, `agent/action/package-lock.json`: tests, with
  `ethers` v5 pinned as a development dependency, because Lit provides v5 as a global.
- `contracts/test/vectors/agent-report.json`: one report encoded by the action, read by both sides' tests.
- `agent/README.md`: how it works, the trust model, running, updating and stopping it.
- `docs/onchain-agent.md`: normative contract rules, report format and threat analysis.

Only if the fallback is used: `contracts/src/CREReporter.sol`, `contracts/src/interfaces/IReceiver.sol`,
`contracts/test/CREReporter.t.sol`, and `agent/cre/` (the workflow, its CRE settings and its tests).

## Contract

**Risk**: R3. The contract holds funds and acts on them from an external model's output. If it is wrong,
an attacker can drain the agent. The repository has no path-level risk map, so there is no lower bound
to apply.

**Report format**: `abi.encode(uint256 chainId, address agent, uint256 nonce, uint64 configVersion,
uint64 decidedAt, uint16 choice, string memory_, bytes32 promptHash, string generationId)`. It is the same for
Lit and CRE. `decidedAt` is the time the run started, before inference.

**Invariants**:
- **I1, menu only.** Every call caused by a report is exactly one registered menu entry: same target,
  value and calldata. Nothing in a report can change them.
- **I2, bounded loss.** For each entry, calls made ≤ uses granted by the owner. So the ETH the model can
  send directly is at most the sum of `value × uses` over the menu, even if Lit (or CRE), OpenRouter and the
  model are all hostile. Effects inside a target, such as an approval, are bounded only by the calldata the
  owner registered.
- **I3, one decision per nonce.** A nonce is consumed at most once, across retries, duplicate runs and
  replayed reports.
- **I4, no stale authority.** A report made under an older configuration never acts. Every owner change
  to the goal, model, menu, observations, interval, reporter or pause state increases `configVersion`.
- **I5, the key stays secret.** In plaintext, the OpenRouter key never appears in the repository, chain state,
  events, the action's source, logs or response, or any part of the OpenRouter request except the
  `Authorization` header. The same holds for the action wallet's private key, which appears nowhere at all.
- **I6, the owner keeps control.** No report can change the owner, goal, model, menu, observations,
  interval, reporter or pause state. The owner can pause and withdraw while Lit and OpenRouter are down.
- **I7, honest claims.** The docs never say the inference is on chain, verified or post-quantum.
- **I8, callers choose nothing.** The action ignores every parameter it is given. Whoever starts it can decide only
  when it runs, not what it reads, asks or sends.

**Refusals** (the contract's refusals all revert before any state change or external call):
- `decide` refuses: a caller other than `reporter`; any report while `reporter` is unset (it fails closed); another
  chain ID or agent address; a nonce other than the current one; another `configVersion`; a report older than
  `MAX_REPORT_AGE` (15 minutes) or dated in the future; memory over 512 bytes; a generation ID over 64
  bytes; any report while paused or before `minInterval` has passed.
- `decide` refuses a call that cannot forward the entry's full `callGas` (`InsufficientGas`). With Lit the action
  sets the gas. With CRE a third party could otherwise burn an action by replaying a report with little gas.
- Owner functions refuse every other caller. Menu entries refuse the agent itself as target, zero uses,
  and a `callGas` over the cap. The constructor refuses a zero owner.
- The action sends no report unless: both RPC providers returned the same state; the HTTP status is 200;
  `finish_reason` is `stop`; the content parses as exactly `{choice, memory}`; `choice` is an integer from 0 to
  the menu length; and memory is within 512 **bytes** of UTF-8.

A `choice` that is well formed but not usable (out of range, disabled, or no uses left) is not a revert. The
contract consumes the nonce, makes no call and emits `DecisionRejected`, so a bad answer cannot be replayed
until it becomes valid.

**Counterexamples to defend against**:

*A stranger runs our action.* Lit lets any account run any source with a wildcard key, and the action's own key
depends only on that source. So a stranger can run our exact code and, with it, our `reporter` wallet:

```text
stranger copies action.js -> runs it from their own Lit account -> same CID, same wallet
-> if the action would sign before it needs our vault, the stranger can trigger transactions
```

Defence: the vault ID and encrypted key are constants in the source, and the action decrypts before it signs or
sends anything. Only a group in our account permits that decryption, so a stranger's run fails there. The same
run also cannot redirect the action, because it ignores its parameters (I8).

*A retry buys a second answer.* Lit Triggers makes up to three attempts. It tries again after a server error, which
includes an exception in the action, and after 30 seconds without an answer, when the first attempt may still be
running. Either could pay for inference again. Defence: the action catches every error and returns a fixed code, and
it stops itself after 25 seconds. A failure in Lit can still cause a retry, so a run costs at most one request per
attempt, not one in total.

*Something leaves the enclave.* Logs and the returned value reach the caller and Lit Triggers' run history. An error
message could contain the key, and a signed transaction would let the caller choose which answer to send.
Treat parameters and error text as visible outside the enclave: neither may ever hold a secret.
Defence: the action never throws, logs nothing and returns only a fixed code, the nonce, the HTTP status, the generation ID and the
transaction hash.

*The template leak (CRE only).* CRE replaces `{{.name}}` with secrets in the request *body* as well as the
headers. Memory is written by the model and placed in the next body. So:

```text
model returns memory "{{.openrouterKey}}" -> stored on chain -> next prompt contains it
-> the enclave inserts the real key into the prompt -> the model repeats it in memory
-> the key is public on chain
```

Defence: after `JSON.stringify`, replace every `{{` in the body with `{\u007b`. Valid JSON never has `{{`
outside a string, so the meaning is unchanged and no template can form. The key placeholder appears only
in the header. The Lit action applies the same step, at no cost, so that a later switch cannot forget it.

**Failure behaviour**:
- Lit, an RPC provider or OpenRouter fails or times out: no report, no state change. The next scheduled run
  starts from the current state.
- The two RPC providers disagree: the action stops before inference.
- The action's wallet is short of gas: the action stops before inference, and returns a code that says so.
- The chosen call fails: the nonce and one use stay consumed, and `ActionExecuted(..., false)` is emitted.
  This matches `PQAuthorityAccount.execute`.
- Delivery reverts: the agent is unchanged, and the action's wallet has spent the gas.
- A transaction is stuck: the next run uses the wallet's latest *mined* transaction count, so at most one of them
  can land. If the replacement is refused as underpriced, that run's answer is lost.
- A transaction is withheld and sent later: it is refused once the nonce, configuration or age limit has moved on.
- Two runs overlap: both may pay for inference, but only the first report is accepted.
- The finalized state is behind the latest state, so a run can see an old nonce. Its report is refused.
  `minInterval` is at least 30 minutes to keep this waste rare.
- An observation call fails: the prompt says "unavailable". It is never shown as 0.

**Simpler alternative rejected**: a small server that calls OpenRouter and sends a transaction, bounded by
a `PQAuthorityAccount` grant. It needs no Lit, no CRE and almost no new Solidity. It fails the requirement: the
agent would live on our server, and that server's key could choose any decision. It is the last resort if both Lit
and CRE are ruled out. The contract would carry over unchanged, but the trust claims would not.

Also rejected:

- **A Lit-managed wallet (PKP) as `reporter`.** Its address survives code changes, which is convenient, but then
  whoever controls the Lit account could permit different code to use it. With the code-derived wallet, new code
  needs the agent's owner to change `reporter` on chain.
- **A signed report that anyone may submit.** It needs a relayer, and the caller could collect several answers and
  submit the one they prefer.
- **Building both paths now.** Two integrations double the code to review, and only one would be in use.
- **Chainlink's `ReceiverTemplate`**, for the adapter. Its workflow checks are off until configured, and its
  owner can set the forwarder to zero, which lets anyone deliver reports.

## Implementation Plan

### Phase 1: Foundation
Write the normative rules and threat analysis, and confirm the external facts this plan relies on. Decide here
whether Lit is usable or the fallback applies.

### Phase 2: Core Implementation
Build and attack the contract using stand-in reporters. Then build the action around pure, tested
request and response functions.

### Phase 3: Integration
Check that both sides agree on the report bytes, add CI, and rehearse locally. With approval, deploy to
Sepolia, run the agent through a real decision and record the result.

## Step by Step Tasks
IMPORTANT: Execute every step in order, top to bottom.

### 1. Confirm external facts and write `docs/onchain-agent.md`
- Lit. These block Lit if they fail (F1):
  - TLS connections made by `fetch` end inside the enclave. If not, the OpenRouter key is exposed outside it.
  - An account cannot decrypt with a vault it does not own, even when it runs the same code. The docs say so; prove
    it with two test accounts and a worthless secret.
  - The OpenRouter key can be encrypted for the vault without its plaintext ever being sent as a parameter.
  - An action can reach Sepolia RPC providers and OpenRouter, and can refuse redirects.
- Lit. Confirm and record:
  - The current hostname (`api2.chipotle.litprotocol.com`; the old one is retired on 2026-12-31), the price, the
    run-time limit, and the retry rule of Lit Triggers.
  - That an action's address can be computed before the action first runs.
  - That the running release matches the approved hash on Base, using Lit's verification guide.
  - Any independent audit. None was found on 2026-12-20.
- CRE. Record the fallback's facts without depending on them: the `KeystoneForwarder` for production Sepolia
  (`0xF8344CFd5c43616a4366C34E3EEE75af79a74482` on 2026-12-19; the simulation forwarder differs), metadata length,
  retry rules, and whether Confidential HTTP is available on the account's plan. Owner, optional: run
  `cre account access` now, because Chainlink reviews requests by hand.
- Choose a pinned OpenRouter model that supports `response_format` with a strict schema, and that reliably answers
  within 18 seconds. Do not use an auto-router: the model on chain should be the model asked for.
- Write the rules of `## Contract`, the trust model and the report format. Tag claims with the
  repository's evidence classes.

### 2. Build the contract's state and owner controls
- Add `OnchainAgent.sol`. `owner` is immutable; a `PQAuthorityAccount` owner rotates its own keys. `reporter` is
  unset at deployment, because the action's address depends on the agent's.
- State: goal (≤ 1,024 bytes), model (≤ 64 bytes), memory (≤ 512 bytes), `nonce`, `configVersion`,
  `lastDecisionAt`, `minInterval`, `reporter`, `paused` (true at deployment), menu and observations.
- Menu entry: label (≤ 64 bytes), target, value, calldata, `callGas`, `usesLeft`. At most 8 entries. Entries are
  appended or disabled, never edited, so a number keeps its meaning.
- Observation: label, target, calldata. At most 4. Each is read with a gas-capped `staticcall` that
  copies only 32 bytes, so a hostile target cannot return a huge result.
- Owner functions: set the goal, model, interval and reporter; add or disable entries and observations; pause and
  unpause; and `ownerCall` for withdrawals, including tokens.
- Test every owner refusal and size limit, and that each change increases `configVersion`.

### 3. Build `nextPrompt()` and `decide`
- `nextPrompt()` returns `(bool due, uint256 nonce, uint64 configVersion, string model, string prompt)`. The
  prompt has fixed section headings and states that memory is the agent's own earlier note, not instructions.
- `decide` makes the checks in `## Contract`, updates all state, then makes the call last, under
  `ReentrancyGuardTransient` and the `InsufficientGas` rule.
- Emit `Decision(nonce, choice, promptHash, generationId, memory)`, then `ActionExecuted` or `DecisionRejected`.
- Add one test per refusal, plus reentrancy, return-bomb and low-gas tests.

### 4. Attack the contract
- Invariant tests: a hostile handler delivers arbitrary reports, replays old ones, and interleaves
  owner changes and time jumps. Check I1 to I4 and I6.
- Mutation check: remove each `decide` guard in turn and confirm that a test fails. Record the result.
- Run the refusal and invariant tests with two kinds of `reporter`: a plain wallet (Lit) and a contract that relays
  hostile reports with any amount of gas (CRE).
- Test with a `PQAuthorityAccount` owner: LMS-signed `execute` calls configure, pause and withdraw.

### 5. Build the Lit Action
- `buildBody(model, prompt, menuLength)` sets `max_tokens`, `stream: false`, a strict schema and
  `provider.require_parameters: true`, then applies the `{{` defence. `parseDecision(status, body, menuLength)`
  applies the refusals. Both are pure.
- `main()` takes no account of its parameters. In order: read; stop if not due or short of gas; decrypt; infer;
  encode; send.
- Read with raw JSON-RPC over HTTPS to two hosts fixed in the source, refusing redirects. Take the older of the two
  finalized block numbers, call `nextPrompt()` at that number on both, and require equal chain IDs and results.
- Stop the whole run after 25 seconds, below Lit Triggers' 30. Give each chain read 3 seconds and the OpenRouter
  request whatever remains, up to 18. Record `decidedAt` before that request starts.
- Send with a fixed gas limit and a fee cap from the source, and the latest mined transaction count as the nonce. Do
  not return the signed transaction.
- Catch every error from the first line of `main()` and return a fixed code. Never throw, and log nothing.
- `build.mjs` must give the same bytes and CID on every machine. Record the CID in the deployment record.
- Unit-test the pure functions, and `main()` against stand-ins for `fetch` and `Lit.Actions`.
- `encrypt.js` has its own key, derived from its CID. The key is encrypted to the matching public key on the owner's
  computer. `encrypt.js` decrypts it, encrypts it again for the vault, and returns only that ciphertext. A stranger who
  runs it cannot use our vault, so it returns them nothing.
- Do not copy code from Lit's repository. On 2026-12-20 it had no licence file, and most of the examples declared no licence.

### 6. Check both sides together and add CI
- Generate one report in the action's tests, commit it as a fixture, and decode it in Foundry through
  `decide`. Fail if either side's encoding changes.
- Add a CI job: `npm ci`, then `npm test`. No secrets and no live calls.
- Rehearse the deployment script on anvil, and confirm it refuses other chains.

### 7. Deploy to Sepolia (needs the owner's approval)
- Use a new OpenRouter key made only for this agent, with a low credit limit and a daily or weekly reset.
- Create a Lit account in ChainSecured mode, so that a wallet of the owner's controls it, and buy the smallest credit
  package. This account lives on Base mainnet, so its set-up transactions cost a little real ETH.
- Create a vault PKP for this key only. Permit `encrypt.js`, encrypt the key once, then remove `encrypt.js` from the group
  and revoke the usage key that ran it. The plaintext key never leaves the owner's computer unencrypted.
- Deploy the agent (paused, small balance, one harmless menu entry). Build the action with the agent's address and
  the encrypted key. Permit its CID to use the vault, and compute its wallet address.
- Set `reporter` to that address, and send it a small amount of Sepolia ETH for gas.
- Mint a usage key that can only execute in that group, and create the schedule with it. Never give Lit Triggers
  the account's admin key.
- While the agent is paused, start the action once by hand. It must stop as "not due", without an OpenRouter request.
  Then unpause.
- Record one accepted decision, one refused call from another sender, one stranger's run that fails to decrypt, and
  one pause in `results/<date>-sepolia-agent-<commit>/`.
- Check I5: search the repository, the record, the run history and the agent's events for the key's prefix.

### 8. Document it
- `agent/README.md`: set-up, costs, stopping, and updating. Any change to the action, including a new OpenRouter key,
  changes its CID and wallet. The order is: pause, build, permit the new CID, remove the old one, fund the new wallet,
  set `reporter`, update the schedule, unpause. Gas money left in the old wallet is lost, so keep it small.
- `agent/README.md` also gives the switch to CRE: when it applies (F1 to F3), what to build, and the order of steps.
- `docs/threat-model.md`: the new adversaries (hostile model, Lit, RPC provider or OpenRouter, a
  stranger running the action, observation manipulation). `docs/quantum-dependencies.md`: the report path.
- `README.md`: one table row and a short pointer.

### 9. Validate
- Run every command in `## Validation Commands`.
- Get an independent review of the contract before step 7. The repository's reviews are not an audit.

## Testing Strategy

### Unit Tests
- Contract: owner controls, limits, prompt contents, each `decide` check, and each event.
- Action: request body, response parsing, byte (not character) length of memory, order of steps, and returned codes.

### Integration Tests
- The committed report fixture, encoded in JavaScript and accepted by Solidity.
- A full cycle on a local chain: prompt, decision, action, then the next prompt containing the new memory.
- A `PQAuthorityAccount` owner with real LMS signatures.
- On Sepolia, with approval: one scheduled decision end to end.

### Negative Cases

| Contract item | Try | Expect |
|---|---|---|
| I1 | A hostile reporter delivers fuzzed reports | Only exact menu calls reach targets |
| I2 | Choose a one-use entry twice | One call; then `DecisionRejected` |
| I3 | Deliver the same report twice; deliver two reports for one nonce | The second reverts |
| I4 | Build a report, change the goal or pause and unpause, deliver it | Reverts; no call |
| I5 | OpenRouter, the RPC or decryption fails with the key in the error text | Returned code and logs do not contain it |
| I5 (CRE) | Memory and goal contain `{{.openrouterKey}}`, `{{{`, `{{{{` | Body has no `{{`; parsing it returns the original text |
| I6 | A menu entry targets the agent | Refused when added |
| I8 | Start the action with parameters naming another agent, RPC, model or vault | Same requests as with none |
| Sender | Wrong caller; `reporter` unset; the previous reporter after a change | Reverts |
| Stranger | Decryption is refused | No signature, transaction or OpenRouter request |
| Chain reads | The providers disagree, one fails, one redirects, or the chain ID is wrong | Stops before inference |
| Retry | An error at any step | The action returns normally; at most one request made |
| Time limit | OpenRouter or a provider does not answer | The action returns normally within 25 seconds |
| Replay elsewhere | Wrong chain ID or agent address | Reverts |
| Age | Older than 15 minutes; dated in the future | Reverts |
| Gas | Deliver with less gas than the entry needs | `InsufficientGas`; nonce and use unchanged |
| Reentrancy | The target calls `decide` again | Inner call refused; one decision recorded |
| Model response | Status 402, 429 or 500; `finish_reason: length`; extra fields; `choice` 1.5 or -1 | No report |

### Edge Cases
- Empty menu: the only valid choice is 0.
- The agent has less ETH than the entry's value: the call fails, and the use is consumed.
- Memory that is exactly 512 bytes, or whose 512th byte falls inside a multi-byte character.
- A goal containing quotes, newlines or text that imitates the prompt's headings.
- An observation that reverts, returns nothing, uses all its gas or returns a very large result.

## Acceptance Criteria

1. **AC1.** `docs/onchain-agent.md` states every invariant, refusal and trust assumption. Not met if a check in
   `decide` has no matching rule, or a fact from step 1 is neither confirmed nor marked [ASSUMED].
2. **AC2.** Only the owner can change configuration or withdraw, and can do both while no reports arrive. Not met if
   any other caller succeeds.
3. **AC3.** Every `decide` refusal has a test, and removing any one guard makes a test fail.
4. **AC4.** The invariant tests for I1 to I4 and I6 pass at the repository's configured runs and depth,
   with both kinds of `reporter`.
5. **AC5.** One execution of the action makes at most one OpenRouter request, makes none if the agent is not due, and sends
   no report for any invalid response in the table above.
6. **AC6.** The action makes the same requests whatever parameters it is given, signs nothing unless decryption succeeds,
   and returns no secret or signed transaction. No request body contains `{{`, and no secret is in the repository.
7. **AC7.** A report encoded by the action is accepted unchanged by the contract in CI, which uses no secrets.
8. **AC8.** On Sepolia, a scheduled run produces one `Decision` event whose generation ID appears in the OpenRouter
   account's logs, and the same source run from a second Lit account sends nothing.
9. **AC9.** The docs say that inference is off chain and unverified, and that the report path is not post-quantum.
10. **AC10.** Two builds from the same settings on different machines give the same CID, and the deployed `reporter` is the
    address of that CID.

## Validation Commands
Execute every command to validate the feature works correctly with zero regressions.

```
git submodule update --init
cd contracts && forge fmt --check && forge test --no-match-contract GasBench
cd contracts && forge test --match-contract OnchainAgent -vv
cd contracts && forge test --match-contract GasBench --gas-limit 9223372036854775807
cd rust && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked --release
cd agent/action && npm ci && npm test
! git grep -nE 'sk-or-v1-[A-Za-z0-9]{8}'    # no OpenRouter key is committed
```

Run each line from the repository root. Step 7's live checks need the owner's approval, and are recorded rather than
repeated in CI.

## Work Breakdown

**Complexity**: L. 9 steps, 13 new files, three areas (contract, action, CI and deployment), and two
external integrations (Lit and OpenRouter). The new subsystem and integrations put it above M. It is not XL:
one contract and one action, testnet only, with no migration.
**Recommended tickets**: 6, and one more only if the fallback is used
**Project**: On-chain agent with OpenRouter inference

| # | Title | Type | Scope | Domain | Priority | Depends On | AC |
|---|---|---|---|---|---|---|---|
| 1 | Specify the on-chain agent and confirm its Lit and OpenRouter assumptions | chore | Step 1: the normative doc, confirmed facts, go or no-go on Lit | docs | 1 | — | AC1, AC9 |
| 2 | Add the OnchainAgent contract with bounded menu actions | feature | Steps 2–3: contract, unit and refusal tests | solidity | 1 | 1 | AC2, AC3 |
| 3 | Add invariant, mutation and post-quantum owner tests for OnchainAgent | chore | Step 4: adversarial evidence, both kinds of reporter | solidity | 2 | 2 | AC3, AC4 |
| 4 | Add the Lit Action that gets decisions from OpenRouter | feature | Step 5: action, reproducible build and unit tests | javascript | 2 | 1 | AC5, AC6, AC10 |
| 5 | Check the report format across both sides in CI and add the deployment script | chore | Step 6: shared fixture, CI job, rehearsed script | ci-cd | 2 | 2, 4 | AC7 |
| 6 | Deploy the agent to Sepolia, record a live decision and document operation | feature | Steps 7–9: deployment, record, docs | devops | 3 | 3, 5 | AC6, AC8, AC9, AC10 |
| 7 | Only on F1, F2 or F3: deliver decisions through Chainlink CRE | feature | `CREReporter`, its tests, and the workflow | solidity | — | 2 | AC3–AC7, for CRE |

If F1 occurs in step 1, ticket 7 replaces ticket 4, and tickets 5 and 6 follow it.

## Notes

### Owner decisions
1. **What should the agent do?** The request does not say. This plan builds the general mechanism, and the goal, menu and
   observations are set after deployment. Tickets 1 to 5 do not depend on the answer.
2. **Chain.** Ethereum Sepolia, because the existing account is there. Mainnet is out of scope: it needs an audit and a
   separate plan.
3. **Model and budget.** The plan needs a pinned model and a spending limit on the key. An hourly schedule is 24
   requests a day.
4. **Lit.** Approve a Lit account and a small prepaid balance. Running costs $0.01 per second: if a run takes 10
   seconds [ASSUMED], an hourly schedule costs about $2.40 a day [ARITH], before OpenRouter's charge. A longer
   interval costs less. Decide also which wallet owns the Lit account.
5. **CRE.** Whether to request deploy access now, so that the fallback is ready sooner. If it is used, check that the
   SDK's licence, BUSL-1.1, is acceptable: this repository is MIT, and the SDK would be a dependency, not copied code.
6. **Home.** The plan puts the agent in this repository to reuse the account, tests and CI. A separate repository
   would keep PQAA purely about research.

### What has to be trusted
- **Lit and its hardware** to run the action as written and protect its keys. The evidence is an AMD SEV-SNP attestation, not
  agreement between nodes. Two of Lit's four signers can approve new enclave code or change the contract that holds
  the permission rules, with no delay. A separate 2-of-3 Phala multisig approves the operating system and key service.
  If this trust fails, the attacker learns the OpenRouter key, spends the action's gas money and can choose any
  menu entry, within I2.
- **Lit Triggers** to start runs on time. It holds a usage key that can only start our action. It can run the action too
  often, which costs credits and inference, or not at all. `minInterval` still limits accepted decisions.
- **The Lit account's owner**, a classical wallet on Base, to keep the vault closed. Whoever controls it can permit code that
  reads the OpenRouter key, but cannot become `reporter`.
- **The two RPC providers** not to lie together about the agent's state. One of them alone can only stop a run. The
  provider that sends the transaction can withhold it. If it also starts runs, it can choose which answer lands.
- **If CRE is used instead**: its node network, in place of the four items above. A dishonest network can also choose any
  menu entry, within I2.
- **OpenRouter** to run the named model. Nothing proves that it did. The generation ID lets the account's owner look a
  decision up; it is not a proof.
- **The owner** to register safe actions. An unlimited token approval in the menu makes I2 meaningless. Observations
  should be oracle feeds or time-weighted prices, because a finalized spot price can still be manipulated.

### Not post-quantum
The action's transactions use secp256k1, and Lit's attestation, key derivation and governance rely on classical
cryptography. Lit describes post-quantum encryption that an action can use today, but post-quantum signing is only
planned, with no date. CRE's signatures are classical too. A quantum attacker who forges the reporter could pick
decisions, but I1, I2 and I6 still hold. A `PQAuthorityAccount` owner protects control of the agent, not the source of
its decisions.

### Everything is public
The goal, memory, menu and decisions are readable by anyone. Do not put private data in them. Others can also
predict, and trade ahead of, what the agent may do.

### Left out until needed
Free-form calldata from the model, tool calls, several actions per decision, a user chat interface, ERC-8004
registration, ERC-8001 coordination, upgradeability, a dashboard, and self-hosting Lit. Self-hosting would let the owner
approve each release, but brings back infrastructure for us to run.

### Sources
- Lit (read 2026-12-20): [triggers](https://developer.litprotocol.com/lit-triggers/triggers.md),
  [actions SDK](https://developer.litprotocol.com/lit-actions/chipotle.md),
  [derived actions and who can use their keys](https://developer.litprotocol.com/lit-actions/derived-actions.md),
  [secrets](https://developer.litprotocol.com/lit-actions/secrets.md),
  [groups](https://developer.litprotocol.com/architecture/groups.md),
  [RPC pinning](https://developer.litprotocol.com/lit-actions/patterns.md),
  [limits](https://developer.litprotocol.com/lit-actions/limits.md),
  [pricing](https://developer.litprotocol.com/management/pricing.md),
  [chain-secured limits](https://developer.litprotocol.com/architecture/chain-secured.md),
  [upgrade governance](https://developer.litprotocol.com/architecture/verification/upgrade-governance.md),
  [post-quantum status](https://developer.litprotocol.com/lit-actions/post-quantum-encryption.md),
  [hostname migration](https://developer.litprotocol.com/management/migrate-to-api2.md).
- CRE (read 2026-12-19): [quotas](https://docs.chain.link/cre/service-quotas),
  [Confidential HTTP](https://docs.chain.link/cre/capabilities/confidential-http-ts) and
  [its client reference](https://docs.chain.link/cre/reference/sdk/confidential-http-client-ts),
  [consumer contracts and replay](https://docs.chain.link/cre/guides/workflow/using-evm-client/onchain-write/building-consumer-contracts),
  [forwarder addresses](https://docs.chain.link/cre/guides/workflow/using-evm-client/forwarder-directory-ts),
  [deploy access](https://docs.chain.link/cre/guides/operations/deploy-access),
  [migration from Functions](https://docs.chain.link/cre/reference/clf-migration-ts).
- OpenRouter (read 2026-12-19): [API](https://openrouter.ai/docs/api_reference/overview.md),
  [limits](https://openrouter.ai/docs/api_reference/limits.md),
  [structured outputs](https://openrouter.ai/docs/guides/features/structured-outputs.md).
