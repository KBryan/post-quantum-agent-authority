# Sepolia deployment of the ERC-1271 account

A testnet deployment of `contracts/src/PQAuthorityAccount.sol`, approved by the owner on
2026-12-06 (research mandate §2.4). **Sepolia only.** The contracts are not audited.

What it shows: the account runs on a public chain. A real LMS key, held in the Rust key store
with a witness, authorises an `execute`. The leaf is consumed on chain, and a replay of the
same request reverts.

What it does not cover:
- grants and delegation;
- `Invalidate`;
- key rotation;
- ERC-8001 and ERC-8107, which are not deployed here;
- the EIP-8141 frame accounts, which need a chain that runs EIP-8141.

## Rules

- **Testnet key only.** The LMS key made below is for Sepolia. Never reuse it anywhere else.
- **Keys stay out of the repository.** Put the key directories outside the checkout. Never
  commit `seed.bin`, `key.json`, a state file or a deployer key. `.env` files are ignored, but
  do not put the deployer key in one either: use Foundry's encrypted keystore (step 1).
- **A-MONO.** Put the witness on another disk or machine from the primary. Never restore the
  witness from a backup (`docs/authority-properties.md` §2).

## Steps

Needs Foundry v1.8.5, Rust 1.89 or later, `jq`, a Sepolia RPC URL (`SEPOLIA_RPC_URL`), and
Sepolia ETH in the deployer account. On Sepolia (2026-12-06) the deployment used 24,695,132 gas
and the smoke `execute` 349,889. The local rehearsal below used far less, because anvil applied
Osaka pricing (step 4). Under `--hardfork amsterdam` anvil gives exactly the Sepolia figures
(`bench/README.md` §2).

1. **Deployer key, into Foundry's encrypted keystore** (it asks for the key and a password):

   ```
   cast wallet import pqaa-sepolia --interactive
   ```

2. **Build the signer:**

   ```
   cd rust && cargo build --release
   ```

3. **Testnet LMS key.** Primary and witness on different disks, both outside the checkout:

   ```
   rust/target/release/pqaa keygen --dir ~/pqaa-sepolia/key \
     --witness /Volumes/<other disk>/pqaa-sepolia-witness --lms H10 --ots W4
   ```

   It prints the key's `keyId`. H10 gives 1,024 one-time leaves.

4. **Deploy.** The script refuses any chain other than Sepolia:

   ```
   cd contracts
   PQAA_MASTER_KEY_ID=<keyId> forge script script/DeploySepolia.s.sol \
     --rpc-url "$SEPOLIA_RPC_URL" --account pqaa-sepolia --broadcast --skip-simulation
   ```

   `--skip-simulation` makes the Sepolia node estimate the gas. Without it, forge sets the gas
   limit from a local simulation under Osaka rules (`evm_version = "osaka"`). Sepolia charges
   far more for contract creation (a fork after Osaka), so that limit runs out: forge estimated
   4.5M gas, but the deployment needs about 24.7M (`results/2026-12-06-sepolia-2884c03/`).

   It prints the account's address. Forge keeps the transaction record in
   `contracts/broadcast/DeploySepolia.s.sol/11155111/run-latest.json`, which git ignores.

5. **Verify the source.** Sourcify needs no API key; Etherscan needs `ETHERSCAN_API_KEY`:

   ```
   forge verify-contract <address> src/PQAuthorityAccount.sol:PQAuthorityAccount \
     --chain sepolia --verifier sourcify \
     --constructor-args $(cast abi-encode "f(bytes32)" <keyId>)
   forge verify-contract <address> src/PQAuthorityAccount.sol:PQAuthorityAccount \
     --chain sepolia --verifier etherscan --watch \
     --constructor-args $(cast abi-encode "f(bytes32)" <keyId>)
   ```

6. **Smoke test.** One `execute` signed by the LMS key, then a replay that must revert. It
   calls the deployer's own address with no value and no data, so it moves nothing:

   ```
   ETH_RPC_URL="$SEPOLIA_RPC_URL" PQAA_ACCOUNT=<address> PQAA_KEY_DIR=~/pqaa-sepolia/key \
     PQAA_SENDER=pqaa-sepolia scripts/sepolia/smoke.sh > smoke.json
   ```

   It refuses to run if the chain is not Sepolia, or if the key's `keyId` differs from the
   account's `masterKeyId`.

7. **Record it.** Following the other phases, make `results/<date>-sepolia-<commit>/` with:
   - the commit;
   - `forge --version` and `cargo --version`;
   - the account address and the deployment transaction;
   - `smoke.json`;
   - a copy of `run-latest.json`.

   Contract addresses, transaction hashes and the deployer's address are public on chain.
   Nothing else in these files is secret, but read them before committing.

## Sepolia redeployment (2026-12-29)

The current account is at [`0xD84Ed9ffE4116808706075fd7b781471EB2176A9`](https://sepolia.etherscan.io/address/0xD84Ed9ffE4116808706075fd7b781471EB2176A9), with the
`CALL_OVERHEAD` fix of 2026-12-27. Its source is verified on Etherscan and Sourcify, and the smoke test passed. The record is in
[`results/2026-12-29-sepolia-de21100/`](../../results/2026-12-29-sepolia-de21100/README.md).

## Sepolia deployment (2026-12-06), replaced

The account is at [`0x08a28FDF1308B7510708F1DA8Ad1bC5FdBa997CF`](https://sepolia.etherscan.io/address/0x08a28FDF1308B7510708F1DA8Ad1bC5FdBa997CF).
Its source is verified on Etherscan and Sourcify, and the smoke test passed. The record is in
[`results/2026-12-06-sepolia-2884c03/`](../../results/2026-12-06-sepolia-2884c03/README.md). It
also covers the first attempt, which ran out of gas before `--skip-simulation` was added, and one
deviation: the witness was on the same disk as the primary.

## Rehearsal (2026-12-06, local)

Every step except 5 was rehearsed on a local anvil chain (`--hardfork osaka`, chain 31337).
The rehearsal used `PQAA_REHEARSAL=true`, which lets the scripts accept chain 31337, and
anvil's unlocked account (`PQAA_SENDER_UNLOCKED=true`). The key was a throwaway H5/W4 key with
a separate witness directory.

- **Deployment:** succeeded, using 3,487,396 gas. Without `PQAA_REHEARSAL` the script refused
  with "not Sepolia".
- **Smoke test:** three runs, at leaves 0, 1 and 2. Each consumed its leaf on chain, and each
  replay reverted. Gas was 276,130 for the first `execute` and 258,997 for a later one. The
  2,352-byte signature is the H5/W4 size.
- **Refusals:** the smoke test refused a key whose `keyId` differed from the account's, and a
  non-Sepolia chain without the rehearsal flag.
- **Sepolia itself:** a read-only `eth_call` that creates the contract, against a public
  Sepolia RPC endpoint, returned runtime code of the same length as the local build. So
  Sepolia accepts the bytecode (Osaka EVM target). Nothing was sent.
