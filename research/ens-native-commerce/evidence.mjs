// Evaluates this demo's coordinations with the optional ERC-8547 profile of research/erc8547/coordinations, whose programs are used unchanged.
// node evidence.mjs <rpc-url> <run.json>      Only the entries' outcomes: no attestation is signed here (README.md, "Evidence").
import { readFileSync } from 'node:fs';
import { evaluate } from '../erc8547/coordinations/check.mjs';
import { client, read } from '../erc8547/coordinations/read.mjs';

const [url, file] = process.argv.slice(2);
const run = JSON.parse(readFileSync(file, 'utf8'));
const { source, evidence } = await read(client(url), { attestation: run, coordinators: run.coordinators });
const judge = (e) => evaluate(run.day, run.entries, run.wallets, source, e);
// The agent hands over the preimages; the program recomputes both hashes, so it need not believe the agent.
const given = { ...evidence, preimages: { ...run.preimages, ...evidence.preimages } };
console.log(JSON.stringify({ source, fromChainOnly: judge(evidence), withPreimages: judge(given) }));
