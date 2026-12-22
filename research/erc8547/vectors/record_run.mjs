// Reads runs/base-sepolia.json from a node and keeps its answers, so that the tests can repeat the reading offline:
// node vectors/record_run.mjs <rpc-url>     Writes the report next to the run and the answers to vectors/base-sepolia-rpc.json.
import { readFileSync, writeFileSync } from 'node:fs';
import { evaluate, integrity, report } from '../coordinations/check.mjs';
import { client, read } from '../coordinations/read.mjs';

const at = (p) => new URL(p, import.meta.url);
const run = JSON.parse(readFileSync(at('../coordinations/runs/base-sepolia.json'), 'utf8')), att = run.attestation;
if (!integrity(att)) throw new Error('integrity');
const rpc = client(process.argv[2]), answers = {};
const { source, evidence } = await read(async (method, params) => {
  const key = JSON.stringify([method, params]);
  try { return (answers[key] ??= { result: await rpc(method, params) }).result; } catch (e) { answers[key] = { error: e.message }; throw e; }
}, run);
// Only the members the reader uses.
const keep = { eth_getBlockByNumber: ['number', 'timestamp'], eth_getTransactionByHash: ['hash', 'input'], eth_getTransactionReceipt: ['blockNumber', 'transactionIndex', 'status', 'logs'] };
for (const [k, a] of Object.entries(answers)) {
  const fields = keep[JSON.parse(k)[0]];
  if (fields && a.result) a.result = Object.fromEntries(fields.map((f) => [f, a.result[f]]));
}
const text = report(att, source, evaluate(att.day, att.entries, att.wallets, source, evidence));
writeFileSync(at('../coordinations/runs/base-sepolia.report.json'), text + '\n');
writeFileSync(at('base-sepolia-rpc.json'), JSON.stringify(answers, null, 1) + '\n');
console.log(Object.keys(answers).length, 'answers;', JSON.parse(text).coordinations.map((c) => c.outcome).join(' '));
