// read.mjs against recorded answers of a public node (vectors/base-sepolia-rpc.json), as recorded and with faults. Prints JSON for the tests.
import { readFileSync } from 'node:fs';
import { evaluate, report } from '../coordinations/check.mjs';
import { preimages, read } from '../coordinations/read.mjs';

const load = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), 'utf8'));
const run = load('../coordinations/runs/base-sepolia.json'), answers = load('../vectors/base-sepolia-rpc.json'), att = run.attestation;
const recorded = async (method, params) => {
  const a = answers[JSON.stringify([method, params])];
  if (!a) throw new Error(`not recorded: ${method} ${JSON.stringify(params)}`);
  if (a.error) throw new Error(a.error);
  return structuredClone(a.result);
};
const everyLog = Object.entries(answers).filter(([k]) => k.includes('eth_getLogs')).flatMap(([, a]) => a.result ?? []);
const [first, second] = att.entries.map((e) => ({ tx: e.split('|')[6], intent: e.split('|')[5] }));
const capped = (blocks, message) => async (m, p) => { // a node that caps the blocks per eth_getLogs, with the message of a real one
  if (m !== 'eth_getLogs') return recorded(m, p);
  const [from, to] = [Number(p[0].fromBlock), Number(p[0].toBlock)];
  if (to - from >= blocks) throw new Error(message);
  return everyLog.filter((l) => l.topics[1] === p[0].topics[1] && Number(l.blockNumber) >= from && Number(l.blockNumber) <= to);
};
const faults = {
  recorded,
  narrow: capped(200, 'eth_getLogs is limited to a 200 range'),
  narrow2: capped(1000, 'Log response size exceeded. Maximum allowed number of requested blocks is 1000'),
  missing: async (m, p) => (m === 'eth_getTransactionReceipt' && p[0] === first.tx ? null : recorded(m, p)),
  open: async (m, p) => (p[0] === 'finalized' ? { number: '0x1' } : recorded(m, p)),
  silent: async (m, p) => (m === 'eth_getLogs' ? [] : recorded(m, p)),
  pruned: async (m, p) => { if (m === 'eth_getLogs') throw new Error('pruned history unavailable'); return recorded(m, p); },
  shared: async (m, p) => { // the first transaction also executes the second entry's intent
    const r = await recorded(m, p);
    if (m === 'eth_getTransactionReceipt' && p[0] === first.tx) {
      const l = structuredClone(r.logs.at(-1));
      l.topics[1] = second.intent;
      l.logIndex = '0xffff';
      r.logs.push(l);
    }
    return m === 'eth_getLogs' && r === undefined ? [] : r;
  },
};
const out = {};
console.error = () => {};
for (const [name, rpc] of Object.entries(faults)) {
  const one = name === 'shared' ? { ...run, attestation: { ...att, entries: att.entries.slice(0, 1) } } : run;
  const ask = name !== 'shared' ? rpc : async (m, p) => (m === 'eth_getLogs' ? everyLog.filter((l) => l.topics[1] === p[0].topics[1]) : rpc(m, p));
  try {
    const { source, evidence } = await read(ask, one);
    const results = evaluate(att.day, one.attestation.entries, att.wallets, source, evidence);
    out[name] = { results, intents: Object.keys(evidence.preimages) };
    if (name === 'recorded') Object.assign(out[name], { report: report(att, source, results), source, evidence });
  } catch (e) { out[name] = { error: e.message }; }
}
const call = Object.entries(answers).find(([k]) => k.includes('eth_getTransactionByHash'))[1].result.input;
const plain = JSON.stringify(preimages(call));
out.calldata = { found: plain !== 'null', wrapped: JSON.stringify(preimages('0xdeadbeef' + '00'.repeat(37) + call.slice(2) + '00'.repeat(5))) === plain,
  shifted: preimages('0x1' + call.slice(2) + '0'), cut: preimages(call.slice(0, 500)), none: preimages('0x') };
console.log(JSON.stringify(out));
