// EIP-8209 commitments, second implementation: node check.mjs (no dependencies). Reads only `raw` of each vector in
// commitments.json, decodes it, elides the proofs as EIP-8141's elide() does, and hashes. Shares no code with the harness
// or EELS. Its Keccak-256 is that of research/erc8547/coordinations/check.mjs.
import { readFileSync } from 'node:fs';
import { keccak256 } from '../../erc8547/coordinations/check.mjs';

const PROOF = 3, ELIDED_FLAG = 0x40;

function decode(b, at = 0) { // -> [item, next offset]; an item is a Buffer or an array
  const p = b[at];
  if (p < 0x80) return [b.subarray(at, at + 1), at + 1];
  const list = p >= 0xc0, short = p - (list ? 0xc0 : 0x80);
  let start = at + 1, len = short;
  if (short > 55) {
    start += short - 55;
    len = Number('0x' + b.subarray(at + 1, start).toString('hex'));
  }
  const end = start + len;
  if (end > b.length) throw new Error('truncated');
  if (!list) return [b.subarray(start, end), end];
  const items = [];
  while (start < end) {
    const [x, next] = decode(b, start);
    items.push(x);
    start = next;
  }
  if (start !== end) throw new Error('bad list');
  return [items, end];
}

function head(offset, len) {
  if (len <= 55) return Buffer.from([offset + len]);
  let hex = len.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  return Buffer.from([offset + 55 + hex.length / 2, ...Buffer.from(hex, 'hex')]);
}

function encode(x) {
  if (Array.isArray(x)) {
    const body = Buffer.concat(x.map(encode));
    return Buffer.concat([head(0xc0, body.length), body]);
  }
  return x.length === 1 && x[0] < 0x80 ? x : Buffer.concat([head(0x80, x.length), x]);
}

function elide(frame) {
  const [mode, flags, target, limits, value, data] = frame;
  const f = flags.length ? flags[0] : 0;
  if (mode.length !== 1 || mode[0] !== PROOF || f & ELIDED_FLAG) return frame;
  const end = 2 + data[0] + data[1]; // k || m || key || msg
  const n = Buffer.alloc(4);
  n.writeUInt32BE(data.length - end);
  return [mode, Buffer.from([f | ELIDED_FLAG]), target, limits, value, Buffer.concat([data.subarray(0, end), n])];
}

export function commitment(raw) {
  if (raw[0] !== 6) throw new Error('not a frame transaction');
  const [tx, end] = decode(raw, 1);
  if (end !== raw.length) throw new Error('trailing bytes');
  return '0x' + Buffer.from(keccak256(encode(tx[4].map(elide)))).toString('hex'); // chain_id, nonce_keys, nonce, sender, frames, ...
}

const vectors = JSON.parse(readFileSync(new URL('./commitments.json', import.meta.url)));
let good = 0;
for (const v of vectors) {
  const got = commitment(Buffer.from(v.raw.slice(2), 'hex'));
  const ok = got === v.commitment;
  good += ok;
  console.log(ok ? 'ok ' : 'BAD', v.name, got);
}
console.log(`${good}/${vectors.length} commitments`);
process.exit(good === vectors.length ? 0 : 1);
