// Comparison only: the published SDK (flyai-agent-log 0.15.0) on the ERC's own vectors. Nothing here feeds the verifier.
import { readFileSync, writeFileSync } from "node:fs";
const here = new URL("./", import.meta.url);
const sdk = await import(new URL(".cache/flyai-sdk/index.js", here));
const v = JSON.parse(readFileSync(new URL("vectors/upstream/test-vectors.json", here)));
const out = [];
const cmp = (item, got, want) => out.push({ item, agrees: got === want, sdk: String(got).slice(0, 300), erc: String(want).slice(0, 300) });
cmp("entriesRoot", sdk.merkleRoot(v.entries), v.entriesRoot);
cmp("messageLeaf (pq-leaf-v1)", sdk.leafOf("pq-leaf-v1", v.message, v.signature), v.messageLeaf);
cmp("attestationLeaf (pq-leaf-v2)", sdk.attestationLeaf(v.message, v.signature), v.attestationLeafV2);
cmp("walletSetHash", sdk.walletSetHash(v.v2.wallets), v.v2.walletSetHash);
cmp("resolutionsHash", sdk.resolutionsHash(v.v3.resolutions), v.v3.resolutionsHash);
cmp("proof for index 1", sdk.rootFromProof(v.messageLeaf, v.dayTree.proofForIndex1), v.dayTree.root);
cmp("public key from seed", sdk.generateKey(v.seed).publicKey, v.publicKey);
cmp("EMPTY_ROOT", sdk.merkleRoot([]), v.emptyRoot);
cmp("canonical message v1", sdk.dayMessage(21409, "2026-12-04", 3, v.entriesRoot), v.message);
cmp("agentId above 2^53 is exact", /"agent":(\d+)/.exec(sdk.dayMessage("9007199254740993", "2026-12-04", 0, v.emptyRoot))[1], "9007199254740993");
writeFileSync(new URL("evidence/sdk-comparison.json", here), JSON.stringify({ sdk: "flyai-agent-log 0.15.0 @ c9a70610", results: out }, null, 1) + "\n");
for (const r of out) console.log(r.agrees ? "agrees  " : "DIVERGES", r.item);
