// Runs the JavaScript node's signature library (noble post-quantum, the one the JavaScript node ships in its vendor
// folder) on the cases that `nostra-rs fuzz-make` wrote, and lists every case where it and the Rust libraries
// (fips204, fips205) disagree.
//
//   node fuzz/check.mjs out/fuzz-cases.jsonl <folder with ml-dsa.js and slh-dsa.js>
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [cases, library] = process.argv.slice(2);
if (!cases || !library) {
  console.error('usage: node fuzz/check.mjs out/fuzz-cases.jsonl <folder with ml-dsa.js and slh-dsa.js>');
  process.exit(2);
}
const load = name => import(pathToFileURL(resolve(library, name)).href);
const { ml_dsa65 } = await load('ml-dsa.js');
const { slh_dsa_sha2_128s } = await load('slh-dsa.js');

const SCHEMES = { 'ml-dsa-65': ml_dsa65, 'slh-dsa-sha2-128s': slh_dsa_sha2_128s };
const bytes = hex => Uint8Array.from(hex.match(/../g) ?? [], pair => parseInt(pair, 16));
const tally = new Map();
let disagree = 0;
for (const line of readFileSync(cases, 'utf8').split('\n').filter(Boolean)) {
  const c = JSON.parse(line);
  const scheme = SCHEMES[c.kind];
  if (!scheme || typeof c.rust !== 'boolean' || ![c.sig, c.msg, c.pk].every(hex => /^([0-9a-f]{2})+$/.test(hex))) {
    console.error(`A case this script can't read: ${String(line).slice(0, 80)}`);
    process.exit(2);
  }
  let js;
  try { js = scheme.verify(bytes(c.sig), bytes(c.msg), bytes(c.pk)) === true; } catch { js = false; } // as the node does
  const key = `${c.kind} | ${c.case}`;
  const t = tally.get(key) ?? { cases: 0, valid: 0, disagree: 0 };
  t.cases++;
  if (js) t.valid++;
  if (js !== c.rust) { t.disagree++; disagree++; }
  tally.set(key, t);
}
for (const [key, t] of tally) console.log(`${key}: ${t.cases} cases, ${t.valid} valid, ${t.disagree} disagree`);
// Agreeing on nothing, or on "everything is refused", proves nothing: both must accept real signatures of each kind.
const unproven = Object.keys(SCHEMES).filter(kind => !tally.get(`${kind} | valid`)?.valid);
if (!disagree && unproven.length) {
  console.error(`Nothing proven: no valid signature was accepted for ${unproven.join(' and ')}.`);
  process.exit(2);
}
console.log(disagree ? `DISAGREE on ${disagree} cases` : 'The JavaScript and Rust libraries agree on every case.');
process.exit(disagree ? 1 : 0);
