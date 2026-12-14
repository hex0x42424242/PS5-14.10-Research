/*
 * anchor_pair.js -- does the AF_ROUTE leak track the kernel image base?
 *
 * The session-1 question: the RTM_GET over-read returns kernel pointers (ROUTE_SUM,
 * probe p901) and the Lua fault-code oracle measures the image base per boot (pods
 * 1001a/1002a). If (qword - base) is the SAME residue on two COLD boots, the leak is
 * anchored to the base and "KASLR defeated" becomes a computed claim; if the residues
 * differ, the leak is a disclosure only and the claim must be dropped.
 *
 * usage:
 *   node tools/tests/anchor_pair.js bootA.json bootB.json
 *
 * each boot json (fields are hex strings; route fields optional if "log" is given):
 *   {
 *     "boot": "A",
 *     "base": "0xffffffff91800000",              <- 1002a first present page
 *     "log":  "C:/Users/renat/AppData/Local/Temp/galb_s1a.log",   <- optional
 *     "r110": "0xffffffffd3643db7", "r138": "...", "r170": "...",
 *     "r148": "..."                              <- the canary, sanity only
 *   }
 * With "log", the LAST ROUTE_SUM beacon in that file fills r108/r110/r138/r148/r170/
 * r178/r188 automatically (multiple WebProcess restarts in one boot keep the same
 * slide -- the last one is as good as the first).
 */
'use strict';
const fs = require('fs');

function parseHex(v, what) {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]+$/.test(v)) throw new Error(what + ': expected 0x-hex string, got ' + JSON.stringify(v));
  return BigInt(v);
}

function fromLog(path) {
  const txt = fs.readFileSync(path, 'utf8');
  const matches = txt.match(/beacon ROUTE_SUM [^\r\n"]+/g) || [];
  if (matches.length === 0) throw new Error(path + ': no ROUTE_SUM beacon found');
  const last = matches[matches.length - 1].replace(/^beacon ROUTE_SUM\s*/, '');
  const out = {};
  for (const pair of last.split('|')) {
    const eq = pair.indexOf('=');
    if (eq > 0) out[pair.slice(0, eq)] = pair.slice(eq + 1);
  }
  console.log('  [log] ' + path + ': ' + matches.length + ' ROUTE_SUM beacon(s), using the last');
  return out;
}

function loadBoot(path) {
  const j = JSON.parse(fs.readFileSync(path, 'utf8'));
  if (j.log) Object.assign(j, fromLog(j.log));
  const need = ['base', 'r110', 'r138', 'r170'];
  for (const k of need) if (!j[k]) throw new Error(path + ': missing ' + k);
  const rec = { boot: j.boot || path, base: parseHex(j.base, 'base') };
  for (const k of ['r108', 'r110', 'r138', 'r148', 'r170', 'r178', 'r188']) {
    if (j[k]) rec[k] = parseHex(j[k], k);
  }
  return rec;
}

const argv = process.argv.slice(2).filter(x => !x.startsWith('--'));
if (argv.length < 2) {
  console.error('usage: node tools/tests/anchor_pair.js bootA.json bootB.json');
  process.exit(2);
}
const boots = argv.map(loadBoot);

console.log('\n=== per-boot values ===');
for (const b of boots) {
  console.log('boot ' + b.boot + ': base=0x' + b.base.toString(16));
  for (const k of ['r110', 'r138', 'r170', 'r178', 'r188']) {
    if (b[k]) console.log('  ' + k + ' = 0x' + b[k].toString(16).padStart(16, '0'));
  }
}

/* cold-boot sanity */
const bases = new Set(boots.map(b => b.base.toString(16)));
const canaries = new Set(boots.map(b => (b.r148 || 0n).toString(16)));
console.log('\n=== sanity ===');
console.log('bases differ across boots (real KASLR movement): ' + (bases.size === boots.length ? 'YES' : 'NO -- warm reboot? comparison inconclusive'));
if (boots.every(b => b.r148)) {
  console.log('canaries differ across boots (random per boot): ' + (canaries.size === boots.length ? 'YES' : 'NO -- suspicious: same boot, warm restart, or stale paste'));
}

console.log('\n=== residues (qword - base) ===');
const sites = ['r110', 'r138', 'r170', 'r178', 'r188'];
let allEqual = true;
for (const k of sites) {
  if (!boots.every(b => b[k] !== undefined)) continue;
  const residues = boots.map(b => b[k] - b.base);
  const equal = residues.every(v => v === residues[0]);
  if (!equal) allEqual = false;
  console.log(k + ': ' + residues.map((v, i) => 'boot' + boots[i].boot + '=0x' + BigInt.asUintN(64, v).toString(16).padStart(16, '0')).join('  ') + (equal ? '   [EQUAL]' : '   [DIFFER]'));
}

console.log('\n=== verdict ===');
if (bases.size !== boots.length) {
  console.log('INCONCLUSIVE: the two records carry the same image base (warm reboot or stale data).');
  console.log('Cold-boot both records and run again.');
} else if (allEqual) {
  console.log('ANCHORED: every tracked site moves with the image base by a constant residue.');
  console.log('The leak is tied to the base: base = qword - residue is computable per boot.');
  console.log('Next: use the residue to aim a read at the base and record what comes back.');
} else {
  console.log('NOT ANCHORED: at least one site does not track the base.');
  console.log('The AF_ROUTE over-read is a disclosure only; drop the "KASLR defeated" wording');
  console.log('and keep "kernel pointer leak [M]". The missing capability stays a chosen-address read.');
}
process.exit(0);
