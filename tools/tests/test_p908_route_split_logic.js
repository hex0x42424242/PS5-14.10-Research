/*
 * Offline dry-run of probes/phase13_webkit/p908_route_addr_split.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model that answers a routing-socket
 * RTM_GET with a reply whose length is whatever the scenario says, per rtm_addrs. The model
 * builds the reply the way the 13.60 rt_msg2 does (header 0x98, then SA_SIZE of each address
 * present), and each scenario is a different hypothesis about what 14.10 puts in each slot:
 *
 *   both_echoed  0x1 -> 0xf0, 0x40 -> 0x198, 0x41 -> 0x1c8  (13.60 arithmetic for the single
 *                slots, the measured length for the pair: the pair's 0x1c8 then cannot be
 *                0x58 + 0xff, and the probe must say so rather than name a slot)
 *   dst_replaced 0x1 -> 0xc8 (DST sa_len 0x30), 0x40 -> 0x198, 0x41 -> 0x1c8
 *   auth_short   0x1 -> 0xf0, 0x40 -> 0xe8 (AUTHOR echoed as 0x10?), 0x41 -> 0x1c8
 *   ctl_off      the 0x41 control does not give 0x1c8 -> VOID
 *   bad_fd       the socket call does not return 5 in step 2 -> that step is STEP_INVALID,
 *                and the verdict is VOID (never a conclusion built on a wrong fd)
 *   no_reply     recvfrom returns -1 for a step -> reported, and the step's length is not
 *                used as evidence of anything
 *   kill         the first write kills the process: the step's calls are the only record
 *
 * The model checks the request on every write: 0x1f0 bytes, version 5, type 4, and the
 * rtm_addrs the step intends, and that the 496 bytes are the p901 request (so the split
 * changes ONLY rtm_addrs).
 * usage: node tools/tests/test_p908_route_split_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p908_route_addr_split.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));
const REQ_HEX = fs.readFileSync(path.join(ROOT, 'tmp', 'route_req_496.hex'), 'utf8').trim();

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const T = { syscall_wrapper: 0x820000000n };

// the reply each scenario gives, by rtm_addrs, as [dst_sa_len, author_sa_len] (null = not echoed)
const SHAPES = {
  both_echoed:  { 0x1: [0x58, null], 0x40: [null, 0xff], 0x41: [0x58, 0xff] },
  dst_replaced: { 0x1: [0x30, null], 0x40: [null, 0xff], 0x41: [0x30, 0xff] },
  auth_short:   { 0x1: [0x58, null], 0x40: [null, 0x10], 0x41: [0x58, 0x10] },
  ctl_off:      { 0x1: [0x58, null], 0x40: [null, 0xff], 0x41: [0x58, 0xff] },
  bad_fd:       { 0x1: [0x58, null], 0x40: [null, 0xff], 0x41: [0x58, 0xff] },
  no_reply:     { 0x1: [0x58, null], 0x40: [null, 0xff], 0x41: [0x58, 0xff] },
  kill:         { 0x1: [0x58, null], 0x40: [null, 0xff], 0x41: [0x58, 0xff] },
};
// where the measured 0x1c8 must come from, per scenario: lengths by addrs
const OVER = { both_echoed: { 0x41: 0x1c8 }, dst_replaced: { 0x41: 0x1c8 }, auth_short: { 0x41: 0x1c8 }, ctl_off: { 0x41: 0x1f0 } };

function makeKernel(mode, state) {
  return {
    dead: false, open: false, writes: [], steps: 0,
    sys(rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 97) {                                             // socket
        if (a[0] !== 17 || a[1] !== 3) throw new Error('ABI-VIOLATION: socket must be AF_ROUTE/SOCK_RAW');
        this.steps++;
        this.open = true;
        return (mode === 'bad_fd' && this.steps === 2) ? 7n : 5n;
      }
      if (rax === 105) { if (!this.open) throw new Error('MODEL-VIOLATION: setsockopt on a closed socket'); return 0n; }
      if (rax === 240) return 0n;                                   // nanosleep
      if (rax === 6) { if (!this.open) throw new Error('MODEL-VIOLATION: close on a closed socket'); this.open = false; return 0n; }
      if (rax === 4) {                                              // write(fd, req, 0x1f0)
        if (!this.open || a[0] !== 5 || a[2] !== 0x1f0) throw new Error('ABI-VIOLATION: write shape fd=' + a[0] + ' len=' + a[2]);
        if (mode === 'kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-WRITE'); }
        const sv = state.view, o = a[1] - BACKING;
        if (sv.getUint16(o, true) !== 0x1f0 || sv.getUint8(o + 2) !== 5 || sv.getUint8(o + 3) !== 4) throw new Error('ABI-VIOLATION: request header');
        const addrs = sv.getUint32(o + 0x0c, true);
        if (![1, 0x40, 0x41].includes(addrs)) throw new Error('ABI-VIOLATION: rtm_addrs 0x' + addrs.toString(16));
        // every byte except the rtm_addrs field must still be the p901 request
        const req = Buffer.from(REQ_HEX, 'hex');
        for (let i = 0; i < 496; i++) {
          if (i >= 0x0c && i < 0x10) continue;
          if (sv.getUint8(o + i) !== req[i]) throw new Error('MODEL-VIOLATION: request byte ' + i + ' differs from the p901 request');
        }
        this.writes.push(addrs);
        state.lastAddrs = addrs;
        return 0x1f0n;
      }
      if (rax === 29) {                                             // recvfrom(fd, rep, 0x1f0, 0,0,0)
        if (!this.open || a[0] !== 5 || a[2] !== 0x1f0) throw new Error('ABI-VIOLATION: recvfrom shape');
        if (mode === 'no_reply' && this.steps === 2) return NEG1;
        const addrs = state.lastAddrs;
        const shape = SHAPES[mode][addrs];
        const sv = state.view, o = a[1] - BACKING;
        for (let i = 0; i < 0x200; i++) sv.setUint8(o + i, 0);
        let len = 0x98;
        let bits = 0, off = 0x98;
        if (shape[0] !== null) { const sz = (shape[0] + 7) & ~7; sv.setUint8(o + off, shape[0]); sv.setUint8(o + off + 1, 2); bits |= 1; off += sz; len += sz; }
        if (shape[1] !== null) { const sz = (shape[1] + 7) & ~7; sv.setUint8(o + off, shape[1]); sv.setUint8(o + off + 1, 28); bits |= 0x40; off += sz; len += sz; }
        const finalLen = (OVER[mode] && OVER[mode][addrs]) || len;
        sv.setUint16(o, finalLen, true); sv.setUint8(o + 2, 5); sv.setUint8(o + 3, 4); sv.setUint32(o + 0x0c, bits, true);
        return BigInt(finalLen);
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view, lastAddrs: 0 };
  const kernel = makeKernel(mode, state);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.RS; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL,
    (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt);
  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 24; round++) {
      if (kernel.dead) break;
      if (round > 0) { api.gt.POC_ROUND = round; api.gt.POC_PREV = prev; }
      const plan = api.run() || [];
      rounds.push({ round, plan, completed: false });
      const calls = [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }].concat(plan);
      const results = [];
      for (const c of calls) results.push(BigInt.asUintN(64, kernel.sys(Number(c.rax), c.args)));
      rounds[rounds.length - 1].completed = true;
      prev = results;
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, kernel, died, find, api,
    steps: beacons.filter(b => /^RS_STEP /.test(b)), sum: find(/^RS_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

/* plan shape, every scenario */
for (const mode of Object.keys(SHAPES)) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  const p0 = s.rounds[0] && s.rounds[0].plan;
  check(tag + 'round 0 is the p901 six-call shape for addrs=0x1: socket, setsockopt, write, nanosleep, recvfrom, close',
    p0 && p0.length === 6 && p0.map(c => Number(c.rax)).join(',') === [97, 105, 4, 240, 29, 6].join(','),
    p0 ? p0.map(c => Number(c.rax)).join(',') : 'none');
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload (request = p901 bytes, only rtm_addrs differs)', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only the syscall wrapper is ever called', !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper)));
  if (mode !== 'kill') {
    check(tag + 'the three writes carry rtm_addrs 0x1, 0x40, 0x41 in that order', s.kernel.writes.join(',') === '1,64,65', s.kernel.writes.map(x => '0x' + x.toString(16)).join(','));
    check(tag + 'each step closes its socket and the next opens a fresh one (3 sockets)', s.kernel.steps === 3, 'sockets=' + s.kernel.steps);
  }
}

/* verdicts */
{
  const s = runScenario('both_echoed');
  check('[both_echoed] no death', s.died === null, s.died || '');
  check('[both_echoed] the single-slot lengths are read on the device: 0xf0 and 0x198, with DST sa_len 0x58 at +0x98',
    s.steps.length === 3 && /step=dst_only\|recv=240\|mlen=0xf0\(exp 0xf0\)/.test(s.steps[0]) && /dst_sa_len=0x58\|dst_fam=2/.test(s.steps[0]) && /next_off=0xf0\|next_sa_len=0x0/.test(s.steps[0]),
    s.steps[0] || 'none');
  check('[both_echoed] AUTHOR-only reply: mlen 0x198, and the first address IS the author (family 28)',
    /step=author_only\|recv=408\|mlen=0x198\(exp 0x198\)/.test(s.steps[1]) && /dst_sa_len=0xff\|dst_fam=28/.test(s.steps[1]), s.steps[1] || 'none');
  check('[both_echoed] verdict: both echoed, yet 0x41 gives 0x1c8 (names no slot)', !!s.sum && /verdict=BOTH_ECHOED_yet_0x41_gives_0x1c8\b/.test(s.sum) && /ctl_ok=1/.test(s.sum), s.sum || 'none');
  check('[both_echoed] ends after round 3 (4 plans)', s.rounds.length === 4, 'plans=' + s.rounds.length);
}
{
  const s = runScenario('dst_replaced');
  check('[dst_replaced] verdict names the DST and its real sa_len 0x30', !!s.sum && /verdict=DST_REPLACED_sa_len_0x30\b/.test(s.sum) && /dst_only=0xc8\b/.test(s.sum), s.sum || 'none');
  check('[dst_replaced] the DST sockaddr read from the reply carries sa_len 0x30', /step=dst_only.*dst_sa_len=0x30\|/.test(s.steps[0]), s.steps[0] || 'none');
}
{
  const s = runScenario('auth_short');
  check('[auth_short] verdict names the AUTHOR slot and the length 14.10 echoes (0x10, i.e. not 0xff)', !!s.sum && /verdict=AUTHOR_REPLACED_len_0x10\b/.test(s.sum) && /author_only=0xa8\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('ctl_off');
  check('[ctl_off] control is not 0x1c8: verdict VOID, no slot is named', !!s.sum && /verdict=VOID_control_not_0x1c8\b/.test(s.sum) && !/DST_REPLACED|AUTHOR_REPLACED|BOTH_ECHOED/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('bad_fd');
  check('[bad_fd] no death', s.died === null, s.died || '');
  check('[bad_fd] the step whose socket returned 7 is STEP_INVALID and its length is not used', s.steps.length === 3 && /step=author_only\|fd=7\|write=496\|verdict=STEP_INVALID/.test(s.steps[1]), s.steps[1] || 'none');
  check('[bad_fd] verdict is VOID, never a conclusion from a wrong fd', !!s.sum && /verdict=VOID_a_step_was_invalid\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('no_reply');
  check('[no_reply] recvfrom -1 is reported in the step line (recv=-1) and the verdict is VOID', s.died === null && /step=author_only\|recv=-1\|/.test(s.steps[1]) && !!s.sum && /verdict=VOID_/.test(s.sum), [s.steps[1], s.sum].join(' | '));
}
{
  const s = runScenario('kill');
  check('[kill] reported as PROCESS-KILLED-BY-WRITE', /PROCESS-KILLED-BY-WRITE/.test(s.died || ''), s.died || '');
  check('[kill] no RS_STEP or RS_SUM is fabricated', s.steps.length === 0 && !s.sum, 'steps=' + s.steps.length + ' sum=' + !!s.sum);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
