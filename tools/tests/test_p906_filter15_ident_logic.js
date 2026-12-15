/*
 * Offline dry-run of probes/phase13_webkit/p906_filter15_ident.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model whose kevent handler for
 * filter -15 answers by ident, which is exactly the unknown. The model is a table
 * (ident -> errno | 0) so each scenario is a different hypothesis about the filter:
 *   ident_is_addr   ident 0 -> EFAULT, any mapped user address -> accepted (ret 0)
 *   fault_not_ident every ident -> EFAULT
 *   partial         ident 0 -> EFAULT, the mmap page -> accepted, the arena -> EFAULT
 *   ident_einval    ident 0 -> EFAULT, a real address -> EINVAL (filter exists, rejects)
 *   void            ident 0 does NOT fault (p904 did not reproduce) -> VOID
 *   page_fallback   mmap refuses: the second reading uses the arena address instead
 *   kq_refused      kqueue returns -1
 *   ident0_kill     the ident-0 call kills the process: FI_CALL is the only record
 * The model also checks that every kevent carries filter -15 and EV_ADD|EV_ONESHOT and that
 * only the ident field changes between the three calls.
 * usage: node tools/tests/test_p906_filter15_ident_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p906_filter15_ident.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = 0x2003b8000n;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n };

function makeKernel(mode, state) {
  return {
    dead: false, open: false, kevents: 0, idents: [],
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 362) { if (mode === 'kq_refused') return NEG1; this.open = true; return 5n; }
      if (rax === 477) {
        if (args.length !== 6 || a[0] !== 0 || a[1] !== 0x4000 || a[2] !== 3 || a[3] !== 0x1002 || Number(args[4]) !== 0xffffffff || a[5] !== 0) throw new Error('ABI-VIOLATION: mmap shape');
        if (mode === 'page_fallback' || mode === 'kq_refused') return NEG1;
        return PAGE;
      }
      if (rax === 363) {
        if (!this.open || a[0] !== 5 || a[2] !== 1 || a[3] !== 0 || a[4] !== 0 || a[5] !== 0) throw new Error('ABI-VIOLATION: kevent shape');
        if (Number(args[1]) !== state.ev) throw new Error('MODEL-VIOLATION: changelist is not the ev buffer');
        const sv = state.view, o = a[1] - BACKING;
        const ident = sv.getBigUint64(o, true);
        if (sv.getUint16(o + 8, true) !== 0xfff1 || sv.getUint16(o + 10, true) !== 0x11 || sv.getUint32(o + 12, true) !== 0) throw new Error('ABI-VIOLATION: kevent is not {filter -15, EV_ADD|EV_ONESHOT, fflags 0}');
        this.kevents++; this.idents.push(ident);
        if (ident === 0n) {
          if (mode === 'ident0_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-KEVENT-IDENT0'); }
          if (mode === 'void') { setErrno(22); return NEG1; }
          setErrno(14); return NEG1;                     // p904, 20/20
        }
        const isPage = Number(ident) === Number(PAGE);
        const isArena = Number(ident) === state.ev + 0x20;
        if (!isPage && !isArena) throw new Error('MODEL-VIOLATION: ident is neither the page nor ev+0x20: 0x' + ident.toString(16));
        const answer = { ident_is_addr: 0, fault_not_ident: 14, partial: (isPage ? 0 : 14), ident_einval: 22, void: 0, page_fallback: 0, kq_refused: 0, ident0_kill: 0 }[mode];
        if (answer === 0) return 0n;
        setErrno(answer); return NEG1;
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view, ev: 0 };
  const kernel = makeKernel(mode, state);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  const read_memory = (address, length, label) => {
    const rel = Number(address) - BACKING;
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.FI; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL,
    (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt, read_memory);
  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 24; round++) {
      if (kernel.dead) break;
      if (round > 0) { api.gt.POC_ROUND = round; api.gt.POC_PREV = prev; }
      const plan = api.run() || [];
      rounds.push({ round, plan, completed: false });
      if (api.K && !state.ev) state.ev = api.K.ev;
      const calls = [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }].concat(plan);
      const results = [];
      for (const c of calls) results.push(BigInt.asUintN(64, kernel.sys(BigInt(c.address), c.rax, c.args)));
      rounds[rounds.length - 1].completed = true;
      prev = results;
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, kernel, died, find, api,
    setup: find(/^FI_SETUP /), callBeacons: beacons.filter(b => /^FI_CALL /.test(b)),
    r1: find(/^FI_R1 /), r2: find(/^FI_R2 /), sum: find(/^FI_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

for (const mode of ['ident_is_addr', 'fault_not_ident', 'partial', 'ident_einval', 'void', 'page_fallback', 'kq_refused', 'ident0_kill']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only syscall_wrapper and errno_fn are ever called', !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn)));
  if (mode !== 'kq_refused' && mode !== 'ident0_kill') {
    const ids = s.kernel.idents;
    check(tag + 'three kevents, the first with ident 0 (the control)', ids.length === 3 && ids[0] === 0n, 'kevents=' + ids.length + ' first=0x' + (ids[0] || 0n).toString(16));
    check(tag + 'the second ident is the mmap page, or ev+0x20 when mmap refused', (mode === 'page_fallback' && Number(ids[1]) === stateEv(s) + 0x20) || (mode !== 'page_fallback' && Number(ids[1]) === Number(PAGE)),
      'ident1=0x' + (ids[1] || 0n).toString(16));
    check(tag + 'the third ident is ev+0x20 (inside the arena)', Number(ids[2]) === stateEv(s) + 0x20, 'ident2=0x' + (ids[2] || 0n).toString(16));
  }
}
function stateEv(s) { return s.api.K ? s.api.K.ev : -1; }

/* verdicts */
{
  const s = runScenario('ident_is_addr');
  check('[ident_is_addr] no death', s.died === null, s.died || '');
  check('[ident_is_addr] ident0 EFAULT (control), both real addresses ret 0 errno 0', !!s.sum && /errno0=14\b/.test(s.sum) && /errno1=0\b/.test(s.sum) && /errno2=0\b/.test(s.sum) && /ctl_ok=1/.test(s.sum), s.sum || 'none');
  check('[ident_is_addr] verdict IDENT_IS_USER_ADDRESS', !!s.sum && /verdict=IDENT_IS_USER_ADDRESS\b/.test(s.sum), s.sum || 'none');
  check('[ident_is_addr] ends after round 4 (5 plans)', s.rounds.length === 5, 'plans=' + s.rounds.length);
}
{
  const s = runScenario('fault_not_ident');
  check('[fault_not_ident] no death', s.died === null, s.died || '');
  check('[fault_not_ident] all three EFAULT, verdict FAULT_NOT_IDENT', !!s.sum && /errno0=14\b/.test(s.sum) && /errno1=14\b/.test(s.sum) && /errno2=14\b/.test(s.sum) && /verdict=FAULT_NOT_IDENT\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('partial');
  check('[partial] page accepted, arena faults: verdict PARTIAL, not IDENT_IS_USER_ADDRESS', !!s.sum && /verdict=PARTIAL_one_address_works\b/.test(s.sum) && !/IDENT_IS_USER_ADDRESS/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('ident_einval');
  check('[ident_einval] a real address is judged EINVAL (not EFAULT): verdict IDENT_IS_USER_ADDRESS by this probe\'s rule', !!s.sum && /errno1=22\b/.test(s.sum) && /verdict=IDENT_IS_USER_ADDRESS\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('void');
  check('[void] ident 0 does not reproduce p904: verdict VOID, names no conclusion', !!s.sum && /verdict=VOID_ident0_not_EFAULT\b/.test(s.sum) && /ctl_ok=0/.test(s.sum) && !/IDENT_IS|FAULT_NOT/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('page_fallback');
  check('[page_fallback] mmap refused: both real-ident readings use arena addresses, no crash', s.died === null && s.kernel.kevents === 3 && !!s.sum && /ident_arena=/.test(s.sum), (s.died || 'alive') + ' kevents=' + s.kernel.kevents);
}
{
  const s = runScenario('kq_refused');
  check('[kq_refused] no kevent; reported', s.died === null && s.kernel.kevents === 0 && !!s.sum && /verdict=kqueue_refused\b/.test(s.sum), (s.died || 'alive') + ' kevents=' + s.kernel.kevents);
  check('[kq_refused] exactly one FI_SUM', s.beacons.filter(b => /^FI_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^FI_SUM /.test(b)).length);
}
{
  const s = runScenario('ident0_kill');
  check('[ident0_kill] reported as PROCESS-KILLED-BY-KEVENT-IDENT0', /PROCESS-KILLED-BY-KEVENT-IDENT0/.test(s.died || ''), s.died || '');
  check('[ident0_kill] FI_SETUP and one FI_CALL are the only records; no FI_SUM fabricated', !!s.setup && s.callBeacons.length === 1 && !s.sum && !s.r1,
    'setup=' + !!s.setup + ' calls=' + s.callBeacons.length + ' sum=' + !!s.sum);
  check('[ident0_kill] the kill round never completed', s.rounds.length === 2 && s.rounds[1].completed === false, 'plans=' + s.rounds.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
