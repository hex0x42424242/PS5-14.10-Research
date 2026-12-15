/*
 * Offline dry-run of probes/phase13_webkit/p907_filter15_mmap_changelist.js -- no console.
 *
 * Runs the REAL payload against a model. The mmap page lives at BACKING+0x18000, INSIDE the
 * modelled stage buffer, so that the store_rax write and the read_memory readback touch the
 * same bytes (on the console the page is outside the stage; what is under test here is the
 * probe's logic: the store item, the readback gate, the control).
 *
 * The model executes the plan item the way rop.js emits it: pop rax <rax>; pop rdi <args0>;
 * <address>. For address == store_rax it performs *(u64*)args[0] = rax. A switch makes the
 * store outside the stage silently NOT land (findings/state/STATE.md:2905 saw that on 14.00).
 * Scenarios for kevent with {filter -15} on the page:
 *   page_ok        page -> 0 (attached), arena control -> EFAULT  -> FILTER15_ATTACHED
 *   page_einval    page -> EINVAL 22, arena -> EFAULT              -> PAGE_22
 *   page_fault     page -> EFAULT, arena -> EFAULT                -> FAULT_ON_ANY_BUFFER
 *   void           arena control does NOT fault                    -> VOID
 *   store_fizzles  the store_rax write never lands; readback mismatch -> the probe stops
 *                  before any kevent with WRITE_OUTSIDE_STAGE_FAILED
 *   mmap_refused / kq_refused
 *   page_kill      the page kevent kills the process: FM_CALL is the last record
 * usage: node tools/tests/test_p907_filter15_mmap_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p907_filter15_mmap_changelist.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x18000);              // inside the modelled buffer so read_memory can see it
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  const pageAnswer = { page_ok: 0, page_einval: 22, page_fault: 14, void: 0, store_fizzles: 0, mmap_refused: 0, kq_refused: 0, page_kill: 0 }[mode];
  const arenaAnswer = (mode === 'void') ? 22 : 14;
  return {
    dead: false, open: false, kevents: 0, stores: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.store_rax) {                   // pop rax; pop rdi; mov [rdi], rax; ret
        this.stores++;
        if (args.length !== 1) throw new Error('ABI-VIOLATION: store item must carry exactly one arg (the address)');
        if (mode === 'store_fizzles') return 0n;       // the write silently does not land
        state.view.setBigUint64(Number(args[0]) - BACKING, BigInt.asUintN(64, rax), true);
        return rax;
      }
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 362) { if (mode === 'kq_refused') return NEG1; this.open = true; return 5n; }
      if (rax === 477) {
        if (args.length !== 6 || a[0] !== 0 || a[1] !== 0x4000 || a[2] !== 3 || a[3] !== 0x1002 || Number(args[4]) !== 0xffffffff || a[5] !== 0) throw new Error('ABI-VIOLATION: mmap shape');
        if (mode === 'mmap_refused' || mode === 'kq_refused') return NEG1;
        return PAGE;
      }
      if (rax === 363) {
        if (!this.open || a[0] !== 5 || a[2] !== 1 || a[3] !== 0 || a[4] !== 0 || a[5] !== 0) throw new Error('ABI-VIOLATION: kevent shape');
        const isPage = Number(args[1]) === Number(PAGE);
        const isArena = Number(args[1]) === state.ev;
        if (!isPage && !isArena) throw new Error('MODEL-VIOLATION: changelist is neither the page nor the arena ev');
        const o = a[1] - BACKING;
        if (state.view.getBigUint64(o, true) !== 0n || state.view.getUint16(o + 8, true) !== 0xfff1 || state.view.getUint16(o + 10, true) !== 0x11 || state.view.getUint32(o + 12, true) !== 0) throw new Error('ABI-VIOLATION: kevent on the ' + (isPage ? 'page' : 'arena') + ' is not {ident 0, filter -15, EV_ADD|EV_ONESHOT, fflags 0}');
        this.kevents++; this.where.push(isPage ? 'page' : 'arena');
        if (isPage && mode === 'page_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-KEVENT-PAGE'); }
        const e = isPage ? pageAnswer : arenaAnswer;
        if (e === 0) return 0n;
        setErrno(e); return NEG1;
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
  kernel.where = [];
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
    'return { run: poc_run, done: poc_done, get K() { return globalThis.FM; }, gt: globalThis };');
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
      for (const c of calls) results.push(BigInt.asUintN(64, kernel.sys(BigInt(c.address), c.rax === undefined ? 0 : c.rax, c.args)));
      rounds[rounds.length - 1].completed = true;
      prev = results;
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, kernel, died, find, api,
    setup: find(/^FM_SETUP /), callBeacons: beacons.filter(b => /^FM_CALL /.test(b)),
    write: find(/^FM_WRITE /), r1: find(/^FM_R1 /), sum: find(/^FM_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

for (const mode of ['page_ok', 'page_einval', 'page_fault', 'void', 'store_fizzles', 'mmap_refused', 'kq_refused', 'page_kill']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax)));
  if (mode !== 'mmap_refused' && mode !== 'kq_refused') {
    const p1 = s.rounds[1] && s.rounds[1].plan;
    check(tag + 'round 1 is [store_rax(page+8, Q1), getpid]: one store, no syscall before it', p1 && p1.length === 2 && BigInt(p1[0].address) === T.store_rax && Number(p1[0].args[0]) === Number(PAGE) + 8 && p1[0].rax === 0x11fff1n && Number(p1[1].rax) === SYSCALL.getpid,
      p1 ? 'rax=0x' + (p1[0].rax === undefined ? '?' : BigInt(p1[0].rax).toString(16)) + ' addr=0x' + Number(p1[0].args[0]).toString(16) : 'none');
    check(tag + 'exactly one store_rax in the run', s.kernel.stores === 1, 'stores=' + s.kernel.stores);
  }
}

/* verdicts */
{
  const s = runScenario('page_ok');
  check('[page_ok] no death', s.died === null, s.died || '');
  check('[page_ok] the write readback is ok with q1 = 0x11fff1', !!s.write && /readback=ok\b/.test(s.write) && /q1=0x11fff1\b/.test(s.write), s.write || 'none');
  check('[page_ok] page kevent ret 0, arena control EFAULT', !!s.sum && /kevent_page=0\b/.test(s.sum) && /errno_page=0\b/.test(s.sum) && /errno_arena=14\b/.test(s.sum) && /ctl_ok=1/.test(s.sum), s.sum || 'none');
  check('[page_ok] verdict FILTER15_ATTACHED', !!s.sum && /verdict=FILTER15_ATTACHED\b/.test(s.sum), s.sum || 'none');
  check('[page_ok] kevents hit the page first and the arena second', s.kernel.where.join(',') === 'page,arena', s.kernel.where.join(','));
  check('[page_ok] ends after round 4 (5 plans)', s.rounds.length === 5, 'plans=' + s.rounds.length);
  check('[page_ok] exactly one FM_SUM in the run (the console showed two when the summary fell into the else branch)', s.beacons.filter(b => /^FM_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^FM_SUM /.test(b)).length);
  check('[page_ok] the summary round is 4 and reads the arena control, not the pid', !!s.sum && /kevent_arena=-1\b/.test(s.sum) && /errno_arena=14\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('page_einval');
  check('[page_einval] page EINVAL 22 is named PAGE_22, not a fault', !!s.sum && /errno_page=22\b/.test(s.sum) && /verdict=PAGE_22\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('page_fault');
  check('[page_fault] both EFAULT: verdict FAULT_ON_ANY_BUFFER', !!s.sum && /errno_page=14\b/.test(s.sum) && /errno_arena=14\b/.test(s.sum) && /verdict=FAULT_ON_ANY_BUFFER\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('void');
  check('[void] arena control not EFAULT: verdict VOID, no page conclusion', !!s.sum && /verdict=VOID_arena_control_not_EFAULT\b/.test(s.sum) && !/FILTER15|FAULT_ON_ANY|PAGE_/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('store_fizzles');
  check('[store_fizzles] the readback catches the silent non-write', !!s.write && /readback=mismatch\b/.test(s.write) && /q1=0x0\b/.test(s.write), s.write || 'none');
  check('[store_fizzles] the probe stops BEFORE any kevent', s.died === null && s.kernel.kevents === 0 && !!s.sum && /verdict=WRITE_OUTSIDE_STAGE_FAILED\b/.test(s.sum), (s.died || 'alive') + ' kevents=' + s.kernel.kevents);
  check('[store_fizzles] exactly one FM_SUM', s.beacons.filter(b => /^FM_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^FM_SUM /.test(b)).length);
}
{
  const s = runScenario('mmap_refused');
  check('[mmap_refused] no store, no kevent; reported', s.died === null && s.kernel.stores === 0 && s.kernel.kevents === 0 && !!s.sum && /verdict=mmap_refused\b/.test(s.sum), (s.died || 'alive') + ' stores=' + s.kernel.stores + ' kevents=' + s.kernel.kevents);
}
{
  const s = runScenario('kq_refused');
  check('[kq_refused] no store, no kevent; reported', s.died === null && s.kernel.stores === 0 && s.kernel.kevents === 0 && !!s.sum && /verdict=kqueue_refused\b/.test(s.sum), (s.died || 'alive') + ' stores=' + s.kernel.stores + ' kevents=' + s.kernel.kevents);
}
{
  const s = runScenario('page_kill');
  check('[page_kill] reported as PROCESS-KILLED-BY-KEVENT-PAGE', /PROCESS-KILLED-BY-KEVENT-PAGE/.test(s.died || ''), s.died || '');
  check('[page_kill] the write readback passed before the kill, and no FM_SUM is fabricated after it', !!s.write && /readback=ok/.test(s.write) && !s.sum && !s.r1, 'write=' + !!s.write + ' sum=' + !!s.sum);
  check('[page_kill] the kill round never completed', s.rounds.length === 3 && s.rounds[2].completed === false, 'plans=' + s.rounds.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
