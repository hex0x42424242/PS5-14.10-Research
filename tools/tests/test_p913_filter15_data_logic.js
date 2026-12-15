/*
 * Offline dry-run of probes/phase13_webkit/p913_filter15_data_timespec.js -- no console.
 *
 * Runs the REAL payload against a model of the attach body read from the 13.60 image
 * (SESSION_2026-12-14.md section 2l):
 *   copyin(kev->data, &ts, 0x10)   -> EFAULT (14) when data is not a readable user address
 *   EV_ONESHOT                      -> EINVAL (22)
 *   ts.tv_sec > 99                  -> EINVAL (22)
 *   otherwise                       -> attaches a timer, and a later poll returns 1 event with
 *                                     filter -15 once the interval has passed
 * The mmap page lives at BACKING+0x18000, INSIDE the modelled stage buffer, so the store_rax
 * writes and the read_memory readbacks touch the same bytes (as in test_p907).
 *
 * Scenarios:
 *   timer          14.10's -15 is the 13.60 timer; the event fires       -> FILTER15_TIMER_FIRED
 *   attached       attaches, but the event has not fired by the poll     -> FILTER15_ATTACHED_NO_EVENT
 *   not_data       the attach faults with EFAULT whatever data is        -> FAULT_NOT_DATA
 *   einval         the attach rejects the shape with EINVAL              -> ATTACH_22
 *   ctl_soft       the old-shape control does NOT fault                  -> VOID_control_not_EFAULT
 *   store_fizzles  store_rax never lands; readback mismatch              -> WRITE_OUTSIDE_STAGE_FAILED
 *   ctl_repaint_fail the repaint readback mismatches                     -> CONTROL_REPAINT_FAILED
 *   attach_kill    the attach kevent kills the process                   -> no FT_SUM
 *   mmap_refused / kq_refused
 * usage: node tools/tests/test_p913_filter15_data_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p913_filter15_data_timespec.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x18000);
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  const timersFire = { timer: true, attached: false, not_data: false, einval: false, ctl_soft: true, store_fizzles: true, ctl_repaint_fail: true, attach_kill: true }[mode];
  return {
    dead: false, open: false, kevents: [], stores: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.store_rax) {                   // pop rax; pop rdi; mov [rdi], rax; ret
        this.stores++;
        if (args.length !== 1) throw new Error('ABI-VIOLATION: store item must carry exactly one arg (the address)');
        if (mode === 'store_fizzles') return 0n;       // the write silently does not land
        // ctl_repaint_fail: only the repaint's flags store (it carries Q1_OLD) does not land; the
        // paint's store to the same address carries Q1_ADD and must land
        if (mode === 'ctl_repaint_fail' && BigInt(args[0]) === PAGE + 8n && rax === 0x11fff1n) return 0n;
        const rel = Number(args[0]) - BACKING;
        if (rel < 0 || rel + 8 > STAGE_SIZE) throw new Error('MODEL-VIOLATION: store outside the modelled buffer');
        state.view.setBigUint64(rel, BigInt.asUintN(64, rax), true);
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
        if (!this.open || a[0] !== 5) throw new Error('ABI-VIOLATION: kevent shape');
        const isAdd = (a[1] !== 0 && a[2] === 1 && a[3] === 0 && a[4] === 0 && a[5] === 0);
        const isPoll = (a[1] === 0 && a[2] === 0 && a[3] === Number(PAGE) + 0x80 && a[4] === 1 && a[5] === Number(PAGE) + 0x60);
        if (!isAdd && !isPoll) throw new Error('ABI-VIOLATION: kevent shape (neither add nor poll) ' + JSON.stringify(a));
        if (isAdd) {
          if (a[1] !== Number(PAGE)) throw new Error('MODEL-VIOLATION: the changelist is not the page');
          const o = a[1] - BACKING;
          const ident = state.view.getBigUint64(o, true), q1 = state.view.getBigUint64(o + 8, true), data = state.view.getBigUint64(o + 0x10, true), udata = state.view.getBigUint64(o + 0x18, true);
          const filter = Number(BigInt.asUintN(16, q1 & 0xffffn)), flags = Number(BigInt.asUintN(16, (q1 >> 16n) & 0xffffn)), fflags = Number(q1 >> 32n);
          if (filter !== 0xfff1 || fflags !== 0) throw new Error('ABI-VIOLATION: kevent is not filter -15 with fflags 0');
          this.kevents.push({ kind: 'add', flags, data, ident, udata });
          if (mode === 'attach_kill' && !(flags & 0x10)) { this.dead = true; throw new Error('PROCESS-KILLED-BY-ATTACH-KEVENT'); }
          // ctl_soft: the old shape no longer faults on this firmware; the control answers 0
          // and nothing is armed. It must short-circuit before any copyin.
          if (mode === 'ctl_soft' && (flags & 0x10)) return 0n;
          if (mode === 'not_data') { setErrno(14); return NEG1; }
          // the attach body's order, from 0x317470: copyin(data) FIRST (0x3174b5), then the
          // EV_ONESHOT test (0x3174c2), then tv_sec <= 99 (0x3174d5)
          const drel = data === 0n ? -1 : Number(data) - BACKING;
          if (data === 0n || drel < 0 || drel + 16 > STAGE_SIZE) { setErrno(14); return NEG1; }
          if (flags & 0x10) { setErrno(22); return NEG1; }
          if (mode === 'einval') { setErrno(22); return NEG1; }
          const sec = state.view.getBigUint64(drel, true), nsec = state.view.getBigUint64(drel + 8, true);
          if (sec > 99n || nsec >= 1000000000n) { setErrno(22); return NEG1; }
          this.armed = true;
          return 0n;
        }
        // the poll: a zero timespec at page+0x60
        const trel = a[5] - BACKING;
        if (state.view.getBigUint64(trel, true) !== 0n || state.view.getBigUint64(trel + 8, true) !== 0n) throw new Error('MODEL-VIOLATION: the poll timeout is not a zero timespec');
        this.kevents.push({ kind: 'poll' });
        if (mode === 'ctl_soft') return 0n;
        if (this.armed && timersFire) {
          state.view.setBigUint64(a[3] - BACKING + 8, 0xfff1n, true);    // event: filter -15, flags 0
          return 1n;
        }
        return 0n;
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view };
  const kernel = makeKernel(mode, state);
  kernel.armed = false;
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
    'return { run: poc_run, done: poc_done, get K() { return globalThis.FT; }, gt: globalThis };');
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
    setup: find(/^FT_SETUP /), r1: find(/^FT_R1 /), r2: find(/^FT_R2 /), sum: find(/^FT_SUM /),
    writes: beacons.filter(b => /^FT_WRITE /.test(b)),
    calls: beacons.filter(b => /^FT_CALL /.test(b)).map(b => /op=([a-z_]+)/.exec(b)[1]) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));

const ALL = ['timer', 'attached', 'not_data', 'einval', 'ctl_soft', 'store_fizzles', 'ctl_repaint_fail', 'attach_kill', 'mmap_refused', 'kq_refused'];

/* structural checks, every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  if (mode !== 'attach_kill') check(tag + 'exactly one FT_SUM', s.beacons.filter(b => /^FT_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^FT_SUM /.test(b)).length);
  if (mode !== 'attach_kill') check(tag + 'the process survives', s.died === null && !s.kernel.dead, s.died || 'alive');
}

/* the two kevents the happy path must issue, in order */
for (const mode of ['timer', 'attached', 'einval', 'ctl_soft']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  const adds = s.kernel.kevents.filter(k => k.kind === 'add');
  check(tag + 'the attach kevent is {ident 0, filter -15, EV_ADD, data = page+0x40, udata 0}', adds.length >= 1 && adds[0].flags === 1 && adds[0].data === PAGE + 0x40n && adds[0].ident === 0n && adds[0].udata === 0n,
    adds[0] ? 'flags=0x' + adds[0].flags.toString(16) + ' data=0x' + adds[0].data.toString(16) : 'none');
  check(tag + 'the control kevent is the p904 shape {EV_ADD|EV_ONESHOT, data 0}', adds.length === 2 && adds[1].flags === 0x11 && adds[1].data === 0n,
    adds[1] ? 'flags=0x' + adds[1].flags.toString(16) + ' data=' + adds[1].data : 'none');
  check(tag + 'the call order is paint, attach, repaint_control, control_old_shape, poll', s.calls.join(',') === 'paint,attach,repaint_control,control_old_shape,poll', s.calls.join(','));
  check(tag + 'one poll in the run', s.kernel.kevents.filter(k => k.kind === 'poll').length === 1, 'polls=' + s.kernel.kevents.filter(k => k.kind === 'poll').length);
}

/* verdicts */
{
  const s = runScenario('timer');
  check('[timer] both readbacks ok', s.writes.length === 2 && s.writes.every(w => /readback=ok\b/.test(w)), s.writes.join(' / '));
  check('[timer] attach ret 0, control -1 errno 14, poll 1', !!s.sum && /attach=0\b/.test(s.sum) && /control=-1\b/.test(s.sum) && /errno_control=14\b/.test(s.sum) && /poll=1\b/.test(s.sum), s.sum || 'none');
  check('[timer] event filter read back as -15', !!s.sum && /ev_filter=0xfff1\b/.test(s.sum), s.sum || 'none');
  check('[timer] verdict FILTER15_TIMER_FIRED', !!s.sum && /verdict=FILTER15_TIMER_FIRED\b/.test(s.sum), s.sum || 'none');
  check('[timer] ends after round 6 (7 plans)', s.rounds.length === 7, 'plans=' + s.rounds.length);
  check('[timer] six stores: 3 paint, 2 repaint, 1 sentinel', s.kernel.stores === 6, 'stores=' + s.kernel.stores);
}
{
  const s = runScenario('attached');
  check('[attached] attach 0, poll 0 -> FILTER15_ATTACHED_NO_EVENT', !!s.sum && /attach=0\b/.test(s.sum) && /poll=0\b/.test(s.sum) && /verdict=FILTER15_ATTACHED_NO_EVENT\b/.test(s.sum) && /ev_filter=none\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('not_data');
  check('[not_data] attach -1 errno 14 -> FAULT_NOT_DATA', !!s.sum && /attach=-1\b/.test(s.sum) && /errno_attach=14\b/.test(s.sum) && /verdict=FAULT_NOT_DATA\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('einval');
  check('[einval] attach -1 errno 22 -> ATTACH_22', !!s.sum && /attach=-1\b/.test(s.sum) && /errno_attach=22\b/.test(s.sum) && /verdict=ATTACH_22\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('ctl_soft');
  check('[ctl_soft] the control does not fault -> VOID, and no attach conclusion is drawn', !!s.sum && /control=0\b/.test(s.sum) && /ctl_ok=0\b/.test(s.sum) && /verdict=VOID_control_not_EFAULT\b/.test(s.sum) && !/FILTER15|FAULT_NOT_DATA/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('store_fizzles');
  check('[store_fizzles] the readback catches the silent non-write', s.writes.length === 1 && /readback=mismatch\b/.test(s.writes[0]) && /q1=0x0\b/.test(s.writes[0]), s.writes[0] || 'none');
  check('[store_fizzles] the probe stops BEFORE any kevent', s.died === null && s.kernel.kevents.length === 0 && !!s.sum && /verdict=WRITE_OUTSIDE_STAGE_FAILED\b/.test(s.sum), 'kevents=' + s.kernel.kevents.length);
}
{
  const s = runScenario('ctl_repaint_fail');
  check('[ctl_repaint_fail] the second readback catches the failed repaint', s.writes.length === 2 && /readback=ok\b/.test(s.writes[0]) && /which=control\|readback=mismatch\b/.test(s.writes[1]), s.writes.join(' / '));
  check('[ctl_repaint_fail] the probe stops after the attach, BEFORE the control kevent and the poll', s.died === null && !!s.r1 && s.kernel.kevents.filter(k => k.kind === 'add').length === 1 && s.kernel.kevents.filter(k => k.kind === 'poll').length === 0 && !!s.sum && /verdict=CONTROL_REPAINT_FAILED\b/.test(s.sum),
    'adds=' + s.kernel.kevents.filter(k => k.kind === 'add').length + ' polls=' + s.kernel.kevents.filter(k => k.kind === 'poll').length);
  check('[ctl_repaint_fail] the attach result is still reported beside the verdict', !!s.sum && /attach=0\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('attach_kill');
  check('[attach_kill] reported as PROCESS-KILLED-BY-ATTACH-KEVENT', /PROCESS-KILLED-BY-ATTACH-KEVENT/.test(s.died || ''), s.died || '');
  check('[attach_kill] the paint readback passed and FT_R1 is the last record; no FT_SUM is fabricated', s.writes.length === 1 && /readback=ok/.test(s.writes[0]) && !!s.r1 === false && !s.sum, 'write=' + !!s.writes[0] + ' r1=' + !!s.r1 + ' sum=' + !!s.sum);
  check('[attach_kill] the attach round never completed', s.rounds.length === 3 && s.rounds[2].completed === false, 'plans=' + s.rounds.length);
}
{
  const s = runScenario('mmap_refused');
  check('[mmap_refused] no store, no kevent; reported', s.died === null && s.kernel.stores === 0 && s.kernel.kevents.length === 0 && !!s.sum && /verdict=mmap_refused\b/.test(s.sum), 'stores=' + s.kernel.stores + ' kevents=' + s.kernel.kevents.length);
}
{
  const s = runScenario('kq_refused');
  check('[kq_refused] no store, no kevent; reported', s.died === null && s.kernel.stores === 0 && s.kernel.kevents.length === 0 && !!s.sum && /verdict=kqueue_refused\b/.test(s.sum), 'stores=' + s.kernel.stores + ' kevents=' + s.kernel.kevents.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
