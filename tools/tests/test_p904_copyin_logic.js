/*
 * Offline dry-run of probes/phase13_webkit/p904_copyin_oracle.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model that answers the three
 * readings of the probe. The model has two independent switches, because the question has
 * two independent unknowns:
 *   arena   -- whether the kernel can copyin from the arena ('ok' | 'EFAULT' | 'offset')
 *   ctl     -- what write(-1, arena, n) answers ('EBADF' if the fd is checked first, 'EFAULT'
 *              if the buffer is touched first)
 * Scenarios:
 *   arena_fault   -- both kevent calls EFAULT, control EBADF   -> ARENA_NOT_COPYIN
 *   struct_fault  -- only the start copy faults, control EBADF  -> OFFSET_DEPENDENT
 *   arena_ok      -- neither kevent faults (EINVAL), control EBADF -> ARENA_COPYIN_OK
 *   void          -- control answers EFAULT too                 -> VOID (the readings mean nothing)
 *   kevent_kill   -- the first kevent kills: CI_CALL is the only record
 *   kq_refused    -- kqueue() returns -1
 * usage: node tools/tests/test_p904_copyin_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p904_copyin_oracle.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n };

function makeKernel(mode, state) {
  const arenaMode = { arena_fault: 'EFAULT', struct_fault: 'offset', arena_ok: 'ok', void: 'EFAULT', kevent_kill: 'ok', kq_refused: 'ok' }[mode];
  const ctlMode = (mode === 'void') ? 'EFAULT' : 'EBADF';
  return {
    dead: false, open: false, kevents: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 362) { if (mode === 'kq_refused') return NEG1; this.open = true; return 5n; }
      if (rax === 4) {                                   // write(-1, arena, 32): the negative control
        if (a[0] !== -1 || a[2] !== 32) throw new Error('MODEL-VIOLATION: control shape');
        if (ctlMode === 'EBADF') { setErrno(9); return NEG1; }
        setErrno(14); return NEG1;
      }
      if (rax === 363) {                                 // kevent(kq, changelist, 1, 0, 0, 0)
        if (!this.open || a[0] !== 5 || a[2] !== 1 || a[3] !== 0 || a[4] !== 0 || a[5] !== 0) throw new Error('ABI-VIOLATION: kevent shape');
        const off = a[1] - state.buf;
        if (off !== 0 && off !== 0x3e0) throw new Error('ABI-VIOLATION: changelist offset 0x' + off.toString(16));
        const o = a[1] - BACKING;
        if (state.view.getUint16(o + 8, true) !== 0xfff1 || state.view.getUint16(o + 10, true) !== 0x11) throw new Error('ABI-VIOLATION: kevent struct at 0x' + off.toString(16));
        this.kevents++;
        if (mode === 'kevent_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-KEVENT'); }
        if (arenaMode === 'EFAULT') { setErrno(14); return NEG1; }
        if (arenaMode === 'offset') { if (off === 0) { setErrno(14); return NEG1; } setErrno(22); return NEG1; }
        setErrno(22); return NEG1;                       // arena ok: the handler ran and rejected the filter
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view, buf: 0 };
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
    'return { run: poc_run, done: poc_done, get K() { return globalThis.CI; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL,
    (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt, read_memory);
  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 24; round++) {
      if (kernel.dead) break;                           // a dead process runs no further round
      if (round > 0) { api.gt.POC_ROUND = round; api.gt.POC_PREV = prev; }
      const plan = api.run() || [];
      rounds.push({ round, plan, completed: false });
      if (api.K && !state.buf) state.buf = api.K.buf;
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
    kq: find(/^CI_KQ /), callBeacons: beacons.filter(b => /^CI_CALL /.test(b)),
    r1: find(/^CI_R1 /), r2: find(/^CI_R2 /), sum: find(/^CI_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

for (const mode of ['arena_fault', 'struct_fault', 'arena_ok', 'void', 'kevent_kill', 'kq_refused']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'round 0 is a lone kqueue()', s.rounds[0] && s.rounds[0].plan.length === 1 && Number(s.rounds[0].plan[0].rax) === 362);
  check(tag + 'the arena buffer is one 0x400 malloc with the kevent painted at +0 and at +0x3e0', s.api.K && s.api.K.buf > BACKING,
    s.api.K ? 'buf=0x' + s.api.K.buf.toString(16) : 'none');
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only syscall_wrapper and errno_fn are ever called', !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn)));
  if (mode !== 'kq_refused' && mode !== 'kevent_kill') {
    check(tag + 'the two changelist pointers are arena+0 and arena+0x3e0, each with nchanges=1', s.kernel.kevents === 2 &&
      s.rounds[1].plan[0].args[1] === s.api.K.buf && s.rounds[2].plan[0].args[1] === s.api.K.buf + 0x3e0,
      'kevents=' + s.kernel.kevents);
    check(tag + 'the control is write(-1, arena+0, 32)', s.rounds[3] && Number(s.rounds[3].plan[0].rax) === 4 && Number(s.rounds[3].plan[0].args[0]) === -1 && Number(s.rounds[3].plan[0].args[2]) === 32);
  }
}

/* the four verdicts */
{
  const s = runScenario('arena_fault');
  check('[arena_fault] no death', s.died === null, s.died || '');
  check('[arena_fault] both kevent readings EFAULT, control EBADF', !!s.r1 && /errno=14\b/.test(s.r1) && !!s.r2 && /errno=14\b/.test(s.r2) && !!s.sum && /errno_ctl=9\b/.test(s.sum), [s.r1, s.r2, s.sum].join(' | '));
  check('[arena_fault] verdict ARENA_NOT_COPYIN', !!s.sum && /verdict=ARENA_NOT_COPYIN\b/.test(s.sum), s.sum || 'none');
  check('[arena_fault] ends after round 4 (5 plans)', s.rounds.length === 5, 'plans=' + s.rounds.length);
}
{
  const s = runScenario('struct_fault');
  check('[struct_fault] no death', s.died === null, s.died || '');
  check('[struct_fault] verdict OFFSET_DEPENDENT (start 14, end 22)', !!s.sum && /errno_start=14\b/.test(s.sum) && /errno_end=22\b/.test(s.sum) && /verdict=OFFSET_DEPENDENT\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('arena_ok');
  check('[arena_ok] no death', s.died === null, s.died || '');
  check('[arena_ok] verdict ARENA_COPYIN_OK: the copyin works, the EFAULT was the struct', !!s.sum && /errno_start=22\b/.test(s.sum) && /verdict=ARENA_COPYIN_OK_Keven_EFAULT_was_struct\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('void');
  check('[void] no death', s.died === null, s.died || '');
  check('[void] control answers EFAULT, so the verdict is VOID and names no conclusion about the arena', !!s.sum && /errno_ctl=14\b/.test(s.sum) && /ctl_ok=0/.test(s.sum) && /verdict=VOID_control_not_EBADF\b/.test(s.sum) && !/ARENA_/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('kevent_kill');
  check('[kevent_kill] reported as PROCESS-KILLED-BY-KEVENT', /PROCESS-KILLED-BY-KEVENT/.test(s.died || ''), s.died || '');
  check('[kevent_kill] CI_KQ and one CI_CALL are the only records; no CI_SUM fabricated', s.callBeacons.length === 1 && !s.sum && !s.r1 && !!s.kq,
    'beacons=' + s.beacons.length + ' callBeacons=' + s.callBeacons.length + ' sum=' + !!s.sum + ' r1=' + !!s.r1 + ' rounds=' + s.rounds.length);
}
{
  const s = runScenario('kq_refused');
  check('[kq_refused] no kevent and no write; reported', s.died === null && s.kernel.kevents === 0 && !!s.sum && /verdict=kqueue_refused\b/.test(s.sum), (s.died || 'alive') + ' kevents=' + s.kernel.kevents);
  check('[kq_refused] exactly one CI_SUM', s.beacons.filter(b => /^CI_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^CI_SUM /.test(b)).length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
