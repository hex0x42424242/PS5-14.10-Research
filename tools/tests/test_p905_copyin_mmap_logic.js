/*
 * Offline dry-run of probes/phase13_webkit/p905_copyin_mmap.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model. The model has two switches:
 * what kevent answers for a changelist on the mmap page (the unknown), and what it answers
 * for the arena (p904 measured EFAULT, 9/9, so that is fixed unless a scenario says so).
 * Scenarios:
 *   mmap_ok       -- mmap page copies in (handler judges the empty kevent: EINVAL 22), arena
 *                    EFAULT  -> MMAP_COPYIN_OK
 *   mmap_zero     -- same, but the handler accepts the empty kevent and returns 0 -> MMAP_COPYIN_OK
 *   mmap_fault    -- the mmap page also EFAULT, arena EFAULT -> PROCESS_NO_COPYIN
 *   void          -- the arena control does NOT answer EFAULT -> VOID
 *   mmap_refused  -- mmap returns -1: no kevent is issued, reported
 *   kq_refused    -- kqueue returns -1: no kevent is issued, reported
 *   kevent_kill   -- the first kevent kills: CM_CALL is the only record
 * usage: node tools/tests/test_p905_copyin_mmap_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p905_copyin_mmap.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = 0x2003b8000n;                         // the address the 12-10 sandbox map recorded for anon mmap
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n };

function makeKernel(mode, state) {
  const mmapAnswer = { mmap_ok: 22, mmap_zero: 0, mmap_fault: 14, void: 22, mmap_refused: null, kq_refused: 22, kevent_kill: 0 }[mode];
  const arenaAnswer = (mode === 'void') ? 22 : 14;
  return {
    dead: false, open: false, kevents: 0, mmaps: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 362) { if (mode === 'kq_refused') return NEG1; this.open = true; return 5n; }
      if (rax === 477) {                                 // mmap(0, 0x4000, 3, 0x1002, 0xffffffff, 0)
        this.mmaps++;
        if (args.length !== 6 || a[0] !== 0 || a[1] !== 0x4000 || a[2] !== 3 || a[3] !== 0x1002 || a[5] !== 0) throw new Error('ABI-VIOLATION: mmap shape ' + a.join(','));
        // the fd slot: the Lua probes pass uint64(0xFFFFFFFF), which is +4294967295, not -1
        if (args[4] !== 0xffffffff && !(typeof args[4] === 'bigint' && args[4] === 0xffffffffn)) throw new Error('ABI-VIOLATION: mmap fd slot ' + args[4]);
        if (mode === 'mmap_refused') return NEG1;
        return PAGE;
      }
      if (rax === 363) {                                 // kevent(kq, changelist, 1, 0, 0, 0)
        if (!this.open || a[0] !== 5 || a[2] !== 1 || a[3] !== 0 || a[4] !== 0 || a[5] !== 0) throw new Error('ABI-VIOLATION: kevent shape');
        this.kevents++;
        const isPage = (Number(args[1]) === Number(PAGE));
        const isArena = (Number(args[1]) === state.arena);
        if (!isPage && !isArena) throw new Error('MODEL-VIOLATION: changelist pointer is neither the mmap page nor the arena: 0x' + Number(args[1]).toString(16));
        this.where.push(isPage ? 'page' : 'arena');
        if (isPage && mode === 'kevent_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-KEVENT'); }
        const e = isPage ? mmapAnswer : arenaAnswer;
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
  const state = { view: stage_view, arena: 0 };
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
    'return { run: poc_run, done: poc_done, get K() { return globalThis.CM; }, gt: globalThis };');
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
      if (api.K && !state.arena) state.arena = api.K.arena;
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
    setup: find(/^CM_SETUP /), callBeacons: beacons.filter(b => /^CM_CALL /.test(b)),
    r1: find(/^CM_R1 /), sum: find(/^CM_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

for (const mode of ['mmap_ok', 'mmap_zero', 'mmap_fault', 'void', 'mmap_refused', 'kq_refused', 'kevent_kill']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  const p0 = s.rounds[0] && s.rounds[0].plan;
  check(tag + 'round 0 is [kqueue, mmap] with the Lua-probe mmap shape', p0 && p0.length === 2 && Number(p0[0].rax) === 362 && Number(p0[1].rax) === 477 &&
    Number(p0[1].args[0]) === 0 && Number(p0[1].args[1]) === 0x4000 && Number(p0[1].args[2]) === 3 && Number(p0[1].args[3]) === 0x1002 &&
    Number(p0[1].args[4]) === 0xffffffff && Number(p0[1].args[5]) === 0, p0 ? p0.map(c => Number(c.rax)).join(',') : 'none');
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only syscall_wrapper and errno_fn are ever called', !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn)));
  check(tag + 'exactly one mmap in the run', s.kernel.mmaps === 1, 'mmaps=' + s.kernel.mmaps);
}

/* the three verdicts */
{
  const s = runScenario('mmap_ok');
  check('[mmap_ok] no death', s.died === null, s.died || '');
  check('[mmap_ok] mmap page reads EINVAL (copyin ok, empty kevent judged), arena control EFAULT', !!s.r1 && /errno=22\b/.test(s.r1) && !!s.sum && /errno_mmap=22\b/.test(s.sum) && /errno_arena=14\b/.test(s.sum), [s.r1, s.sum].join(' | '));
  check('[mmap_ok] verdict MMAP_COPYIN_OK', !!s.sum && /verdict=MMAP_COPYIN_OK\b/.test(s.sum), s.sum || 'none');
  check('[mmap_ok] the two kevents hit the page first and the arena second', s.kernel.where.join(',') === 'page,arena', s.kernel.where.join(','));
  check('[mmap_ok] ends after round 3 (4 plans)', s.rounds.length === 4, 'plans=' + s.rounds.length);
}
{
  const s = runScenario('mmap_zero');
  check('[mmap_zero] verdict MMAP_COPYIN_OK with kevent_mmap=0', !!s.sum && /kevent_mmap=0\b/.test(s.sum) && /verdict=MMAP_COPYIN_OK\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('mmap_fault');
  check('[mmap_fault] no death', s.died === null, s.died || '');
  check('[mmap_fault] both EFAULT, verdict PROCESS_NO_COPYIN', !!s.sum && /errno_mmap=14\b/.test(s.sum) && /errno_arena=14\b/.test(s.sum) && /verdict=PROCESS_NO_COPYIN\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('void');
  check('[void] arena control not EFAULT: verdict VOID, names no conclusion', !!s.sum && /errno_arena=22\b/.test(s.sum) && /verdict=VOID_arena_control_not_EFAULT\b/.test(s.sum) && !/MMAP_COPYIN_OK|PROCESS_NO_COPYIN/.test(s.sum), s.sum || 'none');
}

/* refusals */
{
  const s = runScenario('mmap_refused');
  check('[mmap_refused] no kevent issued; reported as mmap_refused', s.died === null && s.kernel.kevents === 0 && !!s.sum && /verdict=mmap_refused\b/.test(s.sum), (s.died || 'alive') + ' kevents=' + s.kernel.kevents);
  check('[mmap_refused] exactly one CM_SUM', s.beacons.filter(b => /^CM_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^CM_SUM /.test(b)).length);
}
{
  const s = runScenario('kq_refused');
  check('[kq_refused] no kevent issued; reported as kqueue_refused', s.died === null && s.kernel.kevents === 0 && !!s.sum && /verdict=kqueue_refused\b/.test(s.sum), (s.died || 'alive') + ' kevents=' + s.kernel.kevents);
  check('[kq_refused] exactly one CM_SUM', s.beacons.filter(b => /^CM_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^CM_SUM /.test(b)).length);
}

/* lethal */
{
  const s = runScenario('kevent_kill');
  check('[kevent_kill] reported as PROCESS-KILLED-BY-KEVENT', /PROCESS-KILLED-BY-KEVENT/.test(s.died || ''), s.died || '');
  check('[kevent_kill] CM_SETUP and one CM_CALL are the only records; no CM_SUM fabricated', !!s.setup && s.callBeacons.length === 1 && !s.sum && !s.r1,
    'setup=' + !!s.setup + ' calls=' + s.callBeacons.length + ' sum=' + !!s.sum);
  check('[kevent_kill] the kill round never completed', s.rounds.length === 2 && s.rounds[1].completed === false, 'plans=' + s.rounds.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
