/*
 * Offline dry-run of probes/phase13_webkit/p902_kevent_filter_m15.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model, reusing the real arena.js.
 * Scenarios are the outcome table of findings/SESSION_2026-12-01.md section 16.19:
 *   attaches  -- EV_ADD returns 0, the drain returns 0 (nothing fired), EV_DELETE returns 0
 *   rejected  -- EV_ADD returns -1 (the shape is refused); nothing else may be attempted
 *   ev_error  -- the add is refused but reported through the eventlist: drain returns 1
 *                with EV_ERROR and the errno in data
 *   add_kill  -- the EV_ADD kills the process: K15_CALL is the only record, nothing after
 *   kq_refused-- kqueue() returns -1: the payload must not call kevent on fd -1
 * The model also validates the ABI of every kevent call at the moment it is issued:
 * six arguments, a 32-byte kevent with filter 0xfff1 and the right flags, timespec zero.
 *
 * usage: node tools/tests/test_p902_kevent_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p902_kevent_filter_m15.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const T = { syscall_wrapper: 0x820000000n };
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;

function makeKernel(mode, state) {
  return {
    dead: false, kevents: 0, ops: [], open: false,
    sys(rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(Number);
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 362) {                       // kqueue
        if (mode === 'kq_refused') return NEG1;
        this.open = true; state.kqfd = 5; return 5n;
      }
      if (rax === 363) {                       // kevent(kq, changelist, nchanges, eventlist, nevents, timeout)
        if (!this.open || a[0] !== 5) throw new Error('MODEL-VIOLATION: kevent on a kq that was never opened');
        if (args.length !== 6) throw new Error('ABI-VIOLATION: kevent needs six arguments');
        if (a[5] !== 0 && a[5] !== state.ts) throw new Error('ABI-VIOLATION: timeout argument is neither NULL nor our timespec');
        if (state.ts && a[5] === state.ts) {
          const sv = state.view;
          if (sv.getBigUint64(state.ts - BACKING, true) !== 0n || sv.getBigUint64(state.ts - BACKING + 8, true) !== 0n) throw new Error('ABI-VIOLATION: timespec is not {0,0}');
        }
        if (a[1] !== 0) {                      // a changelist is present: validate the struct kevent
          if (a[2] !== 1) throw new Error('ABI-VIOLATION: nchanges is not 1');
          const sv = state.view, o = a[1] - BACKING;
          if (sv.getBigUint64(o, true) !== 0n) throw new Error('ABI-VIOLATION: ident is not 0');
          const filter = sv.getUint16(o + 8, true), flags = sv.getUint16(o + 10, true);
          if (filter !== 0xfff1) throw new Error('ABI-VIOLATION: filter is 0x' + filter.toString(16) + ', not -15');
          if (sv.getUint32(o + 12, true) !== 0) throw new Error('ABI-VIOLATION: fflags is not 0');
          const op = (flags === 0x11) ? 'add' : (flags === 0x2) ? 'del' : null;
          if (!op) throw new Error('ABI-VIOLATION: flags 0x' + flags.toString(16));
          this.kevents++;
          this.ops.push(op);
          if (op === 'add') {
            if (mode === 'add_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-KEVENT-ADD'); }
            if (mode === 'rejected') return NEG1;
            return 0n;                           // attaches, ev_error (reported later)
          }
          return 0n;                             // EV_DELETE
        }
        // the drain: eventlist, one slot, zero timeout
        if (a[2] !== 0 || a[3] !== state.ev || a[4] !== 1) throw new Error('MODEL-VIOLATION: drain is not (0, evlist, 1)');
        this.kevents++;
        this.ops.push('drain');
        if (mode === 'ev_error') {
          const sv = state.view, o = state.ev - BACKING;
          sv.setBigUint64(o, 0n, true);
          sv.setUint16(o + 8, 0xfff1, true);
          sv.setUint16(o + 10, 0x4000, true);    // EV_ERROR
          sv.setUint32(o + 12, 0, true);
          sv.setBigUint64(o + 16, 22n, true);    // errno EINVAL in data
          return 1n;
        }
        return 0n;                               // attaches: ONESHOT has not fired
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view, kqfd: 0, ts: null, ev: null };
  const kernel = makeKernel(mode, state);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.K15; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL,
    (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt);
  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 24; round++) {
      if (kernel.dead) break;                           // a dead process runs no further round
      if (round > 0) { api.gt.POC_ROUND = round; api.gt.POC_PREV = prev; }
      const plan = api.run() || [];
      rounds.push({ round, plan, completed: false });
      if (api.K) { state.ts = api.K.ts; state.ev = api.K.ev; }
      const calls = [{ rax: SYSCALL.getpid, args: [] }].concat(plan);
      const results = [];
      for (const c of calls) results.push(kernel.sys(Number(c.rax), c.args));
      rounds[rounds.length - 1].completed = true;
      prev = results;
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, kernel, died, find, api, stage_view,
    kq: find(/^K15_KQ /), call: find(/^K15_CALL /), calls: beacons.filter(b => /^K15_CALL /.test(b)),
    add: find(/^K15_SUM_ADD /), drain: find(/^K15_SUM_DRAIN /), del: find(/^K15_SUM_DEL /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

for (const mode of ['attaches', 'rejected', 'ev_error', 'add_kill', 'kq_refused']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'round 0 is a lone kqueue()', s.rounds[0] && s.rounds[0].plan.length === 1 && Number(s.rounds[0].plan[0].rax) === 362);
  check(tag + 'POC_ROUNDS is 5', s.api.gt.POC_ROUNDS === 5, 'rounds=' + s.api.gt.POC_ROUNDS);
  const K = s.api.K;
  const sv = s.stage_view;
  // the paint is only chargeable where the model kernel wrote nothing (every scenario but ev_error);
  // there the evlist legitimately changes, so only the inputs the kernel never touches are checked
  const inputsOk = K && sv &&
    sv.getBigUint64(K.ch_add - BACKING, true) === 0n && sv.getUint32(K.ch_add - BACKING + 12, true) === 0 &&
    sv.getUint16(K.ch_add - BACKING + 8, true) === 0xfff1 && sv.getUint16(K.ch_add - BACKING + 10, true) === 0x11 &&
    sv.getUint16(K.ch_del - BACKING + 8, true) === 0xfff1 && sv.getUint16(K.ch_del - BACKING + 10, true) === 0x2 &&
    sv.getBigUint64(K.ts - BACKING, true) === 0n && sv.getBigUint64(K.ts - BACKING + 8, true) === 0n;
  const evlistOk = mode === 'ev_error' ||
    (K && sv && [0, 4, 8, 12, 0x3c].every(o => sv.getUint32(K.ev - BACKING + o, true) === 0xdeadbeef));
  check(tag + 'painted correctly: add kevent {filter -15, flags 0x11}, del kevent {filter -15, flags 0x2}, timespec {0,0}, evlist 0xdeadbeef',
    inputsOk === true && evlistOk === true, inputsOk && evlistOk ? '' : 'inputs=' + !!inputsOk + ' evlist=' + !!evlistOk);
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION/.test(s.died || ''), s.died || '');
  if (mode !== 'kq_refused') {
    // after a refused add the payload still drains and deletes: both are safe on a filterless kq
    const expected = mode === 'add_kill' ? 'add' : 'add,drain,del';
    const order = s.calls.map(c => /op=(\w+)/.exec(c)[1]).join(',');
    check(tag + 'the risky calls are beaconed BEFORE they fire, in order ' + expected, order === expected, order);
  }
}

/* attaches */
{
  const s = runScenario('attaches');
  check('[attaches] no death', s.died === null, s.died || '');
  check('[attaches] add=0 reported', !!s.add && /add=0\b/.test(s.add), s.add || 'none');
  check('[attaches] drain=0 reported, evlist untouched', !!s.drain && /drain=0\b/.test(s.drain) && /touched=0/.test(s.drain), s.drain || 'none');
  check('[attaches] del=0 reported', !!s.del && /del=0\b/.test(s.del), s.del || 'none');
  check('[attaches] exactly three kevent calls: add, drain, del', s.kernel.ops.join(',') === 'add,drain,del', s.kernel.ops.join(','));
  check('[attaches] ends after round 4 (5 plans)', s.rounds.length === 5, 'plans=' + s.rounds.length);
}

/* rejected */
{
  const s = runScenario('rejected');
  check('[rejected] no death', s.died === null, s.died || '');
  check('[rejected] add=-1 reported as -1 with errno marked not read', !!s.add && /add=-1\b/.test(s.add) && /errno=not_read/.test(s.add), s.add || 'none');
  check('[rejected] the drain and the delete still run, after the refused add', s.kernel.ops.join(',') === 'add,drain,del', s.kernel.ops.join(','));
  check('[rejected] ends after round 4 (5 plans)', s.rounds.length === 5, 'plans=' + s.rounds.length);
}

/* ev_error */
{
  const s = runScenario('ev_error');
  check('[ev_error] no death', s.died === null, s.died || '');
  check('[ev_error] drain=1 with EV_ERROR 0x4000 and errno 0x16 in data', !!s.drain && /drain=1\b/.test(s.drain) && /ev_flags=0x4000/.test(s.drain) && /ev_data=0x16/.test(s.drain), s.drain || 'none');
}

/* add_kill */
{
  const s = runScenario('add_kill');
  check('[add_kill] the death is reported as PROCESS-KILLED-BY-KEVENT-ADD', /PROCESS-KILLED-BY-KEVENT-ADD/.test(s.died || ''), s.died || '');
  check('[add_kill] K15_KQ and K15_CALL(add) are the only records; no SUM is fabricated', !!s.kq && s.calls.length === 1 && !s.add && !s.drain && !s.del, [s.kq, s.calls.length, s.add, s.drain, s.del].join(' | '));
  check('[add_kill] the add round never completed', s.rounds.length === 2 && s.rounds[1].completed === false, 'plans=' + s.rounds.length);
}

/* kq_refused */
{
  const s = runScenario('kq_refused');
  check('[kq_refused] no death and no kevent is ever issued on fd -1', s.died === null && s.kernel.kevents === 0, (s.died || 'alive') + ' kevents=' + s.kernel.kevents);
  check('[kq_refused] the refusal is reported', !!s.add && /kqueue_refused/.test(s.add), s.add || 'none');
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
