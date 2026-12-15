/*
 * Offline dry-run of probes/phase13_webkit/p903_errno_kevent_m15.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model that also models the two
 * things this probe relies on and p902 did not: libkernel __error() returning the address
 * of a thread errno slot, and the chain's read_memory() reading that slot. The harness is
 * modelled the way bench-ext boot.js behaves: build_call_sequence stores the rax of every
 * call, so POC_PREV carries the errno pointer at index 2.
 *
 * Scenarios (section 16.19 table, plus the failure modes of the errno path itself):
 *   einval    -- add -1, errno 22: the handler ran and rejected the shape
 *   eperm     -- add -1, errno 1: filtered by the sandbox
 *   enosys    -- add -1, errno 78: no handler for this process
 *   stale     -- add -1 but the slot is NOT updated (stays at a previous value); the
 *                control close(-1) also fails to update it -> the path must report UNTRUSTED
 *   null_ptr  -- __error() returns 0 -> no read is attempted, reported as no_pointer
 *   read_fail -- read_memory throws on the slot -> reported as read_failed, no death
 *   add_kill  -- the EV_ADD kills the process: K15E_CALL is the only record
 *   kq_refused-- kqueue() returns -1: no kevent, reported
 * In every non-lethal scenario the control (close(-1) -> EBADF 9) must be read and must
 * gate the verdict: ctl_ok=1 only when the control reads 9.
 *
 * usage: node tools/tests/test_p903_errno_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p903_errno_kevent_m15.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14, getuid: 0x18 };   // the two the probe names from core.js
const NEG1 = 0xffffffffffffffffn;
const ERRNO_SLOT = BigInt(BACKING) + 0x2000n;    // the thread's errno slot: an address inside the stage for the model
const ERRNO_OFF = 0x2000;                        // the same slot as a stage offset, for the DataView
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, pop_rdi: 0x820002000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, kevents: 0, ops: [], open: false, error_calls: 0, reads: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      // rop.js emits each argument through to_bigint (BigInt.asUintN later by the gadget); every
      // argument is normalised here to a signed 64-bit Number, so a -1 is -1 whatever form it had.
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      if (address === T.errno_fn) {                // __error(): returns the thread's errno slot
        this.error_calls++;
        if (mode === 'null_ptr') return 0n;
        return ERRNO_SLOT;
      }
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS-0x' + address.toString(16));
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 24) return state.uid;                                       // getuid: the game process measured 1
      if (rax === 585) return state.sandbox;                                  // is_in_sandbox: no argument, 0 or 1
      if (rax === 362) {                           // kqueue
        if (mode === 'kq_refused') return NEG1;
        this.open = true; return 5n;
      }
      if (rax === 6) {                             // close
        if (a[0] !== -1) throw new Error('MODEL-VIOLATION: control must be close(-1), got ' + a[0]);
        if (mode !== 'stale') state.view.setUint32(ERRNO_OFF, 9, true);   // EBADF
        return NEG1;
      }
      if (rax === 141) {                          // kqueueex(0,0,0,0): raw rax 8, errno 22 -- the hypothesis under test
        if (args.length !== 4 || a.some(x => x !== 0)) throw new Error('ABI-VIOLATION: kqueueex must be called with four zeros');
        if (mode !== 'stale') state.view.setUint32(ERRNO_OFF, 22, true);  // the error path writes EINVAL
        return 8n;
      }
      if (rax === 363) {                           // kevent(kq, changelist, nchanges, eventlist, nevents, timeout)
        if (!this.open || a[0] !== 5) throw new Error('MODEL-VIOLATION: kevent on an unopened kq');
        if (args.length !== 6 || a[2] !== 1 || a[3] !== 0 || a[4] !== 0 || a[5] !== 0) throw new Error('ABI-VIOLATION: kevent add shape');
        const sv = state.view, o = a[1] - BACKING;
        if (sv.getUint16(o + 8, true) !== 0xfff1 || sv.getUint16(o + 10, true) !== 0x11 || sv.getBigUint64(o, true) !== 0n) throw new Error('ABI-VIOLATION: kevent struct');
        this.kevents++; this.ops.push('add');
        if (mode === 'add_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-KEVENT-ADD'); }
        const e = { einval: 22, eperm: 1, enosys: 78 }[mode];
        if (e !== undefined) sv.setUint32(ERRNO_OFF, e, true);          // the error path writes errno
        if (mode === 'stale') { /* slot keeps its pre-set value 5 */ }
        return NEG1;
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view, uid: 1n, sandbox: 1n };
  if (mode === 'stale') stage_view.setUint32(ERRNO_OFF, 5, true);     // a stale errno from before
  const kernel = makeKernel(mode, state);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  // the chain's reader, modelled: reads from the stage, throws only in read_fail
  const read_memory = (address, length, label) => {
    kernel.reads++;
    if (mode === 'read_fail') throw new Error(label + '_DECODE_-1');
    const rel = Number(address) - BACKING;
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.K15E; }, gt: globalThis };');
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
      const calls = [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }].concat(plan);
      const results = [];
      // bench-ext stores rax of every call: results[i+1] is the return of plan[i]
      for (const c of calls) results.push(BigInt.asUintN(64, kernel.sys(BigInt(c.address), c.rax, c.args)));
      rounds[rounds.length - 1].completed = true;
      prev = results;
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, kernel, died, find, api,
    kq: find(/^K15E_KQ /), call: find(/^K15E_CALL /),
    add: find(/^K15E_ADD /), sum: find(/^K15E_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

/* plan shape and safety, every scenario */
for (const mode of ['einval', 'eperm', 'enosys', 'stale', 'null_ptr', 'read_fail', 'add_kill', 'kq_refused']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'round 0 is a lone kqueue()', s.rounds[0] && s.rounds[0].plan.length === 1 && Number(s.rounds[0].plan[0].rax) === 362);
  check(tag + 'round 1 is exactly [kevent add, __error]: no manual store, no extra gadget', s.rounds[1] && (mode === 'kq_refused'
    ? s.rounds[1].plan.length === 1 && Number(s.rounds[1].plan[0].rax) === SYSCALL.getpid
    : s.rounds[1].plan.length === 2 && Number(s.rounds[1].plan[1].address) === Number(T.errno_fn)),
    s.rounds[1] ? s.rounds[1].plan.map(c => (c.rax !== undefined ? 'sys' + Number(c.rax) : 'fn' + Number(c.address).toString(16))).join(',') : 'none');
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'no gadget beyond syscall_wrapper and errno_fn is ever called', !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn)));
  if (mode !== 'kq_refused' && mode !== 'add_kill') {
    check(tag + 'round 2 is the control [close(-1), __error()]', s.rounds[2] && s.rounds[2].plan.length === 2 && Number(s.rounds[2].plan[0].rax) === 6 && Number(s.rounds[2].plan[0].args[0]) === -1);
  }
}

/* the three errno classes: each must be named, and only with the control passing */
for (const [mode, errno, name] of [['einval', 22, 'EINVAL_handler_rejected_shape'], ['eperm', 1, 'EPERM_sandbox'], ['enosys', 78, 'ENOSYS_no_handler']]) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no death', s.died === null, s.died || '');
  check(tag + 'K15E_ADD reports add=-1 and errno ' + errno, !!s.add && /add=-1\b/.test(s.add) && new RegExp('errno=' + errno + '\\b').test(s.add), s.add || 'none');
  check(tag + 'K15E_ADD shows the errno pointer __error() returned', !!s.add && new RegExp('errno_ptr=0x' + ERRNO_SLOT.toString(16) + '\\b').test(s.add), s.add || 'none');
  check(tag + 'control close(-1) = -1 with errno 9, ctl_ok=1', !!s.sum && /ctl_close_m1=-1\b/.test(s.sum) && /errno_ctl=9\b/.test(s.sum) && /ctl_ok=1/.test(s.sum), s.sum || 'none');
  check(tag + 'meaning = ' + name, !!s.sum && new RegExp('meaning=' + name + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'ends after round 5 (6 plans)', s.rounds.length === 6, 'plans=' + s.rounds.length);
  check(tag + 'third reading: kqueueex raw rax 8 with errno 22, the same call the presence table records as 22', !!s.sum && /kqx=8\b/.test(s.sum) && /errno_kqx=22\b/.test(s.sum), s.sum || 'none');
  const id = s.find(/^K15E_ID /);
  check(tag + 'identity round: pid, uid and is_in_sandbox read in one beacon', !!id && /pid=123\b/.test(id) && /uid=1\b/.test(id) && /is_in_sandbox=1\b/.test(id), id || 'none');
  check(tag + 'identity round calls only getpid, getuid and is_in_sandbox, no argument', s.rounds[4] && s.rounds[4].plan.length === 3 &&
    Number(s.rounds[4].plan[0].rax) === SYSCALL.getpid && Number(s.rounds[4].plan[1].rax) === 24 && Number(s.rounds[4].plan[2].rax) === 585 &&
    s.rounds[4].plan.every(c => c.args.length === 0));
}

/* stale: the slot is never updated; the verdict must not name a class */
{
  const s = runScenario('stale');
  check('[stale] no death', s.died === null, s.died || '');
  check('[stale] the add reads the stale value 5 and the control reads 5 too, so ctl_ok=0', !!s.sum && /errno_add=5\b/.test(s.sum) && /errno_ctl=5\b/.test(s.sum) && /ctl_ok=0/.test(s.sum), s.sum || 'none');
  check('[stale] the meaning is UNTRUSTED, not a guessed errno class', !!s.sum && /meaning=UNTRUSTED_errno_path/.test(s.sum) && !/EINVAL|EPERM|ENOSYS/.test(s.sum), s.sum || 'none');
}

/* null pointer from __error(): no read attempted */
{
  const s = runScenario('null_ptr');
  check('[null_ptr] no death and no read of address 0', s.died === null && s.kernel.reads === 0, (s.died || 'alive') + ' reads=' + s.kernel.reads);
  check('[null_ptr] reported as no_pointer, ctl_ok=0', !!s.sum && /errno_add=no_pointer/.test(s.sum) && /ctl_ok=0/.test(s.sum), s.sum || 'none');
}

/* read failure: reported, not fatal */
{
  const s = runScenario('read_fail');
  check('[read_fail] no death', s.died === null, s.died || '');
  check('[read_fail] both reads report read_failed, ctl_ok=0', !!s.sum && /errno_add=read_failed:/.test(s.sum) && /errno_ctl=read_failed:/.test(s.sum) && /ctl_ok=0/.test(s.sum), s.sum || 'none');
}

/* lethal add */
{
  const s = runScenario('add_kill');
  check('[add_kill] reported as PROCESS-KILLED-BY-KEVENT-ADD', /PROCESS-KILLED-BY-KEVENT-ADD/.test(s.died || ''), s.died || '');
  check('[add_kill] K15E_KQ and K15E_CALL are the only records', !!s.kq && !!s.call && !s.add && !s.sum, [!!s.kq, !!s.call, !!s.add, !!s.sum].join(','));
  check('[add_kill] the add round never completed', s.rounds.length === 2 && s.rounds[1].completed === false, 'plans=' + s.rounds.length);
}

/* kqueue refused */
{
  const s = runScenario('kq_refused');
  check('[kq_refused] no kevent and no __error call; reported', s.died === null && s.kernel.kevents === 0 && s.kernel.error_calls === 0 && !!s.sum && /meaning=kqueue_refused/.test(s.sum), (s.died || 'alive') + ' kevents=' + s.kernel.kevents + ' err=' + s.kernel.error_calls);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
