/*
 * Offline dry-run of probes/phase13_webkit/p909_aio_delete_pending.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model of the AIO family as the
 * decompile and the 497a capture describe it: socketpair writes two fds into sv; submit
 * writes the id into ids; poll/delete write a per-request status into errs and return the
 * count of statuses. The model's switch is what the delete does to a PENDING request, which
 * is the unknown:
 *   del_ok        pending -> delete errs 0, the id is gone (next poll errs 0x80020001)  -> DELETE_OF_PENDING_SUCCEEDS
 *   del_ebusy     pending -> delete errs 0x80020010, the request stays (poll still 2) -> DELETE_REFUSED_EBUSY_as_14_00
 *   del_unknown   pending -> delete errs 0x80020003 (the id did not resolve)          -> DELETE_STATUS_0x80020003
 *   not_pending   the request completes at once: poll1 errs 1                          -> NOT_PENDING_poll1_0x1
 *   died          the request dies: poll1 errs 0x80020003                              -> NOT_PENDING_poll1_0x80020003
 *   sp_refused    socketpair returns -1: no AIO call is issued, reported
 *   submit_fail   submit returns -1: no poll/delete on a bogus id
 *   kill          the delete kills the process: AE_DELETE is the last record
 * The model checks the shapes: submit (READ, reqs, 1, 3, ids) with reqs+0x08 = 1 and
 * reqs+0x20 = fd0; poll/delete (ids, 1, errs); errs re-painted 0xffffffff before every call;
 * errno read only after a -1.
 * usage: node tools/tests/test_p909_aio_delete_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p909_aio_delete_pending.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n };

function makeKernel(mode, state) {
  return {
    dead: false, sv: null, id: 159, polls: 0, deletes: 0, submits: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      const sv = state.view, setErrno = e => sv.setUint32(ERRNO_OFF, e, true);
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 135) {                                           // socketpair
        if (a[0] !== 1 || a[1] !== 1) throw new Error('ABI-VIOLATION: socketpair must be AF_UNIX/SOCK_STREAM');
        if (mode === 'sp_refused') { setErrno(24); return NEG1; } // EMFILE
        this.sv = [5, 8]; sv.setUint32(a[3] - BACKING, 5, true); sv.setUint32(a[3] - BACKING + 4, 8, true);
        return 0n;
      }
      if (rax === 669) {                                           // aio_submit_cmd(cmd, reqs, n, policy, ids)
        this.submits++;
        if (mode === 'submit_fail') { setErrno(22); return NEG1; }
        if (a[0] !== 1 || a[2] !== 1 || a[3] !== 3) throw new Error('ABI-VIOLATION: submit shape ' + a.join(','));
        const o = a[1] - BACKING;
        if (sv.getBigUint64(o + 8, true) !== 1n) throw new Error('ABI-VIOLATION: reqs+0x08 must be 1');
        if (sv.getUint32(o + 0x20, true) !== 5) throw new Error('ABI-VIOLATION: reqs+0x20 must be fd0');
        sv.setUint32(a[4] - BACKING, this.id, true);
        return 0n;
      }
      if (rax === 664 || rax === 662) {                            // aio_multi_poll / aio_multi_delete (ids, n, errs)
        const isPoll = rax === 664;
        const eo = a[2] - BACKING;                               // (ids, n, errs): ids = a[0], n = a[1], errs = a[2]
        if (sv.getUint32(eo, true) !== 0xffffffff) throw new Error('ABI-VIOLATION: errs not re-painted 0xffffffff before the call');
        if (a[1] !== 1) throw new Error('ABI-VIOLATION: count must be 1');
        if (sv.getUint32(a[0] - BACKING, true) !== this.id) throw new Error('ABI-VIOLATION: ids does not hold the id');
        const e = () => sv.getUint32(eo, true);
        if (isPoll) {
          this.polls++;
          if (this.polls === 1) {
            if (mode === 'not_pending') sv.setUint32(eo, 1, true);              // COMPLETED at once
            else if (mode === 'died') sv.setUint32(eo, 0x80020003, true);       // unknown id
            else sv.setUint32(eo, 2, true);                                     // PENDING
          } else {
            // second poll: after del_ok the id is gone (0x80020001, the release code); after EBUSY it is still 2
            sv.setUint32(eo, (mode === 'del_ok') ? 0x80020001 : (mode === 'del_ebusy' ? 2 : 0x80020003), true);
          }
          return 1n;
        }
        this.deletes++;
        if (mode === 'kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-DELETE'); }
        if (mode === 'del_ok') sv.setUint32(eo, 0, true);
        else if (mode === 'del_ebusy') sv.setUint32(eo, 0x80020010, true);
        else if (mode === 'del_unknown') sv.setUint32(eo, 0x80020003, true);
        else sv.setUint32(eo, 0, true);
        return 1n;
      }
      if (rax === 6) return 0n;                                    // close
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  // wrap every DataView access so an out-of-bounds read names its offset instead of drowning in the catch
  const guard = new Proxy(stage_view, { get(t, k) {
    const v = t[k];
    if (typeof v !== 'function' || !/^(get|set)/.test(String(k))) return v;
    return function (o, ...rest) { if (!(o >= 0 && o < STAGE_SIZE)) throw new Error('STAGE-OOB: ' + String(k) + ' at offset ' + o + ' (addr 0x' + (o + BACKING).toString(16) + ')'); return v.call(t, o, ...rest); };
  } });
  const state = { view: guard };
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
    'return { run: poc_run, done: poc_done, get K() { return globalThis.AE; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, guard, SYSCALL,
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
  return { beacons, rounds, kernel, died, find, api, sum: find(/^AE_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

/* shape checks, every scenario */
for (const mode of ['del_ok', 'del_ebusy', 'del_unknown', 'not_pending', 'died', 'sp_refused', 'submit_fail', 'kill']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only the syscall wrapper and errno_fn are ever called', !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn)));
  const r1 = s.rounds[1] && s.rounds[1].plan;
  if (mode === 'sp_refused') {
    check(tag + 'socketpair refused: no AIO syscall is issued, reported', s.died === null && s.kernel.submits === 0 && s.kernel.polls === 0 && s.kernel.deletes === 0 && !!s.sum && /verdict=SOCKETPAIR_REFUSED/.test(s.sum), (s.died || 'alive') + ' submits=' + s.kernel.submits + ' polls=' + s.kernel.polls);
  } else if (mode !== 'kill') {
    check(tag + 'round 1 is [submit, __error()]', r1 && r1.length === 2 && Number(r1[0].rax) === 669 && BigInt(r1[1].address) === T.errno_fn, r1 ? r1.map(c => Number(c.rax)).join(',') : 'none');
    if (mode === 'submit_fail') {
      check(tag + 'submit -1: no poll or delete is issued on a bogus id, reported', s.died === null && s.kernel.polls === 0 && s.kernel.deletes === 0 && !!s.sum && /verdict=SUBMIT_REFUSED/.test(s.sum), (s.died || 'alive') + ' polls=' + s.kernel.polls + ' deletes=' + s.kernel.deletes);
    } else {
      check(tag + 'exactly one submit, two polls, one delete, in that order', s.kernel.submits === 1 && s.kernel.polls === 2 && s.kernel.deletes === 1, 's=' + s.kernel.submits + ' p=' + s.kernel.polls + ' d=' + s.kernel.deletes);
    }
  }
}

/* verdicts */
{
  const s = runScenario('del_ok');
  check('[del_ok] no death', s.died === null, s.died || '');
  check('[del_ok] poll1 = PENDING (2), delete errs 0, poll2 = 0x80020001', !!s.sum && /poll1=0x2\b/.test(s.sum) && /del_errs=0x0\b/.test(s.sum) && /poll2=0x80020001\b/.test(s.sum), s.sum || 'none');
  check('[del_ok] verdict DELETE_OF_PENDING_SUCCEEDS', !!s.sum && /verdict=DELETE_OF_PENDING_SUCCEEDS\b/.test(s.sum), s.sum || 'none');
  check('[del_ok] errno not read after a success (na)', !!s.find(/^AE_DELETE .*errno=na/) && !!s.find(/^AE_POLL1 .*errno=na/), s.find(/^AE_DELETE /) || '');
  check('[del_ok] ends after round 5 (6 plans), closing both fds', s.rounds.length === 6 && s.rounds[5].plan.length === 3 && Number(s.rounds[5].plan[0].rax) === 6 && Number(s.rounds[5].plan[1].rax) === 6, 'plans=' + s.rounds.length);
}
{
  const s = runScenario('del_ebusy');
  check('[del_ebusy] verdict DELETE_REFUSED_EBUSY_as_14_00, poll2 still 2', !!s.sum && /del_errs=0x80020010\b/.test(s.sum) && /poll2=0x2\b/.test(s.sum) && /verdict=DELETE_REFUSED_EBUSY_as_14_00\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('del_unknown');
  check('[del_unknown] verdict names the status as is', !!s.sum && /verdict=DELETE_STATUS_0x80020003\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('not_pending');
  check('[not_pending] verdict NOT_PENDING_poll1_0x1, no window claimed', !!s.sum && /verdict=NOT_PENDING_poll1_0x1\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('died');
  check('[died] verdict NOT_PENDING_poll1_0x80020003', !!s.sum && /verdict=NOT_PENDING_poll1_0x80020003\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('kill');
  check('[kill] reported as PROCESS-KILLED-BY-DELETE', /PROCESS-KILLED-BY-DELETE/.test(s.died || ''), s.died || '');
  check('[kill] AE_POLL1 shipped before the kill; no AE_SUM fabricated', !!s.find(/^AE_POLL1 /) && !s.sum && !s.find(/^AE_POLL2 /), 'sum=' + !!s.sum);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
