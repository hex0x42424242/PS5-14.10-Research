/*
 * Offline dry-run of the kqueueex race payload (v1.7), no console needed.
 *
 * Executes the REAL payload.js (the file the host serves) round by round against
 * a simulated kernel: an fd table with kqueue()/close(), thr_new returning a tid,
 * a worker spinning close(5), thr_kill honoring tid 0 as "kill the caller".
 * Reuses the REAL arena.js for malloc and the read/write helpers, so the stage
 * memory layout the payload produces is the one the console will see.
 *
 * Each assertion is one lesson a boot already taught us (v1 -> v1.7), now a
 * regression gate -- plus the edge cases the bench has NOT reached yet
 * (thr_new failing; the ctid slot staying zero).
 *
 * Run: node tools/tests/test_race_v17_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(GALB, 'poc', 'payload.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
// the REAL core.js converters (to_number throws on values outside the safe range --
// the exact class of error the boot reported as ROUND_ERR on a -1 syscall return)
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

/* ---------- stage + targets (fresh per scenario) ---------- */
const STAGE_SIZE = 0x10000 + 0x10000;
const BACKING = 0x10003a6000;                      // Number: the real arena does Number arithmetic
const T = { syscall_wrapper: 0x820000000n, pop_rax: 0x8201000n, pop_rdi: 0x8202000n, pop_rsp: 0x8203000n };
const SYSCALL = { getpid: 0x14 };
const KQUEUE = 0x16a, CLOSE = 0x6, THR_NEW = 0x1c7, THR_KILL = 0x1b2, YIELD = 0x14b;

/* to_number / to_bigint come from the REAL core.js (convSrc) and are defined inside
 * the scenario Function; nothing here may shadow them. */
const NEG1 = 0xffffffffffffffffn;

/* ---------- the simulated kernel ---------- */
function makeKernel(opts) {
  // fd table model: lowest-free-fd allocation (the real kernel behavior the worker
  // exploits: a freed fd 5 is the next fd handed out).
  const open = new Set([0, 1, 2, 3, 4]);
  return {
    tid_seq: 0x18d80, killed: [], worker_alive: false,
    closes: 0, kqueues: 0, process_dead: false, race_fds: [],
    sys(rax, args) {
      if (this.process_dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      if (rax === KQUEUE) {
        let fd = 0; while (open.has(fd)) fd++;
        open.add(fd); this.kqueues++; if (this.kqueues > 1) this.race_fds.push(fd);
        this.last_fd = fd;
        return BigInt(fd);
      }
      if (rax === CLOSE) {
        this.closes++;
        open.delete(Number(args[0]));           // closing a closed/invalid fd: harmless -1 in the kernel
        return 0n;
      }
      if (rax === THR_NEW) {
        if (opts.thr_new_fail) return NEG1;
        this.worker_alive = true;
        return BigInt(++this.tid_seq);
      }
      if (rax === THR_KILL) {
        if (Number(args[0]) === 0) { this.process_dead = true; throw new Error('THR-KILL-ZERO-SELF-KILL'); }
        if (Number(args[0]) !== this.tid_seq) return NEG1;
        this.worker_alive = false; this.killed.push(Number(args[0])); return 0n;
      }
      if (rax === YIELD) return 0n;
      if (rax === SYSCALL.getpid) return 0x7bn;
      throw new Error('UNMODELED-SYSCALL-' + rax.toString(16));
    },
    open,
  };
}

/* ---------- one scenario = one fresh payload instance ---------- */
function runScenario(opts) {
  opts = opts || {};
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const kernel = makeKernel(opts);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  // A fresh WebProcess = a fresh globalThis. The payload keeps its state on
  // globalThis.*, so each scenario gets its OWN globalThis object (shadowing the
  // identifier inside the Function) -- otherwise scenario B would inherit scenario
  // A's RQ and skip its own initialization (exactly what the first run showed).
  const gt = {};
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get RQ() { return globalThis.RQ; }, gt: globalThis };');
  // the real beacon(tag, data): record both, joined the way the host prints them
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL, (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt);
  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 16; round++) {
      // boot.js mechanics: round 0 runs in pass 2 with POC_ROUND unset (the payload
      // reads 0); rounds 1+ get POC_ROUND and POC_PREV = the previous results array.
      if (round > 0) { api.gt.POC_ROUND = round; api.gt.POC_PREV = prev; }
      const plan = api.run() || [];
      const calls = [{ rax: SYSCALL.getpid, args: [] }].concat(plan);
      const results = [];
      for (const c of calls) results.push(kernel.sys(c.rax, c.args));
      prev = results;
      rounds.push({ round, plan });
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  return { beacons, rounds, kernel, died, RQ: api.RQ, stage_view, plans: rounds.map(r => r.plan) };
}

/* ---------- assertions ---------- */
const results = [];
function check(tag, ok, detail) {
  results.push({ tag, ok, detail });
  console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail ? '  [' + detail + ']' : ''));
}

/* A. the boot the bench has been chasing: the complete, visible race */
{
  const s = runScenario({});
  const sum = s.beacons.find(b => b.indexOf('RQ_SUM') === 0);
  check('A1 happy path: no death', s.died === null, s.died || '');
  check('A2 RQ_SUM emitted', !!sum, sum || 'none');
  check('A3 RQ_SUM reports 50 pairs', !!sum && /pairs=50\b/.test(sum), sum || '');
  check('A4 RQ_SUM carries a real worker tid (> 0)', !!sum && /worker_tid=(\d+)/.test(sum) && +RegExp.$1 > 0, sum || '');
  check('A5 worker killed exactly once', s.kernel.killed.length === 1, 'killed=' + JSON.stringify(s.kernel.killed));
  check('A6 worker dead at the end', s.kernel.worker_alive === false);
  check('A7 process alive at the end', s.kernel.process_dead === false);
  check('A8 rounds == 8 (r0..r7)', s.rounds.length === 8, JSON.stringify(s.rounds.map(r => r.round)));
  check('A9 the done fires in the kill round (r7) with [thr_kill, getpid]', s.rounds.length === 8 && s.rounds[7].plan.length === 2 && Number(s.rounds[7].plan[0].rax) === THR_KILL);
  check('A10 the tid is captured in r2 (where the thr_new return lives)', s.RQ.worker_tid === 0x18d81, 'worker_tid=' + s.RQ.worker_tid);
}

/* B. thr_new FAILS: the edge the bench never reached -- must not kill, must still report.
 *    NOTE the real to_number throws on the -1 return (outside the safe range) -- the
 *    payload must not feed it a raw -1. */
{
  const s = runScenario({ thr_new_fail: true });
  const sum = s.beacons.find(b => b.indexOf('RQ_SUM') === 0);
  check('B1 [thr_new -1] no self-kill', s.died === null, s.died || '');
  check('B2 [thr_new -1] no thr_kill issued', s.kernel.killed.length === 0);
  check('B3 [thr_new -1] RQ_SUM still emitted', !!sum, sum || 'none');
  check('B4 [thr_new -1] worker_tid reported as 0', !!sum && /worker_tid=0\b/.test(sum), sum || '');
  check('B5 [thr_new -1] the kill round is getpid-only', s.rounds[7] && s.rounds[7].plan.length === 1);
}

/* C. the v1.6/v1.7 regressions: the tid must be the thr_new RETURN read one round
 *    LATER -- never the ctid slot (v1.6: it reads 0 -> suicide) and never POC_PREV
 *    in round 1 (v1.7: that is round 0's kqueue fd = 5). The model never writes the
 *    ctid slot, so a ctid read is 0 and an r1 read is 5 -- both distinguishable. */
{
  const s = runScenario({});
  const ctid = Number(s.stage_view.getBigUint64(s.RQ.ctid - BACKING, true));
  check('C1 model: the ctid slot IS zero (the v1.6 condition reproduced)', ctid === 0, 'ctid=' + ctid);
  check('C2 [ctid=0] no self-kill (the v1.6 suicide)', s.died === null, s.died || '');
  check('C3 the killed tid is the thr_new return (0x18d81), not the kqueue fd 5 (v1.7)',
    s.kernel.killed.length === 1 && s.kernel.killed[0] === 0x18d81, 'killed=' + JSON.stringify(s.kernel.killed));
  check('C4 worker dead at the end', s.kernel.worker_alive === false);
}

/* D. the v1 lesson: the ThrParam stack size and the entry alignment */
{
  const s = runScenario({});
  const K = s.RQ; const v = s.stage_view;
  check('D1 param block allocated', !!K && K.param > 0);
  const size = Number(v.getBigUint64(K.param - BACKING + 0x18, true));
  check('D2 ThrParam stack size >= 0x400 (v1: 0x100 = EINVAL)', size >= 0x400, 'size=0x' + size.toString(16));
  check('D3 start_func == pop_rax gadget (probe184 pattern)', v.getBigUint64(K.param - BACKING + 0x00, true) === T.pop_rax);
  const stack_base = Number(v.getBigUint64(K.param - BACKING + 0x10, true));
  check('D4 ThrParam stack base == K.stack', stack_base === K.stack, 'base=0x' + stack_base.toString(16) + ' stack=0x' + K.stack.toString(16));
  check('D5 rsp0 (base+size-8) == TOP-8 -- the entry lines up with the chain', stack_base + size - 8 === K.stack + 0x400 - 8);
  check('D6 entry sentinel at TOP-8 is zero', v.getBigUint64(K.stack - BACKING + 0x400 - 8, true) === 0n);
}

/* E. the worker chain: the yield is in the loop and pop_rsp closes it (v1.5: a pure spin starves the main) */
{
  const s = runScenario({});
  const K = s.RQ; const v = s.stage_view; const TOP = 0x400;
  const q = off => v.getBigUint64(K.stack - BACKING + off, true);
  // TOP is an ABSOLUTE stage address (K.stack + 0x400), not the offset 0x400
  const TOP_ABS = K.stack + 0x400;
  const expect = [
    [T.pop_rax, BigInt(CLOSE)],      // rax = close
    [T.pop_rdi, 5n],                 // rdi = 5
    [T.syscall_wrapper, null],       // close(5)
    [T.pop_rax, BigInt(YIELD)],      // rax = sched_yield
    [T.pop_rdi, 0n],                 // rdi = 0
    [T.syscall_wrapper, null],       // sched_yield()
    [T.pop_rsp, BigInt(TOP_ABS)],    // rsp = TOP (absolute)
  ];
  let o = TOP; const detail = []; let ok = true;
  for (const [g, val] of expect) {
    if (q(o) !== g) { ok = false; detail.push('+' + (o - TOP).toString(16) + ': want ' + g.toString(16) + ' got ' + q(o).toString(16)); }
    o += 8;
    if (val !== null) {
      if (q(o) !== val) { ok = false; detail.push('+' + (o - TOP).toString(16) + ': want ' + val.toString(16) + ' got ' + q(o).toString(16)); }
      o += 8;
    }
  }
  check('E1 worker chain == [close(5); sched_yield] then pop_rsp(TOP)', ok, detail.join(' '));
  check('E2 [TOP] is the loop-entry gadget (the ret after pop_rsp re-enters the loop)', q(TOP) === T.pop_rax);
  check('E3 the chain fits inside the stack allocation (0x800) with the pop_rsp target below', o <= 0x800 && TOP < 0x800, 'chain_end=0x' + o.toString(16));
}

/* F. the v1 lesson: every kqueue in a race round is paired with a close (no fd exhaustion) */
{
  const s = runScenario({});
  let alternating = true;
  for (const r of s.rounds.slice(2, 7)) {
    if (r.plan.length !== 20) alternating = false;
    for (let i = 0; i < r.plan.length; i++) {
      const c = r.plan[i];
      if (i % 2 === 0 && !(Number(c.rax) === KQUEUE && c.args.length === 0)) alternating = false;
      if (i % 2 === 1 && !(Number(c.rax) === CLOSE && c.args.length === 1 && Number(c.args[0]) === 5)) alternating = false;
    }
  }
  check('F1 race rounds r2..r6 are 10 x [kqueue(), close(5)] strictly alternating', alternating);
  check('F2 50 pairs counted by the payload (5 rounds x 10)', s.RQ.pairs === 50, 'pairs=' + s.RQ.pairs);
  check('F4 the r1 plan is the thr_new call alone', !!(s.rounds[1] && s.rounds[1].plan.length === 1 && Number(s.rounds[1].plan[0].rax) === THR_NEW), 'rounds=' + s.rounds.length);
  check('F5 51 kqueues total (1 sanity + 50 race)', s.kernel.kqueues === 51, 'kqueues=' + s.kernel.kqueues);
  // FINDING (model): the r0 sanity kqueue holds fd 5, so the FIRST race pair's
  // kqueue() lands on fd 6 (5 is still taken) and its close(5) releases the sanity
  // fd. From the second pair on every kqueue() returns to fd 5. So the run is
  // 49 genuine fd-5 window passes + 1 fd-6 pass. Recorded here, not hidden.
  check('F3 fd table at the end: std fds + fd 6 (the one off-target pair; its kqueue is never closed -- no fd-5 leak)', s.kernel.open.size === 6 && s.kernel.open.has(6) && !s.kernel.open.has(5), 'open=' + JSON.stringify([...s.kernel.open]));
  check('F6 race fds: first pair on 6 (sanity fd still held), then 49 x fd 5 -- the worker target', s.kernel.race_fds.length === 50 && s.kernel.race_fds[0] === 6 && s.kernel.race_fds.slice(1).every(f => f === 5), JSON.stringify(s.kernel.race_fds.slice(0, 5)) + '...');
  check('F7 off-target passes == exactly 1 (the sanity-fd shadow); genuine fd-5 passes == 49', s.kernel.race_fds.filter(f => f !== 5).length === 1 && s.kernel.race_fds.filter(f => f === 5).length === 49);
}

/* ---------- summary ---------- */
const failed = results.filter(r => !r.ok);
console.log('\n' + results.length + ' checks, ' + failed.length + ' failed');
process.exit(failed.length ? 1 : 0);
