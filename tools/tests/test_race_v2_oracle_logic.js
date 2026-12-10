/*
 * Offline dry-run of the kqueueex fd-creation race payload (v2), no console needed.
 *
 * v2 targets the bug AS MOTO SQUID DESCRIBED IT (subagent_aio_sony.md sec. 4.2): a
 * LOGIC bug -- the handler returns 0 with an fd that a sibling close(K) already
 * freed inside the falloc->finit window. Not memory corruption; nothing to panic.
 * The oracle is theirs: fcntl(K, F_GETFD) == EBADF right after kqueue() returned K.
 *
 * This harness runs the REAL payload.js round by round against a kernel model that
 * implements that oracle, with a controllable window probability, to prove three
 * things BEFORE any boot:
 *   1. the payload never self-harms and always reports (the v1.x lessons, as gates);
 *   2. with window = 0 the hit count is exactly 0  -- the oracle does not cry wolf;
 *   3. with window > 0 every modelled hit is counted exactly once -- the oracle
 *      sees the bug, and the count equals the number of times the model injected it.
 *
 * Run: node tools/tests/test_race_v2_oracle_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(GALB, 'poc', 'payload.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

/* ---------- stage + targets (fresh per scenario) ---------- */
const STAGE_SIZE = 0x10000 + 0x10000;
const BACKING = 0x10003a6000;
const T = { syscall_wrapper: 0x820000000n, pop_rax: 0x8201000n, pop_rdi: 0x8202000n, pop_rsp: 0x8203000n };
const SYSCALL = { getpid: 0x14 };
const KQUEUE = 0x16a, CLOSE = 0x6, FCNTL = 0x5c, THR_NEW = 0x1c7, THR_KILL = 0x1b2, YIELD = 0x14b;
const NEG1 = 0xffffffffffffffffn;

/* ---------- the simulated kernel, with the MotoSquid window ---------- */
function makeKernel(opts) {
  const open = new Set([0, 1, 2, 3, 4]);
  // deterministic PRNG so a scenario is reproducible
  let seed = (opts.seed >>> 0) || 1;
  const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
  return {
    tid_seq: 0x18d80, killed: [], worker_alive: false, process_dead: false,
    kqueues: 0, closes: 0, injected: 0, seen_fds: [], oracle_calls: 0,
    sys(rax, args) {
      if (this.process_dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      if (rax === KQUEUE) {
        let fd = 0; while (open.has(fd)) fd++;
        open.add(fd); this.kqueues++; this.seen_fds.push(fd);
        if (this.kqueues > 1 && this.worker_alive && opts.window > 0 && rnd() < opts.window) {
          // THE BUG: the sibling's close(K) landed between finstall and finit, so the
          // fd the handler is about to return is already free.
          open.delete(fd);
          this.injected++;
        }
        return BigInt(fd);
      }
      if (rax === FCNTL) {
        this.oracle_calls++;
        // F_GETFD: 0 if the fd is open, -1/EBADF if it is closed
        return open.has(Number(args[0])) ? 0n : NEG1;
      }
      if (rax === CLOSE) {
        this.closes++;
        open.delete(Number(args[0]));
        return open.has(Number(args[0])) ? NEG1 : 0n;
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
  const gt = {};                                   // a fresh WebProcess = a fresh globalThis
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get RQ() { return globalThis.KQ2; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL, (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt);
  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 40; round++) {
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
  const sum = beacons.find(b => b.indexOf('KQ2_SUM ') === 0) || null;
  return { beacons, rounds, kernel, died, K: api.RQ, sum };
}

/* ---------- assertions ---------- */
const results = [];
function check(tag, ok, detail) {
  results.push({ tag, ok, detail });
  console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail ? '  [' + detail + ']' : ''));
}
const hitsOf = s => s.sum ? +(/hits=(\d+)/.exec(s.sum) || [])[1] : NaN;
const probesOf = s => s.sum ? +(/\/(\d+)\|/.exec(s.sum) || [])[1] : NaN;

/* 1. no window: the oracle must not cry wolf */
{
  const s = runScenario({ window: 0 });
  check('1.1 [window=0] no death', s.died === null, s.died || '');
  check('1.2 [window=0] KQ2_SUM emitted', !!s.sum, s.sum || 'none');
  check('1.3 [window=0] exactly 0 hits', hitsOf(s) === 0, 'hits=' + hitsOf(s));
  check('1.4 [window=0] 15 probes scored', probesOf(s) === 15, 'probes=' + probesOf(s));
  check('1.5 [window=0] the model injected nothing', s.kernel.injected === 0);
  check('1.6 [window=0] the worker was created and killed once', s.kernel.worker_alive === false && s.kernel.killed.length === 1, 'killed=' + JSON.stringify(s.kernel.killed));
  check('1.7 [window=0] process alive at the end', s.kernel.process_dead === false);
  check('1.8 [window=0] rounds == 19 (r0..r18)', s.rounds.length === 19, 'rounds=' + s.rounds.length);
  check('1.9 [window=0] no probe ever landed off the hole (off5 == 0)', /off5=0\b/.test(s.sum), s.sum || '');
  check('1.10 [window=0] r2 is the sanity release (a lone close(5))', s.rounds[2].plan.length === 1 && Number(s.rounds[2].plan[0].rax) === CLOSE && Number(s.rounds[2].plan[0].args[0]) === 5);
}

/* 2. the v1.x lessons, as gates on the v2 payload */
{
  const s = runScenario({ window: 0 });
  const K = s.K;
  check('2.1 the worker tid is the thr_new RETURN (not the ctid slot, not the sanity fd 5)', K.worker_tid === 0x18d81, 'worker_tid=' + K.worker_tid);
  check('2.2 the killed tid == 0x18d81', s.kernel.killed.length === 1 && s.kernel.killed[0] === 0x18d81);
  const r18 = s.rounds[18].plan;
  check('2.3 the last round is [thr_kill, getpid] -- the verdict with the worker dead', r18.length === 2 && Number(r18[0].rax) === THR_KILL && Number(r18[0].args[0]) === 0x18d81);
  // every probe round: [kqueue, fcntl(5, F_GETFD), close(5)]
  let shape = true;
  for (const r of s.rounds.slice(3, 18)) {
    const p = r.plan;
    if (p.length !== 3) shape = false;
    else {
      if (!(Number(p[0].rax) === KQUEUE && p[0].args.length === 0)) shape = false;
      if (!(Number(p[1].rax) === FCNTL && Number(p[1].args[0]) === 5 && Number(p[1].args[1]) === 1)) shape = false;
      if (!(Number(p[2].rax) === CLOSE && Number(p[2].args[0]) === 5)) shape = false;
    }
  }
  check('2.4 probe rounds r3..r17 are [kqueue() ; fcntl(5, F_GETFD) ; close(5)] -- the hole is the fixed target', shape);
  // the oracle probes the fd the SAME burst just created, BEFORE the main's own close
  let order = true;
  for (const r of s.rounds.slice(3, 18)) { const tags = r.plan.map(c => c.tag); if (!(tags[0] === 'kq' && tags[1] === 'fcntl' && tags[2] === 'cq')) order = false; }
  check('2.5 in-burst order kqueue -> fcntl -> close: the oracle sees the fd before our own close masks it', order);
}

/* 3. with a window: every injected hit is counted, exactly once */
for (const [w, seed] of [[0.1, 7], [0.3, 11], [0.5, 23], [1.0, 3]]) {
  const s = runScenario({ window: w, seed });
  const tag = '3.[w=' + w + ',seed=' + seed + ']';
  check(tag + ' no death', s.died === null, s.died || '');
  check(tag + ' hits == injected (the oracle sees the bug, each hit once)', hitsOf(s) === s.kernel.injected, 'hits=' + hitsOf(s) + ' injected=' + s.kernel.injected);
  check(tag + ' 15 probes scored', probesOf(s) === 15, 'probes=' + probesOf(s));
  check(tag + ' worker killed, process alive', s.kernel.worker_alive === false && s.kernel.process_dead === false);
}
{
  // a full window must hit on EVERY probe: 15/15
  const s = runScenario({ window: 1.0, seed: 3 });
  check('3.9 [window=1.0] hits == 15/15 (the oracle saturates)', hitsOf(s) === 15, s.sum || '');
  const w0 = runScenario({ window: 0 });
  check('3.10 [window=0] vs [window=1.0] the report distinguishes them', hitsOf(w0) === 0 && hitsOf(s) === 15);
}

/* 4. the edge the bench has not reached: thr_new fails -- report, never self-kill */
{
  const s = runScenario({ window: 0.3, thr_new_fail: true });
  check('4.1 [thr_new -1] no self-kill', s.died === null, s.died || '');
  check('4.2 [thr_new -1] no thr_kill issued', s.kernel.killed.length === 0);
  check('4.3 [thr_new -1] worker_tid reported 0', !!s.sum && /worker_tid=0\b/.test(s.sum), s.sum || 'none');
  check('4.4 [thr_new -1] the last round is getpid-only', s.rounds[18].plan.length === 1);
  check('4.5 [thr_new -1] no worker => the window cannot open => 0 hits', hitsOf(s) === 0, 'hits=' + hitsOf(s));
}

/* ---------- summary ---------- */
const failed = results.filter(r => !r.ok);
console.log('\n' + results.length + ' checks, ' + failed.length + ' failed');
process.exit(failed.length ? 1 : 0);
