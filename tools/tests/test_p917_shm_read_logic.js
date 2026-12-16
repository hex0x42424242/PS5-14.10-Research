/*
 * Offline dry-run of probes/phase13_webkit/p917_shm_read_touch.js -- no console.
 *
 * Runs the REAL payload against a model of the ONE question p917 asks on 14.10: does a READ
 * of a MAP_PRIVATE shm page mapped with prot 0x11 survive where the write does not (2n: 31/31)?
 * The read is made by the harness's own read_memory, so this dry-run's reader IS the touch:
 *   readable     the reader returns the 8 bytes at P+0x1000             -> SHM_GPU_PAGE_READABLE
 *   read_kills   the reader ends the process the first time it is asked for P   -> no GR_SUM;
 *                GR_CALL op=read is the last call record
 *   reader_refused  the reader throws a harness error (decode length) on a live process
 *                -> no GR_SUM at all (the harness records a ROUND_ERR): a harness error is
 *                NOT a page verdict, so the probe emits none
 * A failed gate stops the probe with a named verdict and never reads the page.
 *
 * The scratch page and P live INSIDE the modelled stage buffer (as in test_p914..p916).
 * One anonymous mmap only, so no order ambiguity.
 *
 * Other scenarios: gc_refused, shm_refused, ftr_refused, priv_refused, lock_refused,
 * scratch_refused, paint_fizzles.
 * usage: node tools/tests/test_p917_shm_read_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p917_shm_read_touch.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x10000);     // scratch
const PRIV = BigInt(BACKING + 0x14000);     // P: 0x4000, the watched qword at +0x1000
const WANT_PATH = 0x0063672f7665642fn;      // "/dev/gc\0"
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, stores: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      if (a[4] === 0xffffffff) a[4] = -1;            // the harness passes fd -1 as the literal 0xffffffff
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.store_rax) {
        this.stores++;
        if (args.length !== 1) throw new Error('ABI-VIOLATION: store item must carry exactly one arg');
        const rel = Number(args[0]) - BACKING;
        if (rel < 0 || rel + 8 > STAGE_SIZE) throw new Error('MODEL-VIOLATION: store outside the modelled buffer 0x' + Number(args[0]).toString(16));
        if (mode === 'paint_fizzles' && rel >= Number(PAGE) - BACKING && rel < Number(PAGE) - BACKING + 0x10) return 0n;
        state.view.setBigUint64(rel, BigInt.asUintN(64, rax), true);
        return rax;
      }
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 477) {
        if (args.length !== 6) throw new Error('ABI-VIOLATION: mmap must carry 6 args');
        const [addr, len, prot, flags, fd] = a;
        if (addr !== 0 || len !== 0x4000) throw new Error('ABI-VIOLATION: mmap shape ' + JSON.stringify(a));
        if (fd === -1 && (flags & 0x1000)) {
          if (prot !== 3) throw new Error('ABI-VIOLATION: anon mmap prot');
          if (mode === 'scratch_refused') { setErrno(12); return NEG1; }
          return PAGE;
        }
        if (fd === 6 && flags === 2) {                // P: MAP_PRIVATE on the shm fd
          if (prot !== 0x11 || a[5] !== 0) throw new Error('ABI-VIOLATION: P mmap shape ' + JSON.stringify(a));
          if (mode === 'priv_refused') { setErrno(13); return NEG1; }
          return PRIV;
        }
        throw new Error('MODEL-VIOLATION: unexpected mmap ' + JSON.stringify(a));
      }
      if (rax === 5) {
        if (Number(args[0]) !== Number(PAGE) || a[1] !== 2 || a[2] !== 0) throw new Error('ABI-VIOLATION: open shape');
        if (state.view.getBigUint64(Number(PAGE) - BACKING, true) !== WANT_PATH) throw new Error('MODEL-VIOLATION: path is not "/dev/gc"');
        if (mode === 'gc_refused') { setErrno(13); return NEG1; }
        return 5n;
      }
      if (rax === 482) {
        if (a[0] !== 1 || a[1] !== 2 || a[2] !== 0) throw new Error('ABI-VIOLATION: shm_open shape');
        if (mode === 'shm_refused') { setErrno(13); return NEG1; }
        return 6n;
      }
      if (rax === 480) {
        if (a[0] !== 6 || a[1] !== 0x4000) throw new Error('ABI-VIOLATION: ftruncate shape');
        if (mode === 'ftr_refused') { setErrno(22); return NEG1; }
        return 0n;
      }
      if (rax === 203) {
        if (Number(args[0]) !== Number(PRIV) || a[1] !== 0x4000) throw new Error('ABI-VIOLATION: mlock shape');
        if (mode === 'lock_refused') { setErrno(1); return NEG1; }
        return 0n;
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  if (mode === 'readable') stage_view.setBigUint64(Number(PRIV) - BACKING + 0x1000, 0xdeadbeefcafebaben, true);
  const state = { view: stage_view };
  const kernel = makeKernel(mode, state);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  let reads = 0, readsOfP = 0;
  const read_memory = (address, length, label) => {
    reads++;
    const rel = Number(address) - BACKING;
    if (rel >= Number(PRIV) - BACKING && rel < Number(PRIV) - BACKING + 0x4000) {
      readsOfP++;
      if (mode === 'read_kills') { kernel.dead = true; throw new Error('PROCESS-KILLED-BY-READ-OF-GPU-PAGE'); }
    }
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    if (mode === 'reader_refused' && readsOfP === 1) throw new Error(label + '_DECODE_-1');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.GR; }, gt: globalThis };');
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
  } catch (e) { died = String(e.message || e).replace(/\n/g, ' '); }
  const find = p => beacons.find(b => p.test(b)) || null;
  const ops = beacons.filter(b => /^GR_CALL /.test(b)).map(b => /op=([a-z_]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops, readsOfP,
    setup: find(/^GR_SETUP /), sum: find(/^GR_SUM /), r6: find(/^GR_R6 /),
    lastCall: ops.length ? ops[ops.length - 1] : null, lastBeacon: beacons.length ? beacons[beacons.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));
const dies = s => (s.died || '').slice(0, 90);

const ALL = ['readable', 'read_kills', 'reader_refused', 'gc_refused', 'shm_refused', 'ftr_refused', 'priv_refused', 'lock_refused', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), dies(s));
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  if (mode !== 'read_kills' && mode !== 'reader_refused') check(tag + 'exactly one GR_SUM', s.beacons.filter(b => /^GR_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^GR_SUM /.test(b)).length);
  /* NOTHING is ever written into P: this probe must not contain a store to the page */
  const pStores = s.rounds.flatMap(r => r.plan.filter(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) >= Number(PRIV)));
  check(tag + 'no store_rax ever targets the page', pStores.length === 0, 'stores into P=' + pStores.length);
  check(tag + 'the page is read at most once', s.readsOfP <= 1, 'reads of P=' + s.readsOfP);
}

/* the gate sequence every run that reaches the read shares */
for (const mode of ['readable', 'read_kills', 'reader_refused']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the path readback is ok', !!s.find(/^GR_WRITE readback=ok/) && !!s.setup, s.find(/^GR_SETUP /) || 'none');
  check(tag + 'call order', s.ops.join(',') === 'paint_path,open,shm_open,ftruncate,mmap_priv,read', s.ops.join(','));
  check(tag + 'exactly one read of the page', s.readsOfP === 1, 'reads=' + s.readsOfP);
}

/* verdicts */
{
  const s = runScenario('readable');
  check('[readable] verdict SHM_GPU_PAGE_READABLE with the value', !!s.sum && /verdict=SHM_GPU_PAGE_READABLE\b/.test(s.sum) && /read=0xdeadbeefcafebabe\b/.test(s.sum), s.sum || 'none');
  check('[readable] every gate reports 0', !!s.sum && /gcfd=5\b/.test(s.sum) && /shmfd=6\b/.test(s.sum) && /ftruncate=0\b/.test(s.sum) && /mlock=0\b/.test(s.sum), s.sum || 'none');
  check('[readable] ends after round 8 (9 plans), process alive', s.rounds.length === 9 && s.died === null, 'plans=' + s.rounds.length + ' ' + (s.died || 'alive'));
}
{
  const s = runScenario('reader_refused');
  check('[reader_refused] NO summary is emitted: a harness error is not a page verdict', !s.sum && !s.r6, 'sum=' + !!s.sum + ' r6=' + !!s.r6);
  check('[reader_refused] the harness error is the only thing recorded after the announced read', /GR_Q_DECODE_-1/.test(s.died || '') && /^GR_CALL op=read\|/.test(s.lastBeacon || ''), dies(s));
}

/* each refusal stops at its step and never reads */
const stops = [
  ['gc_refused', 'GC_OPEN_REFUSED', 'paint_path,open'],
  ['shm_refused', 'SHM_OPEN_REFUSED', 'paint_path,open,shm_open'],
  ['ftr_refused', 'FTRUNCATE_REFUSED', 'paint_path,open,shm_open,ftruncate'],
  ['priv_refused', 'SHM_GPU_BIT_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_priv'],
  ['lock_refused', 'MLOCK_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_priv'],
  ['scratch_refused', 'scratch_mmap_refused', ''],
  ['paint_fizzles', 'PATH_PAINT_FAILED', 'paint_path'],
];
for (const [mode, verdict, order] of stops) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the process survives', s.died === null, dies(s));
  check(tag + 'verdict ' + verdict, !!s.sum && new RegExp('verdict=' + verdict + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'stops after ' + (order || 'no gate call'), s.ops.join(',') === order, s.ops.join(','));
  check(tag + 'the page is never read', s.readsOfP === 0, 'reads=' + s.readsOfP);
}

/* the lethal read: the announced beacon is the datum, there is no pivot to prove the touch */
{
  const s = runScenario('read_kills');
  check('[read_kills] reported as PROCESS-KILLED-BY-READ-OF-GPU-PAGE', /PROCESS-KILLED-BY-READ-OF-GPU-PAGE/.test(s.died || ''), dies(s));
  check('[read_kills] GR_CALL op=read carries the BY_READ warning and is the LAST record of any kind', s.lastBeacon !== null && /^GR_CALL op=read\|/.test(s.lastBeacon) && /warn=first_touch_of_gpu_page_BY_READ/.test(s.lastBeacon), s.lastBeacon || 'none');
  check('[read_kills] every gate before it reported, and no GR_R6 / GR_SUM is fabricated', !!s.find(/^GR_R5 mlock=0/) && !s.r6 && !s.sum, 'r6=' + !!s.r6 + ' sum=' + !!s.sum);
  /* the read is made inside poc_run() of round 7, while that round's plan is being built. The
     round therefore never reaches the point of being pushed: seven complete rounds, no eighth. */
  check('[read_kills] the read dies inside the round-7 run(): seven completed rounds and no round 7 entry', s.rounds.length === 7 && s.rounds.every(x => x.completed), 'plans=' + s.rounds.length + ' incomplete=' + s.rounds.filter(x => !x.completed).length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
