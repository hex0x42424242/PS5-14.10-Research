/*
 * Offline dry-run of probes/phase13_webkit/p918_read_control.js -- no console.
 *
 * Runs the REAL payload against a model of the ONE question p918 asks: does a READ through the
 * GPU-bit page (p917: readable, 3/3, value 0x0) show bytes written through a PLAIN mapping of
 * the same shm object?
 *   shows    W and P are one object: the sentinel written through W comes back through P
 *            -> GPU_PAGE_SHOWS_OBJECT_BYTES
 *   zero     P is a private, never-populated copy: the read is real but returns 0
 *            -> GPU_PAGE_READS_ZERO_NOT_OBJECT
 *   kills    the P read ends the process (the write result; p917 said the read does not)
 *            -> no GC_SUM; GC_CALL op=read_P is the last record
 *   w_fizzle the plain store to W does not land -> VOID_plain_write_did_not_land, P never read
 * A failed gate stops the probe with a named verdict.
 *
 * The scratch page, P and W live INSIDE the modelled stage buffer. `shared` says whether the
 * model's P and W are the same bytes. One anonymous mmap only: no order ambiguity.
 *
 * Other scenarios: gc_refused, shm_refused, ftr_refused, priv_refused, shared_refused,
 * scratch_refused, paint_fizzles.
 * usage: node tools/tests/test_p918_read_control_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p918_read_control.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x28000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x10000);     // scratch
const PRIV = BigInt(BACKING + 0x14000);     // P: the GPU-bit page, 0x4000
const SHRW = BigInt(BACKING + 0x18000);     // W: the plain MAP_SHARED RW page, 0x4000
const WANT_PATH = 0x0063672f7665642fn;      // "/dev/gc\0"
const SENT = 0x5a5a5a5a5a5a5a5an;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, stores: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      if (a[4] === 0xffffffff) a[4] = -1;
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.store_rax) {
        this.stores++;
        if (args.length !== 1) throw new Error('ABI-VIOLATION: store item must carry exactly one arg');
        const rel = Number(args[0]) - BACKING;
        if (rel < 0 || rel + 8 > STAGE_SIZE) throw new Error('MODEL-VIOLATION: store outside the modelled buffer 0x' + Number(args[0]).toString(16));
        if (mode === 'paint_fizzles' && rel >= Number(PAGE) - BACKING && rel < Number(PAGE) - BACKING + 0x10) return 0n;
        if (mode === 'w_fizzle' && rel >= Number(SHRW) - BACKING && rel < Number(SHRW) - BACKING + 0x4000) return 0n;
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
        if (fd === 6 && flags === 2) {                // P
          if (prot !== 0x11 || a[5] !== 0) throw new Error('ABI-VIOLATION: P mmap shape ' + JSON.stringify(a));
          if (mode === 'priv_refused') { setErrno(13); return NEG1; }
          return PRIV;
        }
        if (fd === 6 && flags === 1) {                // W: plain MAP_SHARED RW
          if (prot !== 3 || a[5] !== 0) throw new Error('ABI-VIOLATION: W mmap shape ' + JSON.stringify(a));
          if (mode === 'shared_refused') { setErrno(13); return NEG1; }
          return SHRW;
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
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view };
  const kernel = makeKernel(mode, state);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  let readsOfP = 0, readsOfW = 0;
  const shared = (mode === 'shows');
  const read_memory = (address, length, label) => {
    let rel = Number(address) - BACKING;
    if (rel >= Number(SHRW) - BACKING && rel < Number(SHRW) - BACKING + 0x4000) readsOfW++;
    if (rel >= Number(PRIV) - BACKING && rel < Number(PRIV) - BACKING + 0x4000) {
      readsOfP++;
      if (mode === 'kills') { kernel.dead = true; throw new Error('PROCESS-KILLED-BY-READ-OF-GPU-PAGE'); }
      if (shared) rel = rel - Number(PRIV) + Number(SHRW);     // P is W
    }
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.GC; }, gt: globalThis };');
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
  const ops = beacons.filter(b => /^GC_CALL /.test(b)).map(b => /op=([a-z_A-Z]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops, readsOfP, readsOfW,
    setup: find(/^GC_SETUP /), sum: find(/^GC_SUM /), r6: find(/^GC_R6 /),
    lastCall: ops.length ? ops[ops.length - 1] : null, lastBeacon: beacons.length ? beacons[beacons.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));
const dies = s => (s.died || '').slice(0, 90);

const ALL = ['shows', 'zero', 'kills', 'w_fizzle', 'gc_refused', 'shm_refused', 'ftr_refused', 'priv_refused', 'shared_refused', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), dies(s));
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  if (mode !== 'kills') check(tag + 'exactly one GC_SUM', s.beacons.filter(b => /^GC_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^GC_SUM /.test(b)).length);
  /* the GPU-bit page P is NEVER written: the only store outside the scratch page is W+0x1000 */
  const outStores = s.rounds.flatMap(r => r.plan.filter(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) >= Number(PRIV)).map(c => Number(c.args[0])));
  check(tag + 'no store_rax ever targets P; the only page store is the sentinel at W+0x1000', outStores.every(x => x === Number(SHRW) + 0x1000), JSON.stringify(outStores.map(x => (x - BACKING).toString(16))));
  check(tag + 'P is read at most once', s.readsOfP <= 1, 'reads of P=' + s.readsOfP);
}

/* the gate sequence every run that reaches the P read shares */
for (const mode of ['shows', 'zero', 'kills']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the path readback is ok', !!s.find(/^GC_WRITE readback=ok/) && !!s.setup, s.find(/^GC_SETUP /) || 'none');
  check(tag + 'call order', s.ops.join(',') === 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,read_P', s.ops.join(','));
  check(tag + 'the sentinel store targets W+0x1000 and nothing else', s.rounds.some(r => r.plan.some(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) === Number(SHRW) + 0x1000 && c.rax === SENT)));
  check(tag + 'exactly one read of P, and one of W', s.readsOfP === 1 && s.readsOfW === 1, 'P=' + s.readsOfP + ' W=' + s.readsOfW);
}

/* verdicts */
{
  const s = runScenario('shows');
  check('[shows] verdict GPU_PAGE_SHOWS_OBJECT_BYTES: the sentinel comes back through P', !!s.sum && /verdict=GPU_PAGE_SHOWS_OBJECT_BYTES\b/.test(s.sum) && /W_readback=0x5a5a5a5a5a5a5a5a\b/.test(s.sum) && /P_read=0x5a5a5a5a5a5a5a5a\b/.test(s.sum), s.sum || 'none');
  check('[shows] every gate reports 0', !!s.sum && /gcfd=5\b/.test(s.sum) && /shmfd=6\b/.test(s.sum) && /ftruncate=0\b/.test(s.sum) && /errno_[A-Za-z_]+=0\b/.test(s.sum), s.sum || 'none');
  check('[shows] ends after round 9 (10 plans), process alive', s.rounds.length === 10 && s.died === null, 'plans=' + s.rounds.length + ' ' + (s.died || 'alive'));
}
{
  const s = runScenario('zero');
  check('[zero] verdict GPU_PAGE_READS_ZERO_NOT_OBJECT: W has the sentinel, P reads 0', !!s.sum && /verdict=GPU_PAGE_READS_ZERO_NOT_OBJECT\b/.test(s.sum) && /W_readback=0x5a5a5a5a5a5a5a5a\b/.test(s.sum) && /P_read=0x0\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('w_fizzle');
  check('[w_fizzle] the W readback catches the silent non-write and stops BEFORE the P read', !!s.sum && /verdict=VOID_plain_write_did_not_land\b/.test(s.sum) && /W_readback=0x0\b/.test(s.sum) && s.readsOfP === 0 && !s.ops.includes('read_P'), 'reads of P=' + s.readsOfP);
  check('[w_fizzle] the process survives', s.died === null, dies(s));
}

/* each refusal stops at its step and never reads P */
const stops = [
  ['gc_refused', 'GC_OPEN_REFUSED', 'paint_path,open'],
  ['shm_refused', 'SHM_OPEN_REFUSED', 'paint_path,open,shm_open'],
  ['ftr_refused', 'FTRUNCATE_REFUSED', 'paint_path,open,shm_open,ftruncate'],
  ['priv_refused', 'SHM_GPU_BIT_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_priv'],
  ['shared_refused', 'plain_mmap_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw'],
  ['scratch_refused', 'scratch_mmap_refused', ''],
  ['paint_fizzles', 'PATH_PAINT_FAILED', 'paint_path'],
];
for (const [mode, verdict, order] of stops) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the process survives', s.died === null, dies(s));
  check(tag + 'verdict ' + verdict, !!s.sum && new RegExp('verdict=' + verdict + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'stops after ' + (order || 'no gate call'), s.ops.join(',') === order, s.ops.join(','));
  check(tag + 'P is never read', s.readsOfP === 0, 'reads=' + s.readsOfP);
}

/* the lethal P read: the announced beacon is the datum */
{
  const s = runScenario('kills');
  check('[kills] reported as PROCESS-KILLED-BY-READ-OF-GPU-PAGE', /PROCESS-KILLED-BY-READ-OF-GPU-PAGE/.test(s.died || ''), dies(s));
  check('[kills] GC_CALL op=read_P carries the BY_READ warning and is the LAST record', s.lastBeacon !== null && /^GC_CALL op=read_P\|/.test(s.lastBeacon) && /warn=first_touch_of_gpu_page_BY_READ/.test(s.lastBeacon), s.lastBeacon || 'none');
  check('[kills] W landed first, and no GC_R7 / GC_SUM is fabricated', !!s.r6 && /landed=1/.test(s.r6) && !s.sum, 'sum=' + !!s.sum);
  check('[kills] the read dies inside the round-8 run(): nine completed rounds and no round-8 entry', s.rounds.length === 8 && s.rounds.every(x => x.completed), 'plans=' + s.rounds.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
