/*
 * Offline dry-run of probes/phase13_webkit/p916_shm_shared_touch.js -- no console.
 *
 * Runs the REAL payload against a model of the ONE question p916 asks on 14.10: does a
 * MAP_SHARED shm page mapped with prot 0x11 survive a CPU write?
 *   real       the page answers the store with the stored value  -> SHM_SHARED_GPU_PAGE_WRITABLE
 *   mmio       the page reads back 0xFFFFFFFF after the store    -> SHM_SHARED_GPU_PAGE_NOT_MEMORY
 *   zero_page  the page reads back 0                             -> SHM_SHARED_GPU_PAGE_NOT_MEMORY
 *   touch_kills  the store ends the process (the p915 MAP_PRIVATE result, 31/31)
 *              -> no SH_SUM; SH_CALL op=touch is the last call record
 * A failed gate stops the probe with a named verdict and never makes the touch.
 *
 * The scratch page and S live INSIDE the modelled stage buffer so store_rax and read_memory
 * touch the same bytes (as in test_p914/p915). One anonymous mmap only, so no order ambiguity.
 *
 * Other scenarios: gc_refused, shm_refused, ftr_refused, shared_refused (the MAP_SHARED 0x11
 * mmap answers -1), lock_refused, scratch_refused, paint_fizzles.
 * usage: node tools/tests/test_p916_shm_shared_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p916_shm_shared_touch.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x10000);     // scratch
const SHRD = BigInt(BACKING + 0x14000);     // S: 0x4000, the watched qword at +0x1000
const WANT_PATH = 0x0063672f7665642fn;      // "/dev/gc\0"
const PAT = 0x4343434343434343n;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, stores: 0, touches: 0,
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
        const val = BigInt.asUintN(64, rax);
        if (rel >= Number(SHRD) - BACKING && rel < Number(SHRD) - BACKING + 0x4000) {
          this.touches++;                              // the ONE touch
          if (mode === 'touch_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-TOUCH-OF-SHARED-GPU-PAGE'); }
          if (mode === 'mmio' || mode === 'zero_page') return val;   // the store does not land
        }
        state.view.setBigUint64(rel, val, true);
        return val;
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
        if (fd === 6 && flags === 1) {                // S: MAP_SHARED on the shm fd
          if (prot !== 0x11 || a[5] !== 0) throw new Error('ABI-VIOLATION: S mmap shape ' + JSON.stringify(a));
          if (mode === 'shared_refused') { setErrno(13); return NEG1; }
          return SHRD;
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
        if (Number(args[0]) !== Number(SHRD) || a[1] !== 0x4000) throw new Error('ABI-VIOLATION: mlock shape');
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
  if (mode === 'mmio') for (let i = 0; i < 0x4000; i += 8) stage_view.setBigUint64(Number(SHRD) - BACKING + i, 0xffffffffffffffffn, true);
  const state = { view: stage_view };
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
    'return { run: poc_run, done: poc_done, get K() { return globalThis.SH; }, gt: globalThis };');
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
  const ops = beacons.filter(b => /^SH_CALL /.test(b)).map(b => /op=([a-z_]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops,
    setup: find(/^SH_SETUP /), sum: find(/^SH_SUM /), r6: find(/^SH_R6 /),
    lastCall: ops.length ? ops[ops.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));
const dies = s => (s.died || '').slice(0, 90);

const ALL = ['real', 'mmio', 'zero_page', 'touch_kills', 'gc_refused', 'shm_refused', 'ftr_refused', 'shared_refused', 'lock_refused', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), dies(s));
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  if (mode !== 'touch_kills') check(tag + 'exactly one SH_SUM', s.beacons.filter(b => /^SH_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^SH_SUM /.test(b)).length);
  check(tag + 'at most ONE touch of S', s.kernel.touches <= 1, 'touches=' + s.kernel.touches);
  /* the only stores outside the scratch page are the single touch at S+0x1000 */
  const sStores = s.rounds.flatMap(r => r.plan.filter(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) >= Number(SHRD)).map(c => Number(c.args[0])));
  check(tag + 'the only store into S is at S+0x1000', sStores.every(x => x === Number(SHRD) + 0x1000), JSON.stringify(sStores.map(x => (x - BACKING).toString(16))));
}

/* the gate sequence every run that reaches the touch shares */
for (const mode of ['real', 'mmio', 'zero_page', 'touch_kills']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the path readback is ok', !!s.find(/^SH_WRITE readback=ok/) && !!s.setup, s.find(/^SH_SETUP /) || 'none');
  check(tag + 'call order', s.ops.join(',') === 'paint_path,open,shm_open,ftruncate,mmap_shared,touch', s.ops.join(','));
  check(tag + 'the touch is a store of the sentinel to S+0x1000', s.rounds.some(r => r.plan.some(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) === Number(SHRD) + 0x1000 && c.rax === PAT)));
  check(tag + 'exactly one touch', s.kernel.touches === 1, 'touches=' + s.kernel.touches);
}

/* verdicts */
{
  const s = runScenario('real');
  check('[real] verdict SHM_SHARED_GPU_PAGE_WRITABLE with the sentinel read back', !!s.sum && /verdict=SHM_SHARED_GPU_PAGE_WRITABLE\b/.test(s.sum) && /readback=0x4343434343434343\b/.test(s.sum), s.sum || 'none');
  check('[real] every gate reports 0', !!s.sum && /gcfd=5\b/.test(s.sum) && /shmfd=6\b/.test(s.sum) && /ftruncate=0\b/.test(s.sum) && /mlock=0\b/.test(s.sum) && /errno_[A-Za-z_]+=0\b/.test(s.sum), s.sum || 'none');
  check('[real] ends after round 8 (9 plans), process alive', s.rounds.length === 9 && s.died === null, 'plans=' + s.rounds.length + ' ' + (s.died || 'alive'));
}
{
  const s = runScenario('mmio');
  check('[mmio] verdict SHM_SHARED_GPU_PAGE_NOT_MEMORY with readback 0xFF..', !!s.sum && /verdict=SHM_SHARED_GPU_PAGE_NOT_MEMORY\b/.test(s.sum) && /readback=0xffffffffffffffff\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('zero_page');
  check('[zero_page] verdict SHM_SHARED_GPU_PAGE_NOT_MEMORY with readback 0', !!s.sum && /verdict=SHM_SHARED_GPU_PAGE_NOT_MEMORY\b/.test(s.sum) && /readback=0x0\b/.test(s.sum), s.sum || 'none');
}

/* each refusal stops at its step and never touches */
const stops = [
  ['gc_refused', 'GC_OPEN_REFUSED', 'paint_path,open'],
  ['shm_refused', 'SHM_OPEN_REFUSED', 'paint_path,open,shm_open'],
  ['ftr_refused', 'FTRUNCATE_REFUSED', 'paint_path,open,shm_open,ftruncate'],
  ['shared_refused', 'SHM_SHARED_GPU_BIT_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_shared'],
  ['lock_refused', 'MLOCK_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_shared'],
  ['scratch_refused', 'scratch_mmap_refused', ''],
  ['paint_fizzles', 'PATH_PAINT_FAILED', 'paint_path'],
];
for (const [mode, verdict, order] of stops) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the process survives', s.died === null, dies(s));
  check(tag + 'verdict ' + verdict, !!s.sum && new RegExp('verdict=' + verdict + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'stops after ' + (order || 'no gate call'), s.ops.join(',') === order, s.ops.join(','));
  check(tag + 'the page is never touched', s.kernel.touches === 0, 'touches=' + s.kernel.touches);
}

/* the lethal touch: the beacon before it is the datum */
{
  const s = runScenario('touch_kills');
  check('[touch_kills] reported as PROCESS-KILLED-BY-TOUCH-OF-SHARED-GPU-PAGE', /PROCESS-KILLED-BY-TOUCH-OF-SHARED-GPU-PAGE/.test(s.died || ''), dies(s));
  check('[touch_kills] SH_CALL op=touch carries the MAP_SHARED warning and is the LAST call record', s.lastCall === 'touch' && s.beacons.some(b => /^SH_CALL op=touch/.test(b) && /warn=first_touch_of_gpu_page_MAP_SHARED/.test(b)), s.lastCall || 'none');
  check('[touch_kills] every gate before it reported, and no SH_SUM is fabricated', !!s.find(/^SH_R5 mlock=0/) && !s.sum, 'sum=' + !!s.sum);
  check('[touch_kills] the kill round never completed', s.rounds.length === 8 && s.rounds[7].completed === false, 'plans=' + s.rounds.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
