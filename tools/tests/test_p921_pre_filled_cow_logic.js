/*
 * Offline dry-run of probes/phase13_webkit/p921_pre_filled_cow.js -- no console.
 *
 * Runs the REAL payload against a model of the ONE question p921 asks: a shm object filled through
 * its DESCRIPTOR before any mapping exists (MotoSquid's order, probe722 lines 476-486), mapped
 * MAP_PRIVATE with PROT_GPU_R, then split by mprotect(0x13). What happens on 14.10?
 * Sections 2n/2o closed "the first CPU write to a GPU-bit page kills" (31/31, 22/22) on stores
 * made AFTER the mmap. This probe never stores into the victim page.
 *
 *   survives   write(shmFd) lands, the mapping shows the fill, the COW copies it
 *              -> DESCRIPTOR_FILL_VISIBLE + PRE_FILLED_PAGE_SURVIVES_COW
 *   drops      the COW runs but the copy is zero (a fresh private page)
 *              -> COW_DROPS_FILL
 *   cow_kills  the COW split on a pre-filled GPU page ends the process
 *              -> no GX_SUM; GX_CALL op=mprotect_cow is the last record
 *   pre_kills  the READ of the pre-filled page ends the process (p917 said it does not)
 *              -> no GX_SUM; GX_CALL op=read_pre is the last record
 *   write_zero the descriptor write returns 0 bytes: the object is never filled
 *              -> WRITE_REFUSED, P is never mapped
 *   cow_refused mprotect returns -1                              -> COW_REFUSED
 *
 * A failed gate stops the probe with a named verdict. The shm object is modelled as its own
 * 0x4000 bytes: the descriptor write fills it, the private mapping exposes it, the COW copies it.
 * One anonymous mmap only: no order ambiguity. The payload must never store into P.
 * usage: node tools/tests/test_p921_pre_filled_cow_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p921_pre_filled_cow.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x28000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x10000);     // scratch: path at +0, sentinel at +0x1000
const PRIV = BigInt(BACKING + 0x14000);     // P: the GPU-bit page, 0x4000
const SHMOBJ = BigInt(BACKING + 0x18000);   // the shm object's own bytes (never mapped directly by the payload)
const WANT_PATH = 0x0063672f7665642fn;      // "/dev/gc\0"
const SENT = 0x5151515151515151n;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, stores: 0, writes: 0, mprotects: 0, mapped: false, cowDone: false,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      if (a[4] === 0xffffffff) a[4] = -1;
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      const v = state.view;
      const objOff = Number(SHMOBJ) - BACKING;
      if (address === T.store_rax) {
        this.stores++;
        if (args.length !== 1) throw new Error('ABI-VIOLATION: store item must carry exactly one arg');
        const rel = Number(args[0]) - BACKING;
        if (rel < 0 || rel + 8 > STAGE_SIZE) throw new Error('MODEL-VIOLATION: store outside the modelled buffer 0x' + Number(args[0]).toString(16));
        if (rel >= Number(PRIV) - BACKING && rel < Number(PRIV) - BACKING + 0x4000) throw new Error('MODEL-VIOLATION: the payload stored into P at 0x' + Number(args[0]).toString(16));
        if (mode === 'paint_fizzles' && rel >= Number(PAGE) - BACKING && rel < Number(PAGE) - BACKING + 0x10) return 0n;
        v.setBigUint64(rel, BigInt.asUintN(64, rax), true);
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
        if (fd === 6 && flags === 2) {
          if (prot !== 0x11 || a[5] !== 0) throw new Error('ABI-VIOLATION: P mmap shape ' + JSON.stringify(a));
          if (mode === 'priv_refused') { setErrno(13); return NEG1; }
          this.mapped = true;
          return PRIV;
        }
        throw new Error('MODEL-VIOLATION: unexpected mmap ' + JSON.stringify(a));
      }
      if (rax === 5) {
        if (Number(args[0]) !== Number(PAGE) || a[1] !== 2 || a[2] !== 0) throw new Error('ABI-VIOLATION: open shape');
        if (v.getBigUint64(Number(PAGE) - BACKING, true) !== WANT_PATH) throw new Error('MODEL-VIOLATION: path is not "/dev/gc"');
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
      if (rax === 4) {                                   // write(fd, buf, count)
        if (a[0] !== 6 || Number(args[1]) !== Number(PAGE) || a[2] !== 0x4000) throw new Error('ABI-VIOLATION: write shape ' + JSON.stringify(a));
        if (v.getBigUint64(Number(PAGE) - BACKING + 0x1000, true) !== SENT) throw new Error('MODEL-VIOLATION: the scratch does not carry the sentinel at +0x1000');
        this.writes++;
        if (mode === 'write_zero') return 0n;
        if (mode === 'write_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-WRITE-ON-SHM-FD'); }
        // the descriptor write fills the object: bytes 0..0x4000 of the scratch page
        for (let i = 0; i < 0x4000; i += 8) v.setBigUint64(objOff + i, v.getBigUint64(Number(PAGE) - BACKING + i, true), true);
        return 0x4000n;
      }
      if (rax === 203) {                                 // mlock(P, 0x4000)
        if (Number(args[0]) !== Number(PRIV) || a[1] !== 0x4000) throw new Error('ABI-VIOLATION: mlock shape');
        if (mode === 'lock_refused') { setErrno(12); return NEG1; }
        return 0n;
      }
      if (rax === 74) {                                  // mprotect(P, 0x4000, 0x13)
        if (Number(args[0]) !== Number(PRIV) || a[1] !== 0x4000 || a[2] !== 0x13) throw new Error('ABI-VIOLATION: mprotect shape ' + JSON.stringify(a));
        this.mprotects++;
        if (mode === 'cow_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-COW-ON-PRE-FILLED-PAGE'); }
        if (mode === 'cow_refused') { setErrno(13); return NEG1; }
        this.cowDone = true;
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
  let readsOfP = 0, cowSeen = false;
  const read_memory = (address, length, label) => {
    let rel = Number(address) - BACKING;
    if (rel >= Number(PRIV) - BACKING && rel < Number(PRIV) - BACKING + 0x4000) {
      readsOfP++;
      // P exposes the shm object. After the COW, the private copy: 'drops' makes it zero.
      const afterCow = kernel.cowDone;
      if (mode === 'pre_kills') { kernel.dead = true; throw new Error('PROCESS-KILLED-BY-READ-OF-PRE-FILLED-PAGE'); }
      if (afterCow) cowSeen = true;
      if (mode === 'drops' && afterCow) return new Array(length).fill(0);
      const src = new Uint8Array(stage_buf, Number(SHMOBJ) - BACKING + (rel - (Number(PRIV) - BACKING)), length);
      return Array.from(src);
    }
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.GX; }, gt: globalThis };');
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
  const ops = beacons.filter(b => /^GX_CALL /.test(b)).filter(b => /op=/.test(b)).map(b => /op=([a-zA-Z_]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops, readsOfP,
    setup: find(/^GX_SETUP /), sum: find(/^GX_SUM /), r7: find(/^GX_R7 /), r9: find(/^GX_R9 /),
    lastCall: ops.length ? ops[ops.length - 1] : null, lastBeacon: beacons.length ? beacons[beacons.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));
const dies = s => (s.died || '').slice(0, 90);

const ALL = ['survives', 'drops', 'cow_kills', 'pre_kills', 'write_zero', 'write_kills', 'cow_refused', 'lock_refused', 'priv_refused', 'gc_refused', 'shm_refused', 'ftr_refused', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), dies(s));
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  check(tag + 'no store_rax ever targets P (the payload never writes the victim by CPU)', !s.rounds.some(r => r.plan.some(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) >= Number(PRIV) && Number(c.args[0]) < Number(PRIV) + 0x4000)));
  if (mode !== 'cow_kills' && mode !== 'pre_kills' && mode !== 'write_kills') {
    check(tag + 'exactly one GX_SUM', s.beacons.filter(b => /^GX_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^GX_SUM /.test(b)).length);
  }
  check(tag + 'at most one write, one mlock, one mprotect', s.kernel.writes <= 1 && s.kernel.mprotects <= 1 && (s.kernel.writes === 0 || s.rounds.flatMap(r => r.plan).filter(c => c.rax === 203).length <= 1), 'writes=' + s.kernel.writes + ' mprotects=' + s.kernel.mprotects);
}

/* the full sequence */
{
  const s = runScenario('survives');
  const tag = '[survives] ';
  check(tag + 'call order: fill through the descriptor BEFORE the mapping; the read and the COW announced before they run', s.ops.join(',') === 'paint,open,shm_open,ftruncate,write_shm,mmap_priv,read_pre,mprotect_cow', s.ops.join(','));
  check(tag + 'verdict DESCRIPTOR_FILL_VISIBLE is reported in GX_R7', !!s.r7 && /fill_visible=1\b/.test(s.r7) && /read_before_COW=0x5151515151515151\b/.test(s.r7), s.r7 || 'none');
  check(tag + 'verdict PRE_FILLED_PAGE_SURVIVES_COW, fill kept', !!s.sum && /verdict=PRE_FILLED_PAGE_SURVIVES_COW\b/.test(s.sum) && /read_after_COW=0x5151515151515151\b/.test(s.sum), s.sum || 'none');
  check(tag + 'ends after round 10 (11 plans), process alive', s.rounds.length === 11 && s.died === null, 'plans=' + s.rounds.length + ' ' + (s.died || 'alive'));
  const r5 = s.rounds[5] && s.rounds[5].plan;
  check(tag + 'round 5 plan = write(shmFd, scratch, 0x4000), __error', r5 && r5.length === 2 && r5[0].rax === 4 && Number(r5[0].args[0]) === 6 && Number(r5[0].args[1]) === Number(PAGE) && Number(r5[0].args[2]) === 0x4000 && BigInt(r5[1].address) === T.errno_fn, r5 ? r5.map(c => c.rax === undefined ? 'fn' : c.rax).join(',') : 'none');
  const r9 = s.rounds[9] && s.rounds[9].plan;
  check(tag + 'round 9 plan = mprotect(P, 0x4000, 0x13), __error', r9 && r9.length === 2 && r9[0].rax === 74 && Number(r9[0].args[0]) === Number(PRIV) && Number(r9[0].args[2]) === 0x13 && BigInt(r9[1].address) === T.errno_fn, r9 ? r9.map(c => c.rax === undefined ? 'fn' : c.rax).join(',') : 'none');
}
{
  const s = runScenario('drops');
  check('[drops] the fill is visible before, gone after: COW_DROPS_FILL', !!s.r7 && /fill_visible=1\b/.test(s.r7) && !!s.sum && /verdict=COW_DROPS_FILL\b/.test(s.sum) && /read_after_COW=0x0\b/.test(s.sum), (s.r7 || 'none') + ' ' + (s.sum || 'none'));
}
{
  const s = runScenario('write_zero');
  check('[write_zero] the write returned 0 bytes: WRITE_REFUSED, P is never mapped', !!s.sum && /verdict=WRITE_REFUSED\b/.test(s.sum) && /write=0\b/.test(s.sum) && s.kernel.mapped === false, s.sum || 'none');
}
{
  const s = runScenario('cow_refused');
  check('[cow_refused] verdict COW_REFUSED: mprotect -1 errno 13, after the fill was seen', !!s.sum && /verdict=COW_REFUSED\b/.test(s.sum) && /mprotect=-1\b/.test(s.sum) && /errno_mprotect=13\b/.test(s.sum) && !!s.r7 && /fill_visible=1\b/.test(s.r7), s.sum || 'none');
}
{
  const s = runScenario('lock_refused');
  check('[lock_refused] verdict MLOCK_REFUSED, the COW is never attempted', !!s.sum && /verdict=MLOCK_REFUSED\b/.test(s.sum) && s.kernel.mprotects === 0, s.sum || 'none');
}

/* the steps that kill: the last record names the step, and no GX_SUM is fabricated */
for (const [mode, call, err] of [
  ['cow_kills', 'mprotect_cow', 'PROCESS-KILLED-BY-COW-ON-PRE-FILLED-PAGE'],
  ['pre_kills', 'read_pre', 'PROCESS-KILLED-BY-READ-OF-PRE-FILLED-PAGE'],
  ['write_kills', 'write_shm', 'PROCESS-KILLED-BY-WRITE-ON-SHM-FD'],
]) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'reported as ' + err, (s.died || '').indexOf(err) !== -1, dies(s));
  check(tag + 'GX_CALL op=' + call + ' is the LAST record and no GX_SUM is fabricated', s.lastBeacon !== null && new RegExp('^GX_CALL op=' + call + '\\|').test(s.lastBeacon) && !s.sum, (s.lastBeacon || 'none') + ' sum=' + !!s.sum);
  if (call === 'mprotect_cow') check(tag + 'the fill was seen BEFORE the COW (GX_R7 out)', !!s.r7 && /fill_visible=1\b/.test(s.r7), s.r7 || 'none');
}

/* each stop: the COW is never made */
const stops = [
  ['priv_refused', 'SHM_GPU_BIT_REFUSED', 'paint,open,shm_open,ftruncate,write_shm,mmap_priv'],
  ['gc_refused', 'GC_OPEN_REFUSED', 'paint,open'],
  ['shm_refused', 'SHM_OPEN_REFUSED', 'paint,open,shm_open'],
  ['ftr_refused', 'FTRUNCATE_REFUSED', 'paint,open,shm_open,ftruncate'],
  ['scratch_refused', 'scratch_mmap_refused', ''],
  ['paint_fizzles', 'PATH_PAINT_FAILED', 'paint'],
];
for (const [mode, verdict, order] of stops) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the process survives', s.died === null, dies(s));
  check(tag + 'verdict ' + verdict, !!s.sum && new RegExp('verdict=' + verdict + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'stops after ' + (order || 'no gate call'), s.ops.join(',') === order, s.ops.join(','));
  check(tag + 'the COW is never made', s.kernel.mprotects === 0, 'mprotects=' + s.kernel.mprotects);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
