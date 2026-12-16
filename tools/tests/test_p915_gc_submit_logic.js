/*
 * Offline dry-run of probes/phase13_webkit/p915_gc_submit.js -- no console.
 *
 * Runs the REAL payload against a model of the two questions p915 asks on 14.10:
 *   (1) is a shm page mapped with prot 0x11 real memory?  The model's page answers a CPU
 *       store with the stored value (real_page) or reads back 0xFFFFFFFF (mmio, the behaviour
 *       STATE.md:5638 recorded for the /dev/gc mmap).
 *   (2) does ioctl(gcfd, 0xC0108102, {0,1,ibd}) answer once a GPU mapping exists?  The model
 *       checks the packet dword by dword, then answers 0 and performs the copy (works), 0 and
 *       does nothing (no_copy), -1 (refused), or kills the process (submit_kills).
 * A failed step stops the probe with a named verdict and never makes the next call.
 *
 * The scratch page, P and D live INSIDE the modelled stage buffer so store_rax and read_memory
 * touch the same bytes (as in test_p907/p913/p914).
 *
 * Scenarios:
 *   works          P real, ioctl 0, sentinel copied to D          -> GC_SUBMIT_WORKS
 *   no_copy        P real, ioctl 0, D untouched                   -> GC_SUBMIT_NO_COPY
 *   refused        P real, ioctl -1 (errno 25 ENOTTY)             -> GC_SUBMIT_REFUSED
 *   mmio           P reads back 0xFFFFFFFF after the store        -> SHM_GPU_PAGE_NOT_MEMORY, no ioctl
 *   zero_page      P reads back 0                                 -> SHM_GPU_PAGE_NOT_MEMORY
 *   submit_kills   the ioctl kills the process                    -> no GS_SUM; GS_CALL ioctl_submit last
 *   priv_kills     the bit-0x10 mmap kills the process (1479e)    -> no GS_SUM; GS_CALL mmap_priv last
 *   gc_refused / shm_refused / ftr_refused / priv_refused / lock_refused / dest_refused
 *   packet_fizzle  one packet store does not land                 -> PACKET_PAINT_FAILED, no ioctl
 *   scratch_refused / paint_fizzles
 * usage: node tools/tests/test_p915_gc_submit_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p915_gc_submit.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x40000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x18000);     // scratch
const PRIV = BigInt(BACKING + 0x1C000);     // P: needs 0x4000, the watched qword is at +0x1000
const DEST = BigInt(BACKING + 0x20000);     // D: needs 0x4000, watched qword at +0x1000
const WANT_PATH = 0x0063672f7665642fn;      // "/dev/gc\0"
const PAT = 0x4141414141414141n, PAT_D = 0x4242424242424242n;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, stores: 0, ioctls: 0, sys(address, rax, args) {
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
        if (mode === 'packet_fizzle' && rel === Number(PAGE) - BACKING + 0x88) return 0n;   // the src dwords
        const val = BigInt.asUintN(64, rax);
        // the mmio / zero_page behaviours: a store to P does not read back
        if (rel >= Number(PRIV) - BACKING && rel < Number(PRIV) - BACKING + 0x4000) {
          if (mode === 'mmio') return val;
          if (mode === 'zero_page') return val;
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
          // two anonymous RW mmaps in this probe with the same shape: the FIRST (round 0) is the
          // scratch page, the SECOND (round 8) is the DMA destination. Only the order tells them
          // apart, so the model counts them.
          if (prot !== 3) throw new Error('ABI-VIOLATION: anon mmap prot');
          this.anons = (this.anons || 0) + 1;
          const dest = (this.anons === 2);
          if (!dest && mode === 'scratch_refused') { setErrno(12); return NEG1; }
          if (dest && mode === 'dest_refused') { setErrno(12); return NEG1; }
          return dest ? DEST : PAGE;
        }
        if (fd === 6 && flags === 2) {                // P
          if (prot !== 0x11 || a[5] !== 0) throw new Error('ABI-VIOLATION: P mmap shape ' + JSON.stringify(a));
          if (mode === 'priv_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-PRIV-MMAP-PROT-0x10'); }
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
      if (rax === 54) {                               // ioctl: the submit
        if (a[0] !== 5 || a[1] !== 0xc0108102) throw new Error('ABI-VIOLATION: ioctl shape');
        const arg = Number(args[2]) - BACKING;
        if (arg !== Number(PAGE) - BACKING + 0x40) throw new Error('ABI-VIOLATION: the ioctl argument is not page+0x40');
        const v = state.view;
        const a0 = v.getBigUint64(arg, true), a1 = v.getBigUint64(arg + 8, true);
        if (a0 !== 0x0000000100000000n || a1 !== PAGE + 0xc0n) throw new Error('MODEL-VIOLATION: arg is not {0,1,ibd}');
        const ibd = Number(a1) - BACKING;
        if (v.getBigUint64(ibd, true) !== 0xc0023f00n || v.getBigUint64(ibd + 8, true) !== PAGE + 0x80n || v.getBigUint64(ibd + 0x10, true) !== 7n) throw new Error('MODEL-VIOLATION: ibd is not {0xc0023f00, pkt, 7}');
        const pkt = Number(PAGE) - BACKING + 0x80;
        const dw = [];
        for (let i = 0; i < 8; i++) dw.push(v.getUint32(pkt + i * 4, true));
        if (dw[0] !== 0xdec05005 || dw[1] !== 0) throw new Error('MODEL-VIOLATION: packet header/ctrl ' + dw.map(x => x.toString(16)).join(','));
        const src = (BigInt(dw[3]) << 32n) | BigInt(dw[2]), dst = (BigInt(dw[5]) << 32n) | BigInt(dw[4]);
        if (src !== PRIV || dst !== DEST || dw[6] !== 0x1000 || dw[7] !== 0) throw new Error('MODEL-VIOLATION: packet src/dst/len ' + src.toString(16) + ' ' + dst.toString(16) + ' ' + dw[6].toString(16));
        this.ioctls++;
        if (mode === 'submit_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-IOCTL-0xc0108102'); }
        if (mode === 'refused') { setErrno(25); return NEG1; }
        if (mode === 'works') {
          for (let i = 0; i < 0x4000; i += 8) v.setBigUint64(Number(DEST) - BACKING + i, v.getBigUint64(Number(PRIV) - BACKING + i, true), true);
        }
        return 0n;
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  if (mode === 'mmio') for (let i = 0; i < 0x4000; i += 8) stage_view.setBigUint64(Number(PRIV) - BACKING + i, 0xffffffffffffffffn, true);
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
    'return { run: poc_run, done: poc_done, get K() { return globalThis.GS; }, gt: globalThis };');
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
  const ops = beacons.filter(b => /^GS_CALL /.test(b)).map(b => /op=([a-z_]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops, state,
    setup: find(/^GS_SETUP /), sum: find(/^GS_SUM /), r6: find(/^GS_R6 /),
    lastCall: ops.length ? ops[ops.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));
const dies = s => (s.died || '').slice(0, 90);

const ALL = ['works', 'no_copy', 'refused', 'mmio', 'zero_page', 'submit_kills', 'priv_kills', 'gc_refused', 'shm_refused', 'ftr_refused', 'priv_refused', 'lock_refused', 'dest_refused', 'packet_fizzle', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), dies(s));
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  if (mode !== 'submit_kills' && mode !== 'priv_kills') check(tag + 'exactly one GS_SUM', s.beacons.filter(b => /^GS_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^GS_SUM /.test(b)).length);
}

/* the gate sequence every surviving run shares up to the sentinel */
for (const mode of ['works', 'no_copy', 'refused', 'mmio', 'zero_page', 'submit_kills']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the path readback is ok', !!s.find(/^GS_WRITE readback=ok/) && !!s.setup, s.find(/^GS_SETUP /) || 'none');
  const want = ['works', 'no_copy', 'refused', 'submit_kills'].includes(mode)
    ? 'paint_path,open,shm_open,ftruncate,mmap_priv,sentinel,mmap_dest,paint_packet,ioctl_submit' : 'paint_path,open,shm_open,ftruncate,mmap_priv,sentinel';
  check(tag + 'call order ' + want, s.ops.join(',') === want, s.ops.join(','));
  check(tag + 'the sentinel store targets P+0x1000', s.rounds.some(r => r.plan.some(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) === Number(PRIV) + 0x1000 && c.rax === PAT)));
}

/* verdicts */
{
  const s = runScenario('works');
  check('[works] verdict GC_SUBMIT_WORKS: P real, ioctl 0, the sentinel in D', !!s.sum && /verdict=GC_SUBMIT_WORKS\b/.test(s.sum) && /sentinel_P=0x4141414141414141\b/.test(s.sum) && /ioctl=0\b/.test(s.sum) && /D_at_1000=0x4141414141414141\b/.test(s.sum), s.sum || 'none');
  check('[works] ends after round 12 (13 plans)', s.rounds.length === 13, 'plans=' + s.rounds.length);
  check('[works] exactly one ioctl, with the painted argument', s.kernel.ioctls === 1, 'ioctls=' + s.kernel.ioctls);
}
{
  const s = runScenario('no_copy');
  check('[no_copy] verdict GC_SUBMIT_NO_COPY: ioctl 0, D still the pre-fill', !!s.sum && /verdict=GC_SUBMIT_NO_COPY\b/.test(s.sum) && /ioctl=0\b/.test(s.sum) && /D_at_1000=0x4242424242424242\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('refused');
  check('[refused] verdict GC_SUBMIT_REFUSED: ioctl -1 errno 25', !!s.sum && /verdict=GC_SUBMIT_REFUSED\b/.test(s.sum) && /ioctl=-1\b/.test(s.sum) && /errno_ioctl=25\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('mmio');
  check('[mmio] the sentinel does not read back: SHM_GPU_PAGE_NOT_MEMORY, and no ioctl is made', !!s.sum && /verdict=SHM_GPU_PAGE_NOT_MEMORY\b/.test(s.sum) && /sentinel_P=0xffffffffffffffff\b/.test(s.sum) && s.kernel.ioctls === 0 && !s.ops.includes('ioctl_submit'), 'ioctls=' + s.kernel.ioctls);
}
{
  const s = runScenario('zero_page');
  check('[zero_page] verdict SHM_GPU_PAGE_NOT_MEMORY with sentinel 0', !!s.sum && /verdict=SHM_GPU_PAGE_NOT_MEMORY\b/.test(s.sum) && /sentinel_P=0x0\b/.test(s.sum), s.sum || 'none');
}

/* each refusal stops at its step */
const stops = [
  ['gc_refused', 'GC_OPEN_REFUSED', 'paint_path,open'],
  ['shm_refused', 'SHM_OPEN_REFUSED', 'paint_path,open,shm_open'],
  ['ftr_refused', 'FTRUNCATE_REFUSED', 'paint_path,open,shm_open,ftruncate'],
  ['priv_refused', 'SHM_GPU_BIT_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_priv'],
  ['lock_refused', 'MLOCK_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_priv'],
  ['dest_refused', 'dest_mmap_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,sentinel,mmap_dest'],
  ['packet_fizzle', 'PACKET_PAINT_FAILED', 'paint_path,open,shm_open,ftruncate,mmap_priv,sentinel,mmap_dest,paint_packet'],
  ['scratch_refused', 'scratch_mmap_refused', ''],
  ['paint_fizzles', 'PATH_PAINT_FAILED', 'paint_path'],
];
for (const [mode, verdict, order] of stops) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the process survives', s.died === null, dies(s));
  check(tag + 'verdict ' + verdict, !!s.sum && new RegExp('verdict=' + verdict + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'stops after ' + (order || 'no gate call'), s.ops.join(',') === order, s.ops.join(','));
  check(tag + 'no ioctl is made', s.kernel.ioctls === 0, 'ioctls=' + s.kernel.ioctls);
}

/* the two lethal calls: the beacon before each is the datum */
{
  const s = runScenario('submit_kills');
  check('[submit_kills] reported as PROCESS-KILLED-BY-IOCTL-0xc0108102', /PROCESS-KILLED-BY-IOCTL-0xc0108102/.test(s.died || ''), dies(s));
  check('[submit_kills] GS_CALL ioctl_submit carries warn=never_answered_before and is the LAST call record', s.lastCall === 'ioctl_submit' && s.beacons.some(b => /^GS_CALL op=ioctl_submit/.test(b) && /warn=never_answered_before/.test(b)), s.lastCall || 'none');
  check('[submit_kills] the packet readback passed and no GS_SUM is fabricated', !!s.find(/^GS_WRITE which=packet\|readback=ok/) && !s.sum, 'sum=' + !!s.sum);
  check('[submit_kills] the kill round never completed', s.rounds.length === 11 && s.rounds[10].completed === false, 'plans=' + s.rounds.length);
}
{
  const s = runScenario('priv_kills');
  check('[priv_kills] GS_CALL mmap_priv carries the 1479e warning and is the LAST call record', s.lastCall === 'mmap_priv' && s.beacons.some(b => /^GS_CALL op=mmap_priv/.test(b) && /warn=prot_0x10_on_shm/.test(b)) && !s.sum, s.lastCall || 'none');
  check('[priv_kills] the sentinel is never stored', !s.ops.includes('sentinel') && s.kernel.ioctls === 0, s.ops.join(','));
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
