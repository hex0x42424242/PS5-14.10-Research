/*
 * Offline dry-run of probes/phase13_webkit/p919_gpu_sees_page.js -- no console.
 *
 * Runs the REAL payload against a model of the ONE question p919 asks: does the GPU read a
 * GPU-bit shm page? The page is populated through a plain mapping (2q), the gist's PM4 DMA copy
 * is built on ordinary writable pages and submitted with ioctl(gcfd, 0xC0108102, {0,1,ibd}).
 * The model checks the packet dword by dword and the ibd/arg layout, then answers:
 *   sees       ioctl 0 and the copy lands: D+0x1000 becomes the sentinel   -> GPU_SEES_GPU_PAGE
 *   no_copy    ioctl 0, D untouched                                         -> GPU_SUBMIT_NO_COPY
 *   refused    ioctl -1 (errno 25 ENOTTY)                                   -> GPU_SUBMIT_REFUSED
 *   submit_kills  the ioctl ends the process              -> no GV_SUM; GV_CALL ioctl_submit is last
 * The reader is told that P and W are one object (2q). A page that is not populated, or a
 * sentinel that does not land through W, stops the probe before any ioctl.
 *
 * Scratch, P, W and D live INSIDE the modelled stage buffer. Three anonymous RW mmaps exist
 * (scratch, then D), told apart by order; the two shm mappings by flags.
 *
 * Other scenarios: p_not_populated, w_fizzle, dest_refused, priv_refused, shared_refused,
 * packet_fizzle, gc_refused, shm_refused, ftr_refused, scratch_refused, paint_fizzles.
 * usage: node tools/tests/test_p919_gpu_sees_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p919_gpu_sees_page.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x30000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x10000);     // scratch
const PRIV = BigInt(BACKING + 0x14000);     // P (GPU bit): reads the same bytes as W (2q)
const SHRW = BigInt(BACKING + 0x18000);     // W (plain MAP_SHARED RW)
const DEST = BigInt(BACKING + 0x20000);     // D (plain anon): the DMA destination
const WANT_PATH = 0x0063672f7665642fn;      // "/dev/gc\0"
const SENT = 0x5a5a5a5a5a5a5a5an, DFILL = 0xbdbdbdbdbdbdbdbdn;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, ioctls: 0, anons: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      if (a[4] === 0xffffffff) a[4] = -1;
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.store_rax) {
        if (args.length !== 1) throw new Error('ABI-VIOLATION: store item must carry exactly one arg');
        const rel = Number(args[0]) - BACKING;
        if (rel < 0 || rel + 8 > STAGE_SIZE) throw new Error('MODEL-VIOLATION: store outside the modelled buffer 0x' + Number(args[0]).toString(16));
        if (mode === 'paint_fizzles' && rel >= Number(PAGE) - BACKING && rel < Number(PAGE) - BACKING + 0x10) return 0n;
        if (mode === 'w_fizzle' && rel >= Number(SHRW) - BACKING && rel < Number(SHRW) - BACKING + 0x4000) return 0n;
        if (mode === 'packet_fizzle' && rel === Number(PAGE) - BACKING + 0x88) return 0n;   // the src dwords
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
          this.anons++;
          if (this.anons === 1) { if (mode === 'scratch_refused') { setErrno(12); return NEG1; } return PAGE; }
          if (this.anons === 2) { if (mode === 'dest_refused') { setErrno(12); return NEG1; } return DEST; }
          throw new Error('MODEL-VIOLATION: a third anonymous mmap');
        }
        if (fd === 6 && flags === 2) {
          if (prot !== 0x11 || a[5] !== 0) throw new Error('ABI-VIOLATION: P mmap shape ' + JSON.stringify(a));
          if (mode === 'priv_refused') { setErrno(13); return NEG1; }
          return PRIV;
        }
        if (fd === 6 && flags === 1) {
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
      if (rax === 54) {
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
        if (v.getBigUint64(Number(DEST) - BACKING + 0x1000, true) !== DFILL) throw new Error('MODEL-VIOLATION: D was not pre-filled');
        this.ioctls++;
        if (mode === 'submit_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-IOCTL-0xc0108102'); }
        if (mode === 'refused') { setErrno(25); return NEG1; }
        if (mode === 'sees') {
          for (let i = 0; i < 0x4000; i += 8) v.setBigUint64(Number(DEST) - BACKING + i, v.getBigUint64(Number(SHRW) - BACKING + i, true), true);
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
  const state = { view: stage_view };
  const kernel = makeKernel(mode, state);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  let readsOfP = 0;
  const read_memory = (address, length, label) => {
    let rel = Number(address) - BACKING;
    if (rel >= Number(PRIV) - BACKING && rel < Number(PRIV) - BACKING + 0x4000) {
      readsOfP++;
      // 2q: P shows the object's bytes. p_not_populated: P reads its own, zero, copy.
      if (mode !== 'p_not_populated') rel = rel - Number(PRIV) + Number(SHRW);
    }
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.GV; }, gt: globalThis };');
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
  const ops = beacons.filter(b => /^GV_CALL /.test(b)).map(b => /op=([a-zA-Z_]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops, readsOfP,
    setup: find(/^GV_SETUP /), sum: find(/^GV_SUM /), r8: find(/^GV_R8 /), pkt: find(/^GV_WRITE which=packet/),
    lastCall: ops.length ? ops[ops.length - 1] : null, lastBeacon: beacons.length ? beacons[beacons.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));
const dies = s => (s.died || '').slice(0, 90);

const ALL = ['sees', 'no_copy', 'refused', 'submit_kills', 'p_not_populated', 'w_fizzle', 'dest_refused', 'priv_refused', 'shared_refused', 'packet_fizzle', 'gc_refused', 'shm_refused', 'ftr_refused', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), dies(s));
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  if (mode !== 'submit_kills') check(tag + 'exactly one GV_SUM', s.beacons.filter(b => /^GV_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^GV_SUM /.test(b)).length);
  /* the GPU-bit page P is NEVER written by store_rax */
  const pStores = s.rounds.flatMap(r => r.plan.filter(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) >= Number(PRIV) && Number(c.args[0]) < Number(PRIV) + 0x4000));
  check(tag + 'no store_rax ever targets P', pStores.length === 0, 'stores into P=' + pStores.length);
  check(tag + 'P is read at most once', s.readsOfP <= 1, 'reads of P=' + s.readsOfP);
}

/* the gate sequence every run that reaches the submit shares */
for (const mode of ['sees', 'no_copy', 'refused', 'submit_kills']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'call order', s.ops.join(',') === 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P,paint_packet,ioctl_submit', s.ops.join(','));
  check(tag + 'the packet readback is exact before the submit', !!s.pkt && /readback=ok\b/.test(s.pkt), s.pkt || 'none');
  check(tag + 'exactly one ioctl', s.kernel.ioctls === 1, 'ioctls=' + s.kernel.ioctls);
}

/* verdicts */
{
  const s = runScenario('sees');
  check('[sees] verdict GPU_SEES_GPU_PAGE: W and P hold the sentinel, ioctl 0, D becomes the sentinel', !!s.sum && /verdict=GPU_SEES_GPU_PAGE\b/.test(s.sum) && /W_readback=0x5a5a5a5a5a5a5a5a\b/.test(s.sum) && /P_read=0x5a5a5a5a5a5a5a5a\b/.test(s.sum) && /ioctl=0\b/.test(s.sum) && /D_at_1000=0x5a5a5a5a5a5a5a5a\b/.test(s.sum), s.sum || 'none');
  check('[sees] ends after round 11 (12 plans), process alive', s.rounds.length === 12 && s.died === null, 'plans=' + s.rounds.length + ' ' + (s.died || 'alive'));
}
{
  const s = runScenario('no_copy');
  check('[no_copy] verdict GPU_SUBMIT_NO_COPY: ioctl 0, D still the pre-fill', !!s.sum && /verdict=GPU_SUBMIT_NO_COPY\b/.test(s.sum) && /ioctl=0\b/.test(s.sum) && /D_at_1000=0xbdbdbdbdbdbdbdbd\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('refused');
  check('[refused] verdict GPU_SUBMIT_REFUSED: ioctl -1 errno 25', !!s.sum && /verdict=GPU_SUBMIT_REFUSED\b/.test(s.sum) && /ioctl=-1\b/.test(s.sum) && /errno_ioctl=25\b/.test(s.sum), s.sum || 'none');
}

/* each stop: the ioctl is never made */
const stops = [
  ['p_not_populated', 'GPU_PAGE_NOT_POPULATED', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P'],
  ['w_fizzle', 'VOID_plain_write_did_not_land', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel'],
  ['dest_refused', 'dest_mmap_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest'],
  ['priv_refused', 'SHM_GPU_BIT_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_priv'],
  ['shared_refused', 'plain_mmap_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw'],
  ['packet_fizzle', 'PACKET_PAINT_FAILED', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P,paint_packet'],
  ['gc_refused', 'GC_OPEN_REFUSED', 'paint_path,open'],
  ['shm_refused', 'SHM_OPEN_REFUSED', 'paint_path,open,shm_open'],
  ['ftr_refused', 'FTRUNCATE_REFUSED', 'paint_path,open,shm_open,ftruncate'],
  ['scratch_refused', 'scratch_mmap_refused', ''],
  ['paint_fizzles', 'PATH_PAINT_FAILED', 'paint_path'],
];
for (const [mode, verdict, order] of stops) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the process survives', s.died === null, dies(s));
  check(tag + 'verdict ' + verdict, !!s.sum && new RegExp('verdict=' + verdict + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'stops after ' + (order || 'no gate call'), s.ops.join(',') === order, s.ops.join(','));
  check(tag + 'the ioctl is never made', s.kernel.ioctls === 0, 'ioctls=' + s.kernel.ioctls);
}

/* the submit that kills: the announced beacon is the datum */
{
  const s = runScenario('submit_kills');
  check('[submit_kills] reported as PROCESS-KILLED-BY-IOCTL-0xc0108102', /PROCESS-KILLED-BY-IOCTL-0xc0108102/.test(s.died || ''), dies(s));
  check('[submit_kills] GV_CALL op=ioctl_submit carries warn=never_answered_before and is the LAST record', s.lastBeacon !== null && /^GV_CALL op=ioctl_submit\|/.test(s.lastBeacon) && /warn=never_answered_before/.test(s.lastBeacon), s.lastBeacon || 'none');
  check('[submit_kills] W, P and the packet all verified before it; no GV_SUM is fabricated', !!s.r8 && /populated=1/.test(s.r8) && !!s.pkt && /readback=ok/.test(s.pkt) && !s.sum, 'sum=' + !!s.sum);
  /* the submit runs through sys(), after its plan was built and pushed: eleven entries, the last
     one never marked completed */
  check('[submit_kills] eleven round entries and the round-10 one (the submit) never completed', s.rounds.length === 11 && !s.rounds[10].completed && s.rounds.slice(0, 10).every(x => x.completed), 'plans=' + s.rounds.length + ' last completed=' + (s.rounds[10] && s.rounds[10].completed));
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
