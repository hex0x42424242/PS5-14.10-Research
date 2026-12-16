/*
 * Offline dry-run of probes/phase13_webkit/p914_gpu_gates.js -- no console.
 *
 * Runs the REAL payload against a model of the four gates the mja00 gist needs on 14.10:
 *   gate 1  open("/dev/gc") from the WebContent jail
 *   gate 2  mmap of the /dev/gc fd with prot 0x11 (the device page: the one shape 548 showed
 *           accepting bit 4)
 *   gate 3  shm_open(SHM_ANON) + ftruncate + mmap(prot 0x11, MAP_PRIVATE)
 *   gate 4  mlock + mprotect(prot 0x13) on that range
 * A failed gate stops the probe with a named verdict and never calls the next gate.
 *
 * The scratch page lives at BACKING+0x18000, INSIDE the modelled stage buffer, so the store_rax
 * writes and the read_memory readbacks touch the same bytes (as in test_p907/p913).
 *
 * Scenarios:
 *   all_open        every gate passes                        -> ALL_GATES_OPEN
 *   gc_refused      gate 1 refuses                            -> GC_OPEN_REFUSED, no mmap
 *   dev_bit_refused gate 2 refuses with EACCES (13)           -> DEVICE_GPU_BIT_REFUSED
 *   shm_refused     gate 3a refuses                           -> SHM_OPEN_REFUSED
 *   ftr_refused     gate 3a ftruncate refuses                 -> FTRUNCATE_REFUSED
 *   priv_bit_refused gate 3b refuses with EACCES              -> SHM_GPU_BIT_REFUSED
 *   priv_kills      gate 3b KILLS the process (1479e)         -> no GG_SUM; GG_CALL mmap_priv last
 *   lock_refused    gate 4a refuses                           -> MLOCK_REFUSED
 *   prot_refused    gate 4b refuses                           -> MPROTECT_COW_REFUSED
 *   scratch_refused / paint_fizzles
 * usage: node tools/tests/test_p914_gpu_gates_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p914_gpu_gates.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x18000);            // the scratch page
const DEVMAP = BigInt(BACKING + 0x1A000);          // the /dev/gc mapping
const PRIV = BigInt(BACKING + 0x1C000);            // the MAP_PRIVATE shm mapping
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };
const WANT_PATH = 0x0063672f7665642fn;             // "/dev/gc\0"

function makeKernel(mode, state) {
  return {
    dead: false, open: false, shmfd: 0, calls: [], stores: 0,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
      /* the harness passes fd -1 for MAP_ANON as the literal 0xffffffff (the shape p905, p907 and
         p912 ran on the console): a 32-bit register value, which is -1 as an int. Normalise it. */
      if (a[4] === 0xffffffff) a[4] = -1;
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.store_rax) {
        this.stores++;
        if (args.length !== 1) throw new Error('ABI-VIOLATION: store item must carry exactly one arg');
        if (mode === 'paint_fizzles') return 0n;
        const rel = Number(args[0]) - BACKING;
        if (rel < 0 || rel + 8 > STAGE_SIZE) throw new Error('MODEL-VIOLATION: store outside the modelled buffer');
        state.view.setBigUint64(rel, BigInt.asUintN(64, rax), true);
        return rax;
      }
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 477) {
        if (args.length !== 6) throw new Error('ABI-VIOLATION: mmap must carry 6 args');
        const [addr, len, prot, flags, fd, off] = a;
        this.calls.push({ op: 'mmap', prot, flags, fd, len });
        const anon = (fd === -1 && (flags & 0x1000));
        if (anon) {
          if (addr !== 0 || len !== 0x4000 || prot !== 3) throw new Error('ABI-VIOLATION: scratch mmap shape');
          if (mode === 'scratch_refused') { setErrno(12); return NEG1; }
          return PAGE;
        }
        if (fd === 5 && flags === 1) {                       // gate 2: /dev/gc, MAP_SHARED
          if (addr !== 0 || len !== 0x4000 || prot !== 0x11 || off !== 0) throw new Error('ABI-VIOLATION: dev mmap shape ' + JSON.stringify(a));
          if (mode === 'dev_bit_refused') { setErrno(13); return NEG1; }
          return DEVMAP;
        }
        if (fd === 6 && flags === 2) {                       // gate 3b: shm, MAP_PRIVATE
          if (addr !== 0 || len !== 0x4000 || prot !== 0x11 || off !== 0) throw new Error('ABI-VIOLATION: priv mmap shape ' + JSON.stringify(a));
          if (mode === 'priv_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-PRIV-MMAP-PROT-0x10'); }
          if (mode === 'priv_bit_refused') { setErrno(13); return NEG1; }
          return PRIV;
        }
        throw new Error('MODEL-VIOLATION: unexpected mmap ' + JSON.stringify(a));
      }
      if (rax === 5) {                                       // open
        if (Number(args[0]) !== Number(PAGE) || a[1] !== 2 || a[2] !== 0) throw new Error('ABI-VIOLATION: open shape');
        const q = state.view.getBigUint64(Number(PAGE) - BACKING, true);
        if (q !== WANT_PATH) throw new Error('MODEL-VIOLATION: the path on the page is not "/dev/gc" (0x' + q.toString(16) + ')');
        this.calls.push({ op: 'open' });
        if (mode === 'gc_refused') { setErrno(13); return NEG1; }
        this.open = true;
        return 5n;
      }
      if (rax === 482) {                                     // shm_open
        if (a[0] !== 1 || a[1] !== 2 || a[2] !== 0) throw new Error('ABI-VIOLATION: shm_open shape');
        this.calls.push({ op: 'shm_open' });
        if (mode === 'shm_refused') { setErrno(13); return NEG1; }
        this.shmfd = 6;
        return 6n;
      }
      if (rax === 480) {                                     // ftruncate
        if (a[0] !== 6 || a[1] !== 0x4000) throw new Error('ABI-VIOLATION: ftruncate shape');
        this.calls.push({ op: 'ftruncate' });
        if (mode === 'ftr_refused') { setErrno(22); return NEG1; }
        return 0n;
      }
      if (rax === 203) {                                     // mlock
        if (Number(args[0]) !== Number(PRIV) || a[1] !== 0x4000) throw new Error('ABI-VIOLATION: mlock shape');
        this.calls.push({ op: 'mlock' });
        if (mode === 'lock_refused') { setErrno(1); return NEG1; }
        return 0n;
      }
      if (rax === 74) {                                      // mprotect
        if (Number(args[0]) !== Number(PRIV) || a[1] !== 0x4000 || a[2] !== 0x13) throw new Error('ABI-VIOLATION: mprotect shape');
        this.calls.push({ op: 'mprotect' });
        if (mode === 'prot_refused') { setErrno(13); return NEG1; }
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
  const read_memory = (address, length, label) => {
    const rel = Number(address) - BACKING;
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.GG; }, gt: globalThis };');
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
  } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  const ops = beacons.filter(b => /^GG_CALL /.test(b)).map(b => /op=([a-z_]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops,
    setup: find(/^GG_SETUP /), write: find(/^GG_WRITE /), sum: find(/^GG_SUM /),
    lastCall: ops.length ? ops[ops.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));

const ALL = ['all_open', 'gc_refused', 'dev_bit_refused', 'shm_refused', 'ftr_refused', 'priv_bit_refused', 'priv_kills', 'lock_refused', 'prot_refused', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || '');
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  if (mode !== 'priv_kills') check(tag + 'exactly one GG_SUM', s.beacons.filter(b => /^GG_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^GG_SUM /.test(b)).length);
  /* the probe never reads or writes the GPU-mapped range: no store_rax may target DEVMAP or PRIV */
  const stores = s.rounds.flatMap(r => r.plan.filter(c => BigInt(c.address) === T.store_rax).map(c => Number(c.args[0])));
  check(tag + 'store_rax only ever paints the scratch page', stores.every(x => x >= Number(PAGE) && x < Number(PAGE) + 0x40), JSON.stringify(stores.map(x => x - BACKING)));
}

/* the call order when every gate passes */
{
  const s = runScenario('all_open');
  check('[all_open] the path readback is ok', !!s.write && /readback=ok\b/.test(s.write), s.write || 'none');
  check('[all_open] gate order: open, mmap_dev, shm_open, ftruncate, mmap_priv, mlock, mprotect', s.ops.join(',') === 'paint_path,open,mmap_dev,shm_open,ftruncate,mmap_priv,mlock,mprotect', s.ops.join(','));
  check('[all_open] verdict ALL_GATES_OPEN with every errno 0', !!s.sum && /verdict=ALL_GATES_OPEN\b/.test(s.sum) && /gcfd=5\b/.test(s.sum) && /shmfd=6\b/.test(s.sum) && /mlock=0\b/.test(s.sum) && /mprotect=0\b/.test(s.sum) && /errno_[a-z]+=0\b/.test(s.sum), s.sum || 'none');
  check('[all_open] ends after round 9 (10 plans)', s.rounds.length === 10, 'plans=' + s.rounds.length);
  check('[all_open] the process survives', s.died === null, s.died || 'alive');
}

/* each refusal stops the probe at its gate */
const stops = [
  ['gc_refused', 'GC_OPEN_REFUSED', 'paint_path,open', 'errno_open=13'],
  ['dev_bit_refused', 'DEVICE_GPU_BIT_REFUSED', 'paint_path,open,mmap_dev', 'errno_devmap=13'],
  ['shm_refused', 'SHM_OPEN_REFUSED', 'paint_path,open,mmap_dev,shm_open', 'errno_shm=13'],
  ['ftr_refused', 'FTRUNCATE_REFUSED', 'paint_path,open,mmap_dev,shm_open,ftruncate', 'errno_ftr=22'],
  ['priv_bit_refused', 'SHM_GPU_BIT_REFUSED', 'paint_path,open,mmap_dev,shm_open,ftruncate,mmap_priv', 'errno_priv=13'],
  ['lock_refused', 'MLOCK_REFUSED', 'paint_path,open,mmap_dev,shm_open,ftruncate,mmap_priv,mlock', 'errno_mlock=1'],
  ['prot_refused', 'MPROTECT_COW_REFUSED', 'paint_path,open,mmap_dev,shm_open,ftruncate,mmap_priv,mlock,mprotect', 'errno_mprot=13'],
  ['scratch_refused', 'scratch_mmap_refused', '', ''],
  ['paint_fizzles', 'PATH_PAINT_FAILED', 'paint_path', ''],
];
for (const [mode, verdict, order, err] of stops) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'the process survives', s.died === null, s.died || 'alive');
  check(tag + 'verdict ' + verdict, !!s.sum && new RegExp('verdict=' + verdict + '\\b').test(s.sum), s.sum || 'none');
  check(tag + 'stops after ' + (order || 'no gate call'), s.ops.join(',') === order, s.ops.join(','));
  if (err) check(tag + 'the errno is named (' + err + ')', !!s.sum && s.sum.includes(err), s.sum || 'none');
}

/* the dangerous call: the beacon before it is the datum when the process dies */
{
  const s = runScenario('priv_kills');
  check('[priv_kills] reported as PROCESS-KILLED-BY-PRIV-MMAP-PROT-0x10', /PROCESS-KILLED-BY-PRIV-MMAP-PROT-0x10/.test(s.died || ''), s.died || '');
  check('[priv_kills] GG_CALL mmap_priv carries the 1479e warning and is the LAST call record', s.lastCall === 'mmap_priv' && s.beacons.some(b => /^GG_CALL op=mmap_priv/.test(b) && /warn=prot_0x10_on_shm/.test(b)), s.beacons.filter(b => /^GG_CALL /.test(b)).pop() || 'none');
  check('[priv_kills] no GG_SUM is fabricated after the death', !s.sum, s.sum || 'none');
  check('[priv_kills] mlock and mprotect are never reached', !s.ops.includes('mlock') && !s.ops.includes('mprotect'), s.ops.join(','));
  check('[priv_kills] the kill round never completed', s.rounds.length === 7 && s.rounds[6].completed === false, 'plans=' + s.rounds.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
