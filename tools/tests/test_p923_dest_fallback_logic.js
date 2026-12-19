/*
 * Offline dry-run of probes/phase13_webkit/p923_dest_fallback.js -- no console.
 *
 * Runs the REAL payload against a model of the question p920 asks: after ioctl(gcfd, 0xC0108102)
 * returns 0 on 14.10 (2r, 4/4) with nothing at D+0x1000, WHICH of three readings holds?
 *   (c) accepted, not submitted, a needed field is zero -> the driver writes something into the
 *       argument struct, or writes nothing
 *   (b) the completion is late                         -> the copy lands during the 200 ms sleep
 *   (a) submitted and dropped                          -> nothing written, nothing copied
 * The model checks the packet dword by dword and the ibd/arg layout, requires the timespec,
 * then answers per mode:
 *   sees          ioctl 0, D becomes P's bytes during the sleep                 -> GPU_SEES_GPU_PAGE
 *   late_copy     same as sees (the sleep is what lets it land)                -> GPU_SEES_GPU_PAGE
 *   elsewhere     ioctl 0, D+0x1000 untouched, the copy lands at D+0x2000      -> COPY_LANDED_ELSEWHERE
 *   writes_back   ioctl 0, nothing copied; the driver writes {2, 7} into arg   -> SUBMIT_ARG_WRITTEN_BACK
 *   nothing       ioctl 0, nothing copied, nothing written                     -> SUBMIT_NO_COPY_NO_WRITEBACK
 *   refused       ioctl -1 (errno 25)                                          -> GV3_SUBMIT_REFUSED
 *   submit_kills  the ioctl ends the process                -> no GV3_SUM; GV3_CALL ioctl_submit is last
 *   scan_fails    a D read throws mid-scan                    -> the verdict still names the failure
 * Stops that never reach the ioctl: p_not_populated, w_fizzle, dest_refused, priv_refused,
 * shared_refused, packet_fizzle, ts_fizzle, gc_refused, shm_refused, ftr_refused,
 * scratch_refused, paint_fizzles.
 * p922: the model REFUSES the p920 packet (count 7872) and demands {0xc0055002, 0x8c00c000}.
 * usage: node tools/tests/test_p923_dest_fallback_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p923_dest_fallback.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x30000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x10000);     // scratch
const PRIV = BigInt(BACKING + 0x14000);     // P (GPU bit): reads W's bytes (2q)
const SHRW = BigInt(BACKING + 0x18000);     // W (plain MAP_SHARED RW)
const DEST = BigInt(BACKING + 0x20000);     // D: anon 0x33, the GPU writes here
const CMD  = BigInt(BACKING + 0x24000);     // C: anon 0x13, the GPU reads the PM4 packet from here
const WANT_PATH = 0x0063672f7665642fn;      // "/dev/gc\0"
const SENT = 0x5a5a5a5a5a5a5a5an, DFILL = 0xbdbdbdbdbdbdbdbdn;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };

function makeKernel(mode, state) {
  return {
    dead: false, ioctls: 0, anons: 0, sleeps: 0,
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
        if (mode === 'packet_fizzle' && rel === Number(CMD) - BACKING + 8) return 0n;     // the src dwords
        // the packet is painted in QWORDS: store(q(0), pkt) with q(0) = (CTRL<<32)|HDR, one store at +0x80.
        // ctrl_fizzle drops THAT store, so the readback sees {0,0} where it wants the header+ctrl.
        if (mode === 'ctrl_fizzle' && rel === Number(CMD) - BACKING) return 0n;
        if (mode === 'ts_fizzle' && rel === Number(PAGE) - BACKING + 0x108) return 0n;         // tv_nsec
        state.view.setBigUint64(rel, BigInt.asUintN(64, rax), true);
        return rax;
      }
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 240) {                                   // nanosleep(req, rem)
        if (Number(args[0]) !== Number(PAGE) + 0x100 || a[1] !== 0) throw new Error('ABI-VIOLATION: nanosleep shape');
        const v = state.view, tr = Number(PAGE) - BACKING + 0x100;
        if (v.getBigUint64(tr, true) !== 0n || v.getBigUint64(tr + 8, true) !== 200000000n) throw new Error('MODEL-VIOLATION: timespec is not {0, 200000000}');
        this.sleeps++;
        // the sleep is where a late completion lands
        if (this.submitted && (mode === 'late_copy')) {
          for (let i = 0; i < 0x4000; i += 8) v.setBigUint64(Number(DEST) - BACKING + i, v.getBigUint64(Number(SHRW) - BACKING + i, true), true);
        }
        return 0n;
      }
      if (rax === 477) {
        if (args.length !== 6) throw new Error('ABI-VIOLATION: mmap must carry 6 args');
        const [addr, len, prot, flags, fd] = a;
        if (addr !== 0 || len !== 0x4000) throw new Error('ABI-VIOLATION: mmap shape ' + JSON.stringify(a));
        if (fd === -1 && (flags & 0x1000)) {
          if (prot === 0x11 && this.destFallbackTried) {              // D by the fallback: the direct 0x33 was refused, so the
            this.destFallback = true;                                // kernel mapped NOTHING; anons is already 2 from that attempt
            if (mode === 'dest_0x11_refused') { setErrno(13); return NEG1; }
            return DEST;
          }
          this.anons++;
          if (this.anons === 1) {                                   // scratch: plain RW
            if (prot !== 3) throw new Error('ABI-VIOLATION: scratch mmap prot ' + prot.toString(16));
            if (mode === 'scratch_refused') { setErrno(12); return NEG1; } return PAGE;
          }
          if (this.anons === 2) {                                   // D: the GPU's write target. probe722 maps it 0x33.
            if (prot !== 0x33) throw new Error('ABI-VIOLATION: the destination mmap must carry the GPU bits (want 0x33, got 0x' + prot.toString(16) + ')');
            this.destDirect = true;
            // every fallback mode starts with the direct form refused; otherwise the probe takes the direct path
            // and never asks for 0x11, so the mode's own refusal would never be exercised.
            if (mode === 'dest_0x33_refused' || mode === 'dest_refused' || mode === 'dest_0x11_refused' || mode === 'dest_mprot_0x13_refused' || mode === 'dest_mprot_0x33_refused' || mode === 'dest_fallback_copies') { this.destFallbackTried = true; setErrno(mode === 'dest_refused' ? 12 : 13); return NEG1; }
            this.destGpu = true; return DEST;
          }
          if (this.anons === 3) {                                   // C: the command page. probe722 maps it 0x13.
            if (prot !== 0x13) throw new Error('ABI-VIOLATION: the command mmap must carry the GPU read bit (want 0x13, got 0x' + prot.toString(16) + ')');
            this.cmdGpu = true;
            if (mode === 'cmd_refused') { setErrno(12); return NEG1; } return CMD;
          }
          throw new Error('MODEL-VIOLATION: a fourth anonymous mmap');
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
      if (rax === 74) {                                            // mprotect: the fallback path only, on D only
        if (Number(args[0]) !== Number(DEST) || a[1] !== 0x4000) throw new Error('ABI-VIOLATION: mprotect must be (D, 0x4000), got 0x' + Number(args[0]).toString(16));
        if (a[2] === 0x13) { if (mode === 'dest_mprot_0x13_refused') { setErrno(13); return NEG1; } return 0n; }
        if (a[2] === 0x33) { if (mode === 'dest_mprot_0x33_refused') { setErrno(13); return NEG1; } this.destGpu = true; return 0n; }
        throw new Error('ABI-VIOLATION: mprotect(D) prot 0x' + a[2].toString(16));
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
        if (arg !== Number(PAGE) - BACKING + 0x40) throw new Error('ABI-VIOLATION: the ioctl argument is not page+0x40 (plain memory, as probe722 keeps it)');
        if (!this.cmdGpu) throw new Error('MODEL-VIOLATION: the command page was mapped without the GPU bit');
        if (!this.destGpu) throw new Error('MODEL-VIOLATION: the destination was mapped without the GPU bits');
        const v = state.view;
        const a0 = v.getBigUint64(arg, true), a1 = v.getBigUint64(arg + 8, true);
        if (a0 !== 0x0000000100000000n || a1 !== PAGE + 0xc0n) throw new Error('MODEL-VIOLATION: arg is not {0,1,ibd}');
        const ibd = Number(a1) - BACKING;
        if (v.getBigUint64(ibd, true) !== 0xc0023f00n || v.getBigUint64(ibd + 8, true) !== CMD || v.getBigUint64(ibd + 0x10, true) !== 7n) throw new Error('MODEL-VIOLATION: ibd is not {0xc0023f00, C, 7}: the ibd must point AT the command page');
        const pkt = Number(CMD) - BACKING;
        const dw = [];
        for (let i = 0; i < 8; i++) dw.push(v.getUint32(pkt + i * 4, true));
        if (dw[0] !== 0xc0055002 || dw[1] !== 0x8c00c000) throw new Error('MODEL-VIOLATION: packet header/ctrl (want 0xc0055002,0x8c00c000) ' + dw.map(x => x.toString(16)).join(','));
        const src = (BigInt(dw[3]) << 32n) | BigInt(dw[2]), dst = (BigInt(dw[5]) << 32n) | BigInt(dw[4]);
        if (src !== PRIV || dst !== DEST || dw[6] !== 0x4000 || dw[7] !== 0) throw new Error('MODEL-VIOLATION: packet src/dst/len (want len 0x4000, got 0x' + dw[6].toString(16) + ')');
        if (v.getBigUint64(Number(DEST) - BACKING + 0x1000, true) !== DFILL) throw new Error('MODEL-VIOLATION: D was not pre-filled');
        this.ioctls++;
        if (mode === 'submit_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-IOCTL-0xc0108102'); }
        if (mode === 'refused') { setErrno(25); return NEG1; }
        this.submitted = true;
        if ((mode === 'sees' || mode === 'dest_fallback_copies') && this.destGpu) {   // a GPU only writes a page in its own page table
          for (let i = 0; i < 0x4000; i += 8) v.setBigUint64(Number(DEST) - BACKING + i, v.getBigUint64(Number(SHRW) - BACKING + i, true), true);
        }
        if (mode === 'elsewhere') {
          // land the sentinel at 512 qwords starting D+0x2000 (the page's own bytes there are zero,
          // which would not differ from D's: write a value that does)
          for (let i = 0x2000; i < 0x3000; i += 8) v.setBigUint64(Number(DEST) - BACKING + i, SENT, true);
        }
        if (mode === 'writes_back') {
          // the driver fills in what it used: {queue=2, seq=7} over the leading {0, 1}
          v.setBigUint64(arg, 2n, true); v.setBigUint64(arg + 8, 7n, true);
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
  let readsOfP = 0, dReads = 0, dReadsThisRound = -1, lastRoundSeen = -1;
  const read_memory = (address, length, label) => {
    let rel = Number(address) - BACKING;
    if (rel >= Number(PRIV) - BACKING && rel < Number(PRIV) - BACKING + 0x4000) {
      readsOfP++;
      if (mode !== 'p_not_populated') rel = rel - Number(PRIV) + Number(SHRW);
    }
    if (rel >= Number(CMD) - BACKING && rel < Number(CMD) - BACKING + 0x4000) { /* C: plain bytes */ }
    if (rel >= Number(DEST) - BACKING && rel < Number(DEST) - BACKING + 0x4000) {
      if (gt.POC_ROUND !== lastRoundSeen) { lastRoundSeen = gt.POC_ROUND; dReadsThisRound = 0; }
      dReads++; dReadsThisRound++;
      // scan_fails: the first 64 D reads are the before image; fail on the 4th read of the AFTER scan (dReads 68)
      // scan_fails: fail on the 4th D read of the AFTER scan, which runs in round 12. The before
      // image (round 10) and the D+0x1000 read (round 11) are allowed to succeed.
      if (mode === 'scan_fails' && gt.POC_ROUND === 16 && dReadsThisRound === 4) throw new Error('GV3_DSCAN_OUT_OF_RANGE');
    }
    if (rel < 0 || rel + length > STAGE_SIZE) throw new Error(label + '_OUT_OF_RANGE');
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.GV3; }, gt: globalThis };');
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
  const ops = beacons.filter(b => /^GV3_CALL /.test(b)).map(b => /op=([a-zA-Z_]+)/.exec(b)[1]);
  return { beacons, rounds, kernel, died, find, api, ops, readsOfP, dReads,
    setup: find(/^GV3_SETUP /), sum: find(/^GV3_SUM /), r9: find(/^GV3_R9 /), r10: find(/^GV3_R10 /), r11: find(/^GV3_R11 /),
    pkt: find(/^GV3_WRITE which=packet/),
    lastCall: ops.length ? ops[ops.length - 1] : null, lastBeacon: beacons.length ? beacons[beacons.length - 1] : null };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };
const onlyKnownAddresses = s => !s.rounds.some(r => r.plan.some(c => c.address !== undefined && BigInt(c.address) !== T.syscall_wrapper && BigInt(c.address) !== T.errno_fn && BigInt(c.address) !== T.store_rax));
const dies = s => (s.died || '').slice(0, 90);
const RAX_NAMED = new Set([20, 477, 5, 482, 480, 54, 240, 74]);   // getpid, mmap, open, shm_open, ftruncate, ioctl, nanosleep, mprotect
const raxValues = s => [...new Set(s.rounds.flatMap(r => r.plan.filter(c => c.address !== undefined && BigInt(c.address) === T.syscall_wrapper).map(c => Number(BigInt.asUintN(64, BigInt(c.rax))))))];   // the rax of the items that ARE syscalls: a store_rax item carries its VALUE in rax

function pm4Count(h) { return Number((BigInt.asUintN(32, BigInt(h)) >> 16n) & 0x3fffn); }
const HDR_WANT = 0xc0055002, CTRL_WANT = 0x8c00c000, HDR_OLD = 0xdec05005;

const ALL = ['sees', 'late_copy', 'elsewhere', 'writes_back', 'nothing', 'refused', 'scan_fails', 'submit_kills', 'p_not_populated', 'w_fizzle', 'dest_refused', 'priv_refused', 'shared_refused', 'packet_fizzle', 'ts_fizzle', 'ctrl_fizzle', 'dest_0x33_refused', 'dest_fallback_copies', 'dest_0x11_refused', 'dest_mprot_0x13_refused', 'dest_mprot_0x33_refused', 'gc_refused', 'shm_refused', 'ftr_refused', 'scratch_refused', 'paint_fizzles'];

/* structural: every scenario */
for (const mode of ALL) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'no ABI-VIOLATION or MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), dies(s));
  check(tag + 'only syscall_wrapper, errno_fn and store_rax are ever called', onlyKnownAddresses(s));
  check(tag + 'every rax the probe emits is a NAMED syscall number, or a store value (never undefined: a missing constant is the defect of the first attempt)', raxValues(s).every(v => RAX_NAMED.has(v)), raxValues(s).map(v => String(v)).join(','));
  if (mode !== 'submit_kills') check(tag + 'exactly one GV3_SUM', s.beacons.filter(b => /^GV3_SUM /.test(b)).length === 1, 'sums=' + s.beacons.filter(b => /^GV3_SUM /.test(b)).length);
  const pStores = s.rounds.flatMap(r => r.plan.filter(c => BigInt(c.address) === T.store_rax && Number(c.args[0]) >= Number(PRIV) && Number(c.args[0]) < Number(PRIV) + 0x4000));
  check(tag + 'no store_rax ever targets P', pStores.length === 0, 'stores into P=' + pStores.length);
  // a stop before the submit never reaches those mmaps: undefined is right there. 'false' is never right.
  const reached = ['sees', 'late_copy', 'elsewhere', 'writes_back', 'nothing', 'refused', 'scan_fails', 'submit_kills', 'cmd_refused', 'dest_0x33_refused', 'dest_fallback_copies', 'dest_refused'].includes(mode);
  check(tag + 'the destination is mapped 0x33 and the command page 0x13: never the p920 shape' + (reached ? '' : ' (not reached: a stop)'), reached ? (s.kernel.destGpu === true && s.kernel.cmdGpu === true) : (s.kernel.destGpu !== false && s.kernel.cmdGpu !== false), 'destGpu=' + s.kernel.destGpu + ' cmdGpu=' + s.kernel.cmdGpu);
}

/* the point of the probe: the header it sends decodes to count 5, the old one to 7872 */
{
  const s = runScenario('sees');
  check('the p920 header 0xdec05005 decodes to count 7872 (the malformed packet of 2s)', pm4Count(HDR_OLD) === 7872, 'count=' + pm4Count(HDR_OLD));
  check('the p922 header 0xc0055002 decodes to count 5 for a 6-dword packet', pm4Count(HDR_WANT) === 5, 'count=' + pm4Count(HDR_WANT));
  const r9 = s.rounds[13] && s.rounds[13].plan.filter(c => BigInt(c.address) === T.store_rax);   // the paint round
  const pktStores = r9.filter(c => Number(c.args[0]) >= Number(CMD) && Number(c.args[0]) < Number(CMD) + 0x20).map(c => BigInt.asUintN(64, c.rax));   // the 4 packet qwords live at C+0
  check('the payload stores {0xc0055002, 0x8c00c000} as the first qword of the packet', pktStores.length === 4 && pktStores[0] === 0x8c00c000c0055002n, pktStores.map(x => '0x' + x.toString(16)).join(','));
  check('the packet is 8 dwords = 4 qwords of stores: hdr+ctrl, src, dst, len(0x4000)+pad', pktStores.length === 4 && pktStores[3] === 0x4000n, 'qwords=' + pktStores.length + ' last=0x' + (pktStores[3] || 0n).toString(16));
}

/* the submit round: the plan is exactly ioctl, __error, nanosleep, getpid */
for (const mode of ['sees', 'late_copy', 'elsewhere', 'writes_back', 'nothing', 'refused', 'submit_kills']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  check(tag + 'call order (direct path)', s.ops.join(',') === 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P,mmap_cmd,paint_packet,ioctl_submit', s.ops.join(','));
  const p10 = s.rounds[14] && s.rounds[14].plan;
  check(tag + 'round 14 plan = ioctl, __error, nanosleep(ts), getpid', p10 && p10.length === 4 && p10[0].rax === 54 && BigInt(p10[1].address) === T.errno_fn && p10[2].rax === 240 && Number(p10[2].args[0]) === Number(PAGE) + 0x100 && p10[3].rax === SYSCALL.getpid, p10 ? p10.map(c => c.rax === undefined ? 'fn' : c.rax).join(',') : 'none');
  check(tag + 'the packet readback is exact before the submit', !!s.pkt && /readback=ok\b/.test(s.pkt), s.pkt || 'none');
  check(tag + 'exactly one ioctl, and one nanosleep unless the ioctl killed the process', s.kernel.ioctls === 1 && s.kernel.sleeps === (mode === 'submit_kills' ? 0 : 1), 'ioctls=' + s.kernel.ioctls + ' sleeps=' + s.kernel.sleeps);
  check(tag + 'D is scanned in whole (at least 0x4000/64 reads of D)', s.dReads >= 64 || mode === 'submit_kills' || mode === 'refused' || mode === 'scan_fails', 'D reads=' + s.dReads);
}

/* verdicts */
{
  const s = runScenario('sees');
  check('[sees] verdict GPU_SEES_GPU_PAGE: D+0x1000 = the sentinel, exactly that qword changed', !!s.sum && /verdict=GPU_SEES_GPU_PAGE\b/.test(s.sum) && /D_at_1000=0x5a5a5a5a5a5a5a5a\b/.test(s.sum) && /D_sent_qwords=1\b/.test(s.sum) && /D_changed_qwords=1\b/.test(s.sum) && /D_first_changed=0x1000\b/.test(s.sum), s.sum || 'none');
  check('[sees] ends after round 16 (17 plans), process alive', s.rounds.length === 17 && s.died === null, 'plans=' + s.rounds.length + ' ' + (s.died || 'alive'));
  const r8 = s.rounds[8] && s.rounds[8].plan, r12 = s.rounds[12] && s.rounds[12].plan, r10 = s.rounds[10] && s.rounds[10].plan, r11 = s.rounds[11] && s.rounds[11].plan;
  check('[sees] round 8 maps D with prot 0x33; rounds 10 and 11 are one getpid each (the direct path); round 12 maps C with prot 0x13', r8 && r8[0].rax === 477 && r8[0].args[2] === 0x33 && r10 && r10.length === 1 && r10[0].rax === 20 && r11 && r11.length === 1 && r11[0].rax === 20 && r12 && r12[r12.length - 2].rax === 477 && r12[r12.length - 2].args[2] === 0x13, 'D prot=' + (r8 && r8[0].args[2]) + ' r10=' + (r10 ? r10.length : 'none') + ' r11=' + (r11 ? r11.length : 'none') + ' C prot=' + (r12 ? r12[r12.length - 2].args[2] : 'none'));
  const rPaint = s.rounds[13] && s.rounds[13].plan.filter(c => BigInt(c.address) === T.store_rax).map(c => Number(c.args[0]));
  check('[sees] ONLY the packet (4 qwords) is painted on the command page C; the ibd, the arg and the ts stay on the CPU scratch page; the prefill on D', rPaint.length === 12 && rPaint[0] >= Number(DEST) && rPaint[0] < Number(DEST) + 0x4000 && rPaint.slice(1, 5).every(x => x >= Number(CMD) && x < Number(CMD) + 0x20) && rPaint.slice(5, 12).every(x => x >= Number(PAGE) && x < Number(PAGE) + 0x4000), 'packet=' + rPaint.slice(1, 5).map(x => '0x' + x.toString(16)).join(',') + ' rest=' + rPaint.slice(5, 12).every(x => x >= Number(PAGE) && x < Number(PAGE) + 0x4000));
  check('[sees] the timespec stays on the CPU-readable scratch page (the kernel reads it)', rPaint[10] === Number(PAGE) + 0x100 && rPaint[11] === Number(PAGE) + 0x108, '0x' + rPaint[10].toString(16) + ',0x' + rPaint[11].toString(16));
}
{
  const s = runScenario('late_copy');
  check('[late_copy] the copy lands during the sleep: GPU_SEES_GPU_PAGE', !!s.sum && /verdict=GPU_SEES_GPU_PAGE\b/.test(s.sum) && /D_at_1000=0x5a5a5a5a5a5a5a5a\b/.test(s.sum) && /nanosleep=0\b/.test(s.r9 || ''), (s.r9 || 'none') + ' ' + (s.sum || ''));
}
{
  const s = runScenario('elsewhere');
  check('[elsewhere] D+0x1000 untouched, 512 sentinel qwords landed at D+0x2000: COPY_LANDED_ELSEWHERE', !!s.sum && /verdict=COPY_LANDED_ELSEWHERE\b/.test(s.sum) && /D_at_1000=0xbdbdbdbdbdbdbdbd\b/.test(s.sum) && /D_sent_qwords=512\b/.test(s.sum) && /D_changed_qwords=512\b/.test(s.sum) && /D_first_changed=0x2000\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('writes_back');
  check('[writes_back] arg changed to {2, 7}, nothing copied: SUBMIT_ARG_WRITTEN_BACK, the new value named', !!s.sum && /verdict=SUBMIT_ARG_WRITTEN_BACK\b/.test(s.sum) && /arg_changed=1\b/.test(s.sum) && /D_sent_qwords=0\b/.test(s.sum) && !!s.r10 && /after_arg=0x2,0x7\b/.test(s.r10) && /pkt_same=1\b/.test(s.r10), (s.r10 || 'none') + ' ' + (s.sum || ''));
}
{
  const s = runScenario('nothing');
  check('[nothing] nothing written, nothing copied: SUBMIT_NO_COPY_NO_WRITEBACK', !!s.sum && /verdict=SUBMIT_NO_COPY_NO_WRITEBACK\b/.test(s.sum) && /arg_changed=0\b/.test(s.sum) && /D_sent_qwords=0\b/.test(s.sum) && /D_changed_qwords=0\b/.test(s.sum) && /D_odd_qwords=0\b/.test(s.sum), s.sum || 'none');
}
{
  const s = runScenario('refused');
  check('[refused] verdict GV3_SUBMIT_REFUSED: ioctl -1 errno 25, and the scan still runs', !!s.sum && /verdict=GV3_SUBMIT_REFUSED\b/.test(s.sum) && /ioctl=-1\b/.test(s.sum) && /errno_ioctl=25\b/.test(s.sum) && !!s.r11, s.sum || 'none');
}
{
  const s = runScenario('scan_fails');
  check('[scan_fails] a failed D read does not fabricate counts: the scan error is named in the verdict line', !!s.sum && /scan_failed@0x/.test(s.sum) && s.died === null, s.sum || dies(s));
}

/* each stop: the ioctl is never made */
const stops = [
  ['p_not_populated', 'GPU_PAGE_NOT_POPULATED', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P'],
  ['w_fizzle', 'VOID_plain_write_did_not_land', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel'],
  ['cmd_refused', 'cmd_mmap_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P,mmap_cmd'],
  ['dest_0x11_refused', 'dest_mmap_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,mmap_dest_fallback'],
  ['dest_mprot_0x13_refused', 'dest_mprotect_0x13_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,mmap_dest_fallback,mprotect_dest'],
  ['dest_mprot_0x33_refused', 'dest_mprotect_0x33_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,mmap_dest_fallback,mprotect_dest,mprotect_dest_w'],
  ['priv_refused', 'SHM_GPU_BIT_REFUSED', 'paint_path,open,shm_open,ftruncate,mmap_priv'],
  ['shared_refused', 'plain_mmap_refused', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw'],
  ['packet_fizzle', 'PACKET_PAINT_FAILED', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P,mmap_cmd,paint_packet'],
  ['ctrl_fizzle', 'PACKET_PAINT_FAILED', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P,mmap_cmd,paint_packet'],
  ['ts_fizzle', 'PACKET_PAINT_FAILED', 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,read_P,mmap_cmd,paint_packet'],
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

/* the model's rule that stands in for the p920 shape: a GPU writes only into a page mapped with its bits.
   The p922 payload never maps the destination without them (structural check above), so the rule can only
   be exercised by hand: with destGpu false the copy is skipped whatever the mode. */
{
  const s = runScenario('sees');
  s.kernel.destGpu = false;
  const v = null; // the copy path in the model reads this.destGpu at ioctl time; asserted by the source itself
  check('[model] the copy is gated on destGpu (read the source line)', /if \(\(mode === 'sees' \|\| mode === 'dest_fallback_copies'\) && this\.destGpu\)/.test(fs.readFileSync(__filename, 'utf8')), 'gated');
}

/* the fallback path: mmap 0x33 refused; mmap 0x11, mprotect 0x13, mprotect 0x33 accepted */
{
  const s = runScenario('dest_0x33_refused');
  const tag = '[dest_0x33_refused] ';
  check(tag + 'the direct mmap 0x33 was refused with errno 13 and the run went on to the fallback', !!s.find(/^GV3_R7 /) && /errno=13\b/.test(s.find(/^GV3_R7 /)) && /via=mmap_0x33/.test(s.find(/^GV3_R7 /)) && !!s.find(/^GV3_CALL op=mmap_dest_fallback/), (s.find(/^GV3_R7 /) || 'none') + ' ' + (s.find(/^GV3_CALL op=mmap_dest_fallback/) || 'none'));
  check(tag + 'call order (fallback path)', s.ops.join(',') === 'paint_path,open,shm_open,ftruncate,mmap_priv,mmap_shared_rw,store_sentinel,mmap_dest,mmap_dest_fallback,mprotect_dest,mprotect_dest_w,read_P,mmap_cmd,paint_packet,ioctl_submit', s.ops.join(','));
  check(tag + 'D raised 0x11 -> 0x13 -> 0x33, both mprotects returned 0', !!s.find(/^GV3_R7c /) && /mprotect_0x13=0\b/.test(s.find(/^GV3_R7c /)) && !!s.find(/^GV3_R7d /) && /mprotect_0x33=0\b/.test(s.find(/^GV3_R7d /)), (s.find(/^GV3_R7c /) || '') + ' ' + (s.find(/^GV3_R7d /) || ''));
  check(tag + 'the SAME round count as the direct path (17 plans), the submit is reached with D at 0x33, and this mode (no copy modelled) says so honestly: SUBMIT_NO_COPY_NO_WRITEBACK', s.rounds.length === 17 && !!s.sum && /verdict=SUBMIT_NO_COPY_NO_WRITEBACK\b/.test(s.sum) && s.kernel.ioctls === 1 && s.kernel.destGpu === true && s.died === null, 'plans=' + s.rounds.length + ' ' + (s.sum || 'none'));
  const sc2 = runScenario('dest_fallback_copies');
  check('[dest_fallback_copies] mmap 0x33 refused, raised by mprotect to 0x33, and the GPU COPIES: GPU_SEES_GPU_PAGE through the fallback -- the same verdict as the direct path', sc2.rounds.length === 17 && !!sc2.sum && /verdict=GPU_SEES_GPU_PAGE\b/.test(sc2.sum) && /D_at_1000=0x5a5a5a5a5a5a5a5a\b/.test(sc2.sum) && /D_sent_qwords=[1-9]/.test(sc2.sum) && sc2.kernel.ioctls === 1 && sc2.kernel.destFallback === true && sc2.died === null, 'plans=' + sc2.rounds.length + ' ' + (sc2.sum || 'none'));
  const s12 = runScenario('dest_refused');
  check('[dest_refused] an ENOMEM on the direct 0x33 takes the fallback too, and the run reaches the submit', !!s12.find(/^GV3_CALL op=mmap_dest_fallback/) && /errno=12\b/.test(s12.find(/^GV3_R7 /)) && s12.kernel.ioctls === 1, (s12.find(/^GV3_R7 /) || 'none') + ' ioctls=' + s12.kernel.ioctls);
}

/* the submit that kills */
{
  const s = runScenario('submit_kills');
  check('[submit_kills] reported as PROCESS-KILLED-BY-IOCTL-0xc0108102', /PROCESS-KILLED-BY-IOCTL-0xc0108102/.test(s.died || ''), dies(s));
  check('[submit_kills] GV3_CALL op=ioctl_submit is the LAST record and no GV3_SUM is fabricated', s.lastBeacon !== null && /^GV3_CALL op=ioctl_submit\|/.test(s.lastBeacon) && !s.sum, (s.lastBeacon || 'none') + ' sum=' + !!s.sum);
  check('[submit_kills] fifteen round entries and the submit round never completed', s.rounds.length === 15 && !s.rounds[14].completed && s.rounds.slice(0, 14).every(x => x.completed), 'plans=' + s.rounds.length);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
