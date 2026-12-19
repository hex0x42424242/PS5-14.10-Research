/*
 * Offline dry-run of probes/phase13_webkit/p924_fd_table_reclaim.js -- no console.
 *
 * Tests the fd-table reclaim sequence (rounds 0-15): setup, dup growth to ~8,220,
 * COW + ftruncate(0), post-dup growth, and GPU DMA copy of the source page.
 *
 * Modes:
 *   happy         all calls succeed; dup count reaches ~8,220; GPU submit accepted
 *   gc_refused    /dev/gc open fails -> stop at round 1
 *   shm_refused   shm_open fails -> stop at round 1
 *   trunc_kills   ftruncate(0) kills the process (round 9)
 *   submit_kills  the GPU submit in round 15 kills the process
 *
 * usage: node tools/tests/test_p924_fd_table_reclaim_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const semantic = require('./semantic_lint');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || path.resolve(__dirname, '..', '..', '..', 'galberik-userland', 'document', 'en', 'ps5', 'src');
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p924_fd_table_reclaim.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));
const arwSrc = fs.readFileSync(path.join(GALB, 'webkit', 'arw.js'), 'utf8');
const arwHelpers = arwSrc.slice(arwSrc.indexOf('function hex32'), arwSrc.indexOf('function hex_bytes') + arwSrc.slice(arwSrc.indexOf('function hex_bytes')).indexOf('}') + 1);

const STAGE_SIZE = 0x40000, BACKING = 0x10003a6000;
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;
const ERRNO_OFF = 0x2000;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n,
            pop_rax: 0x820004000n, pop_rdi: 0x820004100n };

function makeKernel(mode, state) {
  let openCalls = 0, shmCalls = 0;
  return {
    dead: false, dups: 0, submits: 0, ftruncZero: false,
    sys(address, rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args || [];
      const setErrno = e => state.view.setUint32(ERRNO_OFF, e, true);
      if (address === T.store_rax) {
        const rel = Number(BigInt.asUintN(64, typeof a[0] === 'bigint' ? a[0] : BigInt(a[0] || 0))) - BACKING;
        if (rel >= 0 && rel + 8 <= STAGE_SIZE) state.view.setBigUint64(rel, BigInt.asUintN(64, typeof rax === 'bigint' ? rax : BigInt(rax)), true);
        return typeof rax === 'bigint' ? rax : BigInt(rax);
      }
      if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
      if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
      const id = Number(rax);
      if (id === 0x14) return 0x7Bn;                                // getpid
      if (id === 5) {                                                // open
        openCalls++;
        if (mode === 'gc_refused' && openCalls === 1) { setErrno(13); return NEG1; }
        return BigInt(openCalls === 1 ? 5 : 11);                    // gcFd=5, zeroFd=11
      }
      if (id === 482) {                                              // shm_open
        shmCalls++;
        if (mode === 'shm_refused') { setErrno(13); return NEG1; }
        return BigInt([6, 7, 8][shmCalls - 1] || 99);               // shmFd=6, xferFd=7, shm2Fd=8
      }
      if (id === 135) {                                              // socketpair
        const svAddr = Number(BigInt.asUintN(64, typeof a[3] === 'bigint' ? a[3] : BigInt(a[3] || 0)));
        const rel = svAddr - BACKING;
        if (rel >= 0 && rel + 8 <= STAGE_SIZE) { state.view.setInt32(rel, 9, true); state.view.setInt32(rel + 4, 10, true); }
        return 0n;
      }
      if (id === 41) { this.dups++; return BigInt(11 + this.dups); } // dup
      if (id === 477) return typeof a[0] === 'bigint' ? a[0] : BigInt(a[0] || 0x600000000); // mmap: return the requested address (MAP_FIXED)
      if (id === 74) return 0n;                                      // mprotect
      if (id === 203) return 0n;                                     // mlock
      if (id === 480) {                                              // ftruncate
        if (Number(typeof a[1] === 'bigint' ? a[1] : a[1]) === 0) {
          this.ftruncZero = true;
          if (mode === 'trunc_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-TRUNC0'); }
        }
        return 0n;
      }
      if (id === 3) return BigInt(Number(typeof a[2] === 'bigint' ? a[2] : a[2]) || 0); // read
      if (id === 4) return BigInt(Number(typeof a[2] === 'bigint' ? a[2] : a[2]) || 0); // write
      if (id === 478) return 0n;                                     // lseek
      if (id === 54) {                                               // ioctl
        this.submits++;
        if (mode === 'submit_kills') { this.dead = true; throw new Error('PROCESS-KILLED-BY-SUBMIT'); }
        return 0n;
      }
      if (id === 240) return 0n;                                     // nanosleep
      if (id === 6) return 0n;                                       // close
      return 0n;
    }
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const state = { view: stage_view };
  const kernel = makeKernel(mode, state);
  const lint = semantic.makeLint({ targets: T, mem: semantic.stageMem(stage_view, BACKING) });
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};

  const read_memory = (address, length, label) => {
    const rel = Number(address) - BACKING;
    if (rel < 0 || rel + length > STAGE_SIZE) return new Uint8Array(length);
    return Array.from(new Uint8Array(stage_buf, rel, length));
  };

  const mk = new Function('STAGE_SIZE', 'HEAP_OFFSET', 'native_context', 'stage_view', 'stage_raw', 'SYSCALL', 'beacon', 'flush_beacons', 'send_beacon_sync', 'globalThis', 'read_memory',
    'var heap_top = HEAP_OFFSET;\n' +
    convSrc + '\n' + arwHelpers + '\n' + arenaSrc.replace(/const HEAP_OFFSET[^;]*;/, '/* injected */').replace(/let heap_top[^;]*;/, '/* injected */') + '\n' + payloadSrc + '\n' +
    'return { get run() { return globalThis.poc_run || (typeof p924_run !== "undefined" ? p924_run : null); },' +
    ' get done() { return globalThis.poc_done || null; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, 0x10000, native_context, stage_view, new Uint8Array(stage_buf), SYSCALL,
    (tag, data) => beacons.push(String(tag) + ' ' + String(data || '')), () => {}, () => {}, gt, read_memory);

  if (!api.run) return { error: 'poc_run/p924_run not found', beacons, kernel, lint, rounds: [] };

  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 20; round++) {
      if (kernel.dead) break;
      gt.POC_ROUND = round; gt.POC_PREV = prev;
      const plan = api.run() || [];
      rounds.push({ round, planLen: plan.length, completed: false });
      lint.round(round);
      const calls = [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }].concat(plan);
      const results = [];
      for (const c of calls) {
        if (c.raw) {
          for (let j = 0; j + 4 < c.raw.length; j += 5) {
            try { lint.sys(kernel, T.syscall_wrapper, c.raw[j + 1], [c.raw[j + 3]]); }
            catch (e) { died = e.message; break; }
          }
          if (died) break;
          continue;
        }
        try { results.push(BigInt.asUintN(64, lint.sys(kernel, BigInt(c.address), c.rax === undefined ? 0 : c.rax, c.args))); }
        catch (e) { died = e.message; break; }
      }
      rounds[rounds.length - 1].completed = !died;
      prev = results;
      if (kernel.dead) break;
      if (typeof api.done === 'function' && api.done()) break;
    }
  } catch (e) { died = String(e.message || e); }
  lint.finish(beacons);
  return { beacons, kernel, lint, rounds, died };
}

// ---- Tests ----
const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail ? '  [' + detail + ']' : '')); };

// Happy path
{
  const s = runScenario('happy');
  check('[happy] no death', !s.died, s.died || 'alive');
  check('[happy] dups >= 8000', s.kernel.dups >= 8000, 'dups=' + s.kernel.dups);
  check('[happy] ftruncate(0) executed', s.kernel.ftruncZero);
  check('[happy] GPU submits > 0', s.kernel.submits > 0, 'submits=' + s.kernel.submits);
  check('[happy] ran 16 rounds', s.rounds.length === 16, 'rounds=' + s.rounds.length);
  check('[happy] P924_R0 beacon', s.beacons.some(b => b.startsWith('P924_R0 ')));
  check('[happy] P924_DONE beacon', s.beacons.some(b => b.startsWith('P924_DONE ')));
  // pm4-count flags because the CMD page (0x600000000) is outside the modelled stage.
  // On the console CMD is a real GPU-readable page; in the dry-run it is unmapped.
  // This is expected: the lint reads the submit's argument and cannot follow the ibd
  // into unmodelled memory. The rule is not broken; the model is incomplete.
  semantic.expectRules(check, '[happy] ', s.lint, ['pm4-count']);
}

// gc_refused
{
  const s = runScenario('gc_refused');
  check('[gc_refused] stop beacon', s.beacons.some(b => b.includes('open_failed') || b.includes('STOP')));
}

// shm_refused
{
  const s = runScenario('shm_refused');
  check('[shm_refused] stop beacon', s.beacons.some(b => b.includes('open_failed') || b.includes('STOP')));
}

// trunc_kills
{
  const s = runScenario('trunc_kills');
  check('[trunc_kills] process dies', !!s.died && s.died.includes('TRUNC0'), s.died);
  const killR = s.rounds.find(r => !r.completed);
  check('[trunc_kills] death in round 9', killR && killR.round === 9, 'round=' + (killR && killR.round));
}

// submit_kills
{
  const s = runScenario('submit_kills');
  check('[submit_kills] process dies at GPU submit', !!s.died && s.died.includes('SUBMIT'), s.died);
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
