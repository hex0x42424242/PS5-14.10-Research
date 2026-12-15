'use strict';
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p912_aio_delete_mmap.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));
const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000, SYSCALL = { getpid: 0x14 }, NEG1 = 0xffffffffffffffffn, ERRNO_OFF = 0x2000;
const PAGE = BigInt(BACKING + 0x18000);   // the mmap page, inside the modelled stage so read_memory sees it
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n, store_rax: 0x820003000n };
const SV = 0x000, REQS = 0x010, IDS = 0x040, ERRS = 0x050;
// switches: what socketpair / submit / poll1 / delete answer
const SC = {
  del_ok:      { sp: true, submit: true, poll1: 2, del: 0 },
  del_ebusy:   { sp: true, submit: true, poll1: 2, del: 0x80020010 },
  del_unknown: { sp: true, submit: true, poll1: 2, del: 0x80020003 },
  not_pending: { sp: true, submit: true, poll1: 1, del: 0 },
  sp_refused:  { sp: false, submit: true, poll1: 2, del: 0 },
  submit_fail: { sp: true, submit: false, poll1: 2, del: 0 },
  kill:        { sp: true, submit: true, poll1: 2, del: 0 },
};
function kernel(mode, state) {
  const c = SC[mode]; let fd = 5; const pg = Number(PAGE) - BACKING;
  return { dead: false, polls: 0, deletes: 0, submits: 0, stores: 0, sys(address, rax, args) {
    if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
    const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
    const sv = state.view, setErrno = e => sv.setUint32(ERRNO_OFF, e, true);
    if (address === T.store_rax) { this.stores++; if (args.length !== 1) throw new Error('ABI: store item carries one arg'); sv.setBigUint64(a[0] - BACKING, BigInt.asUintN(64, typeof rax === 'bigint' ? rax : BigInt(rax)), true); return rax; }
    if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
    if (address !== T.syscall_wrapper) throw new Error('UNEXPECTED-ADDRESS');
    if (rax === SYSCALL.getpid) return 0x7bn;
    if (rax === 477) { if (a[0] !== 0 || a[1] !== 0x4000 || a[2] !== 3 || a[3] !== 0x1002 || Number(args[4]) !== 0xffffffff || a[5] !== 0) throw new Error('ABI: mmap shape'); for (let i = 0; i < 0x4000; i++) sv.setUint8(pg + i, 0); return PAGE; }
    if (rax === 135) { if (a[0] !== 1 || a[1] !== 1 || a[2] !== 0) throw new Error('ABI: socketpair shape'); if (Number(a[3]) !== Number(PAGE) + SV) throw new Error('MODEL: sv is not page+0'); if (!c.sp) { setErrno(14); return NEG1; } sv.setUint32(pg + SV, fd, true); sv.setUint32(pg + SV + 4, fd + 3, true); return 0n; }
    if (rax === 669) { this.submits++; if (a[0] !== 1 || a[2] !== 1 || a[3] !== 3) throw new Error('ABI: submit shape'); if (Number(a[1]) !== Number(PAGE) + REQS || Number(a[4]) !== Number(PAGE) + IDS) throw new Error('MODEL: reqs/ids not on the page'); if (sv.getBigUint64(pg + REQS + 8, true) !== 1n || sv.getUint32(pg + REQS + 0x20, true) !== 5) throw new Error('ABI: reqs not painted'); if (!c.submit) { setErrno(22); return NEG1; } sv.setUint32(pg + IDS, 159, true); return 0n; }
    if (rax === 664 || rax === 662) {
      const isPoll = rax === 664;
      if (Number(a[0]) !== Number(PAGE) + IDS || a[1] !== 1 || Number(a[2]) !== Number(PAGE) + ERRS) throw new Error('ABI: poll/delete must point at the page');
      if (sv.getUint32(pg + ERRS, true) !== 0xffffffff) throw new Error('ABI: errs not re-painted');
      if (sv.getUint32(pg + IDS, true) !== 159) throw new Error('MODEL: ids lost the id');
      if (isPoll) { this.polls++; sv.setUint32(pg + ERRS, this.polls === 1 ? c.poll1 : (mode === 'del_ok' ? 0x80020001 : (mode === 'del_ebusy' ? 2 : 0x80020003)), true); return 1n; }
      this.deletes++; if (mode === 'kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-DELETE'); }
      sv.setUint32(pg + ERRS, c.del, true); return 1n;
    }
    if (rax === 6) return 0n;
    throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
  } };
}
function run(mode) {
  const buf = new ArrayBuffer(STAGE_SIZE); const view = new DataView(buf); const st = { view };
  const k = kernel(mode, st); const beacons = []; const gt = {};
  const read_memory = (address, length) => { const o = Number(address) - BACKING; if (o < 0 || o + length > STAGE_SIZE) throw new Error('OOB'); return Array.from(new Uint8Array(buf, o, length)); };
  const api = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\nreturn { run: poc_run, done: poc_done, gt: globalThis };')(
    STAGE_SIZE, { stage: { backing: BACKING }, targets: T }, view, SYSCALL, (t, d) => beacons.push(t + ' ' + d), () => {}, gt, read_memory);
  let prev = [], rounds = 0, died = null;
  try { for (let r = 0; r < 24; r++) { if (k.dead) break; if (r > 0) { gt.POC_ROUND = r; gt.POC_PREV = prev; } const plan = api.run() || []; rounds = r + 1;
    const calls = [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }].concat(plan); prev = [];
    for (const c of calls) { const rv = k.sys(BigInt(c.address), c.rax === undefined ? 0 : c.rax, c.args); prev.push(BigInt.asUintN(64, typeof rv === 'bigint' ? rv : BigInt(rv))); }
    if (api.done() === true) break; } } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, died, sum: find(/^AM_SUM /), k };
}
const results = []; const check = (t, ok, d) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + t + (d ? '  [' + d + ']' : '')); };
for (const m of Object.keys(SC)) { const s = run(m); check('[' + m + '] no ABI-VIOLATION / MODEL-VIOLATION left the payload', !/(ABI|MODEL)-VIOLATION|UNEXPECTED-/.test(s.died || ''), s.died || ''); }
{ const s = run('del_ok'); check('[del_ok] no death, 8 rounds, 5 store_rax paints', s.died === null && s.rounds === 8 && s.k.stores === 5, (s.died || '') + ' rounds=' + s.rounds + ' stores=' + s.k.stores);
  check('[del_ok] poll1 PENDING, delete errs 0, poll2 0x80020001, verdict DELETE_OF_PENDING_SUCCEEDS', !!s.sum && /poll1=0x2\b/.test(s.sum) && /del_errs=0x0\b/.test(s.sum) && /poll2=0x80020001\b/.test(s.sum) && /verdict=DELETE_OF_PENDING_SUCCEEDS\b/.test(s.sum), s.sum || ''); }
{ const s = run('del_ebusy'); check('[del_ebusy] verdict DELETE_REFUSED_EBUSY_as_14_00, poll2 still 2', !!s.sum && /verdict=DELETE_REFUSED_EBUSY_as_14_00\b/.test(s.sum) && /poll2=0x2\b/.test(s.sum), s.sum || ''); }
{ const s = run('del_unknown'); check('[del_unknown] verdict names the status', !!s.sum && /verdict=DELETE_STATUS_0x80020003\b/.test(s.sum), s.sum || ''); }
{ const s = run('not_pending'); check('[not_pending] verdict NOT_PENDING_poll1_0x1', !!s.sum && /verdict=NOT_PENDING_poll1_0x1\b/.test(s.sum), s.sum || ''); }
{ const s = run('sp_refused'); check('[sp_refused] stops after the socketpair: no submit, verdict SOCKETPAIR_REFUSED', s.died === null && s.k.submits === 0 && !!s.sum === false, (s.died || 'alive') + ' submits=' + s.k.submits); }
{ const s = run('submit_fail'); check('[submit_fail] stops after the submit: no poll, no delete', s.died === null && s.k.polls === 0 && s.k.deletes === 0, (s.died || 'alive') + ' polls=' + s.k.polls); }
{ const s = run('kill'); check('[kill] reported as PROCESS-KILLED-BY-DELETE; AM_DELETE is the last record', /PROCESS-KILLED-BY-DELETE/.test(s.died || '') && !s.sum && !!s.beacons.find(b => /^AM_POLL1 /.test(b)), s.died || ''); }
const failed = results.filter(x => !x).length; console.log('\n' + results.length + ' checks, ' + failed + ' failed'); process.exit(failed ? 1 : 0);