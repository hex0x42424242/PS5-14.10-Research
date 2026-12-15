'use strict';
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p911_socketpair_sv_where.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));
const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000, SYSCALL = { getpid: 0x14 }, NEG1 = 0xffffffffffffffffn, ERRNO_OFF = 0x2000;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n };
const PAGE = BigInt(BACKING + 0x18000);   // inside the modelled stage so read_memory sees the page
// which sv locations the kernel accepts: {arena8, arena512, page}; mmapOk: whether mmap returns a page
const SC = {
  arena_bad:      { arena8: false, arena512: false, page: true,  mmapOk: true },
  position_dep:   { arena8: false, arena512: true,  page: true,  mmapOk: true },
  all_refused:    { arena8: false, arena512: false, page: false, mmapOk: true },
  all_work:       { arena8: true,  arena512: true,  page: true,  mmapOk: true },
  mmap_refused:   { arena8: false, arena512: false, page: false, mmapOk: false },
};
function kernel(mode, state) {
  const c = SC[mode]; let fd = 5; const opens = [];
  return { dead: false, opens, sys(address, rax, args) {
    const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
    const sv = state.view, setErrno = e => sv.setUint32(ERRNO_OFF, e, true);
    if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
    if (rax === SYSCALL.getpid) return 0x7bn;
    if (rax === 477) { if (!c.mmapOk) return NEG1; return PAGE; }
    if (rax === 135) {
      if (a[0] !== 1 || a[1] !== 1) throw new Error('ABI: socketpair shape');
      const isPage = Number(a[3]) === Number(PAGE), isA8 = Number(a[3]) === state.a8, isA512 = Number(a[3]) === state.a512 + 0x100;
      if (!isPage && !isA8 && !isA512) throw new Error('MODEL: sv is not one of the three places');
      const ok = isPage ? c.page : isA8 ? c.arena8 : c.arena512;
      if (!ok) { setErrno(14); return NEG1; }
      sv.setUint32(a[3] - BACKING, fd, true); sv.setUint32(a[3] - BACKING + 4, fd + 3, true); opens.push(fd, fd + 3); fd += 4; return 0n;
    }
    if (rax === 6) return 0n;
    throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
  } };
}
function run(mode) {
  const buf = new ArrayBuffer(STAGE_SIZE); const view = new DataView(buf);
  const st = { view, a8: 0, a512: 0 }; st.a8 = BACKING + 0x10000; st.a512 = BACKING + 0x10010;
  const k = kernel(mode, st); const beacons = []; const gt = {};
  const read_memory = (address, length) => Array.from(new Uint8Array(buf, Number(address) - BACKING, length));
  const api = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\nreturn { run: poc_run, done: poc_done, gt: globalThis };')(
    STAGE_SIZE, { stage: { backing: BACKING }, targets: T }, view, SYSCALL, (t, d) => beacons.push(t + ' ' + d), () => {}, gt, read_memory);
  let prev = [], rounds = 0, died = null;
  try { for (let r = 0; r < 24; r++) { if (r > 0) { gt.POC_ROUND = r; gt.POC_PREV = prev; } const plan = api.run() || []; rounds = r + 1;
    const calls = [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }].concat(plan); prev = [];
    for (const c of calls) prev.push(BigInt.asUintN(64, k.sys(BigInt(c.address), c.rax === undefined ? 0 : c.rax, c.args)));
    if (api.done() === true) break; } } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, died, sum: find(/^SV_SUM /), opens: k.opens };
}
const results = []; const check = (t, ok, d) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + t + (d ? '  [' + d + ']' : '')); };
for (const m of Object.keys(SC)) { const s = run(m); check('[' + m + '] no death, 5 rounds', s.died === null && s.rounds === 5, s.died || 'rounds=' + s.rounds); }
{ const s = run('arena_bad'); check('[arena_bad] verdict ARENA_NOT_WRITABLE, page pair returned and closed', !!s.sum && /verdict=ARENA_NOT_WRITABLE_use_mmap_sv\b/.test(s.sum) && /page=0\/null/.test(s.sum) && s.opens.length === 2, s.sum || ''); }
{ const s = run('position_dep'); check('[position_dep] verdict ARENA_POSITION_DEPENDENT', !!s.sum && /verdict=ARENA_POSITION_DEPENDENT\b/.test(s.sum) && /arena8=-1\/14/.test(s.sum) && /arena512=0\/null/.test(s.sum), s.sum || ''); }
{ const s = run('all_refused'); check('[all_refused] verdict ALL_EFAULT, every slot errno 14', !!s.sum && /verdict=ALL_EFAULT_call_refused_not_sv\b/.test(s.sum) && /arena8=-1\/14\|arena512=-1\/14\|page=-1\/14/.test(s.sum), s.sum || ''); }
{ const s = run('all_work'); check('[all_work] three pairs returned: six fds closed', !!s.sum && /verdict=ARENA8_WORKS_transient_EFAULT\b/.test(s.sum) && s.opens.length === 6, (s.sum || '') + ' opens=' + s.opens.length); }
{ const s = run('mmap_refused'); check('[mmap_refused] page slot reported na, arena verdicts still read', s.died === null && !!s.sum && /page=na\/no_page/.test(s.sum) && /arena8=-1\/14/.test(s.sum), s.sum || ''); }
const failed = results.filter(x => !x).length; console.log('\n' + results.length + ' checks, ' + failed + ' failed'); process.exit(failed ? 1 : 0);