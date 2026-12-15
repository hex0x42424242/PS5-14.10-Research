'use strict';
const fs = require('fs'), path = require('path');
const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p910_socketpair_errno.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));
const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000, SYSCALL = { getpid: 0x14 }, NEG1 = 0xffffffffffffffffn, ERRNO_OFF = 0x2000;
const T = { syscall_wrapper: 0x820000000n, errno_fn: 0x820001000n };
// sp: socketpair errno (0 = works), ctl: does the control socket work
const SC = { works: { sp: 0, ctl: true }, emfile: { sp: 24, ctl: false }, efault: { sp: 14, ctl: true }, refused: { sp: 43, ctl: true }, eperm: { sp: 1, ctl: true } };
function kernel(mode, state) {
  const c = SC[mode]; let fds = 5;
  return { dead: false, sys(address, rax, args) {
    const a = args.map(x => Number(BigInt.asIntN(64, typeof x === 'bigint' ? x : BigInt(x))));
    const sv = state.view, setErrno = e => sv.setUint32(ERRNO_OFF, e, true);
    if (address === T.errno_fn) return BigInt(BACKING) + BigInt(ERRNO_OFF);
    if (rax === SYSCALL.getpid) return 0x7bn;
    if (rax === 135) { if (a[0] !== 1) throw new Error('ABI: socketpair domain'); if (c.sp !== 0) { setErrno(c.sp); return NEG1; } sv.setUint32(a[3] - BACKING, fds, true); sv.setUint32(a[3] - BACKING + 4, fds + 3, true); fds += 4; return 0n; }
    if (rax === 97) { if (a[0] !== 2 || a[1] !== 2) throw new Error('ABI: control socket'); if (!c.ctl) { setErrno(24); return NEG1; } return BigInt(fds++); }
    if (rax === 6) return 0n;
    throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
  } };
}
function run(mode) {
  const buf = new ArrayBuffer(STAGE_SIZE); const view = new DataView(buf); const state = { view };
  const k = kernel(mode, state); const beacons = []; const gt = {};
  const read_memory = (address, length) => Array.from(new Uint8Array(buf, Number(address) - BACKING, length));
  const api = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis', 'read_memory',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\nreturn { run: poc_run, done: poc_done, gt: globalThis };')(
    STAGE_SIZE, { stage: { backing: BACKING }, targets: T }, view, SYSCALL, (t, d) => beacons.push(t + ' ' + d), () => {}, gt, read_memory);
  let prev = [], rounds = 0, died = null;
  try { for (let r = 0; r < 24; r++) { if (r > 0) { gt.POC_ROUND = r; gt.POC_PREV = prev; } const plan = api.run() || []; rounds = r + 1;
    const calls = [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }].concat(plan); prev = []; for (const c of calls) prev.push(BigInt.asUintN(64, k.sys(BigInt(c.address), c.rax === undefined ? 0 : c.rax, c.args)));
    if (api.done() === true) break; } } catch (e) { died = String(e.message || e); }
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, died, sum: find(/^SS_SUM /) };
}
const results = []; const check = (t, ok, d) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + t + (d ? '  [' + d + ']' : '')); };
for (const m of Object.keys(SC)) { const s = run(m); check('[' + m + '] no death, 4 rounds', s.died === null && s.rounds === 4, s.died || 'rounds=' + s.rounds); }
{ const s = run('works'); check('[works] verdict SOCKETPAIR_WORKS, sv filled, fds closed', !!s.sum && /verdict=SOCKETPAIR_WORKS_rerun_p909/.test(s.sum) && /sp_stream=0\b/.test(s.sum), s.sum || ''); }
{ const s = run('emfile'); check('[emfile] control socket also -1: NO_DESCRIPTORS errno 24', !!s.sum && /verdict=NO_DESCRIPTORS_ctl_also_-1_sperrno_24\b/.test(s.sum), s.sum || ''); }
{ const s = run('efault'); check('[efault] sv not writable: EFAULT errno 14', !!s.sum && /verdict=EFAULT_sv_not_writable\b/.test(s.sum), s.sum || ''); }
{ const s = run('refused'); check('[refused] socketpair refused errno 43, control ok', !!s.sum && /verdict=SOCKETPAIR_REFUSED_sperrno_43\b/.test(s.sum) && /ctl_socket=\d+\b/.test(s.sum), s.sum || ''); }
{ const s = run('eperm'); check('[eperm] socketpair refused errno 1', !!s.sum && /verdict=SOCKETPAIR_REFUSED_sperrno_1\b/.test(s.sum), s.sum || ''); }
const failed = results.filter(x => !x).length; console.log('\n' + results.length + ' checks, ' + failed + ' failed'); process.exit(failed ? 1 : 0);