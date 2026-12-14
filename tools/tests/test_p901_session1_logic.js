/*
 * Offline dry-run of probes/phase13_webkit/p901_session1_kaslr_anchor.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model that answers the exact
 * syscalls of the session-1 plan. Five scenarios:
 *   clean     -- route fd 5, reply delivered, everything succeeds (ends round 5)
 *   retry     -- the route socket lands on fd 6, so round 0 misses and round 1 must
 *                retry with the real fd (ends round 6; proves the retry path)
 *   refused   -- sys622 returns -1 (the lead-closing shape); IPMI_SUM must report the
 *                raw -1 with the buffer untouched, and kqueueex still runs after
 *   ipmi_kill -- sys622 kills the process; everything BEFORE it must already be
 *                beaconed (ROUTE_SUM, KQ_SUM, KQ2_SUM, IPMI_CALL) and nothing after
 *   kqx_kill  -- kqueueex kills; all four summaries must already be on the wire
 *
 * The model also re-implements the p900 SAFETY shape for sys622 (six args, size 0x40
 * in ARG5 only, cmd 0x100 only, never six zeros) and validates the 496-byte request
 * content at write() time against the issue #357 layout. usage:
 *   node tools/tests/test_p901_session1_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p901_session1_kaslr_anchor.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const T = { syscall_wrapper: 0x820000000n };
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;

/* the pid-217 reply from galb_run2.log -- the model replays it so ROUTE_SUM is
   byte-checkable end to end */
const REPLY_QWORDS = {
  0x108: 0xffffff80a47673a0n,
  0x110: 0xffffffffd3643db7n,
  0x138: 0xffffffffd53dd910n,
  0x148: 0x226fbb1ca2308628n,
  0x170: 0xffffffffd67bc310n,
  0x178: 0xffffff80a47675d0n,
  0x188: 0x0fffff59c212a103n,
};

function makeKernel(mode, getRep) {
  return {
    dead: false, calls622: 0, open: {},
    sys(rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      const a = args.map(Number);
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax === 97) {                       // socket
        const fd = (mode === 'retry') ? 6 : 5;
        this.open[fd] = true;
        return BigInt(fd);
      }
      if (rax === 105) return this.open[a[0]] ? 0n : NEG1;   // setsockopt
      if (rax === 4) {                         // write(fd, buf, len)
        if (!this.open[a[0]]) return NEG1;
        if (a[2] !== 0x1f0) throw new Error('MODEL-VIOLATION: write length ' + a[2]);
        const u32 = off => stage_viewGlobal.getUint32(a[1] - BACKING + off, true);
        if (u32(0) !== 0x040501f0) throw new Error('MODEL-VIOLATION: req header ' + u32(0).toString(16));
        if (u32(12) !== 0x41) throw new Error('MODEL-VIOLATION: rtm_addrs');
        if (u32(20) !== 0x1234) throw new Error('MODEL-VIOLATION: seq');
        if (u32(0x98) !== 0xaaaa0258) throw new Error('MODEL-VIOLATION: DST sockaddr ' + u32(0x98).toString(16));
        if (u32(0xf0) !== 0xaaaa1cff) throw new Error('MODEL-VIOLATION: AUTHOR sockaddr ' + u32(0xf0).toString(16));
        return 0x1f0n;
      }
      if (rax === 240) return 0n;             // nanosleep
      if (rax === 29) {                        // recvfrom(fd, buf, len, ...)
        if (!this.open[a[0]]) return NEG1;
        if (a[2] !== 0x1f0) throw new Error('MODEL-VIOLATION: recv length ' + a[2]);
        const repAddr = getRep();
        if (repAddr !== a[1]) throw new Error('MODEL-VIOLATION: recv buffer is not the payload reply buffer');
        stage_viewGlobal.setUint32(repAddr - BACKING, 0x01c801c8, true);
        stage_viewGlobal.setUint32(repAddr - BACKING + 12, 0x47, true);
        for (const off of Object.keys(REPLY_QWORDS)) {
          stage_viewGlobal.setBigUint64(repAddr - BACKING + Number(off), REPLY_QWORDS[off], true);
        }
        return 0x1c8n;
      }
      if (rax === 6) {                         // close
        if (!this.open[a[0]]) return NEG1;
        delete this.open[a[0]];
        return 0n;
      }
      if (rax === 362) {                       // kqueue: lowest free fd >= 5
        for (let fd = 5; fd < 64; fd++) {
          if (!this.open[fd]) { this.open[fd] = true; return BigInt(fd); }
        }
        return NEG1;
      }
      if (rax === 363) {                       // kevent: zero changes on a live fd
        if (!this.open[a[0]]) return NEG1;
        if (a[1] !== 0 || a[2] !== 0 || a[4] !== 0) throw new Error('MODEL-VIOLATION: kevent must drain with zero lists');
        return 0n;
      }
      if (rax === 92) {                        // fcntl(fd, cmd, arg)
        if (!this.open[a[0]]) return NEG1;
        if (a[1] === 3) return 2n;             // F_GETFL -> O_RDWR
        if (a[1] === 1) return 0n;             // F_GETFD -> 0
        return NEG1;
      }
      if (rax === 141) {                       // kqueueex
        if (mode === 'kqx_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-KQUEUEEX'); }
        return 22n;                            // EINVAL, the presence-table shape
      }
      if (rax === 622) {
        this.calls622++;
        if (args.length !== 6) throw new Error('SAFETY-VIOLATION: not six arguments');
        if (args.every(x => Number(x) === 0)) throw new Error('SAFETY-VIOLATION: six zeros');
        const cmd = Number(args[0]), size = Number(args[4]);
        if (size > 0x40) throw new Error('SAFETY-VIOLATION: size > 0x40');
        if (Number(args[3]) !== 0 && Number(args[3]) !== size) throw new Error('SAFETY-VIOLATION: size-like value outside ARG5');
        if (cmd >= 0x400 && cmd <= 0x493) throw new Error('SAFETY-VIOLATION: cmd in the lethal table-4 range');
        if (cmd !== 0x100) throw new Error('SAFETY-VIOLATION: cmd outside the status query');
        if (mode === 'ipmi_kill') { this.dead = true; throw new Error('PROCESS-KILLED-BY-IPMI'); }
        if (mode === 'refused') return NEG1;
        return { buf: Number(args[2]), status: 0x8002004e, ret: 0n };
      }
      throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
    },
  };
}

let stage_viewGlobal = null;

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  stage_viewGlobal = stage_view;
  const kernel = makeKernel(mode, () => (gt.S1 ? gt.S1.rep : null));
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get S() { return globalThis.S1; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL,
    (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt);
  const rounds = [];
  let died = null;
  let prev = [];
  try {
    for (let round = 0; round < 24; round++) {           // 24: the fixed bench-ext clamp
      if (round > 0) { api.gt.POC_ROUND = round; api.gt.POC_PREV = prev; }
      const plan = api.run() || [];
      const calls = [{ rax: SYSCALL.getpid, args: [] }].concat(plan);
      rounds.push({ round, plan, completed: false, tags: (api.gt.POC_TAGS || []).slice() });
      const results = [];
      for (const c of calls) {
        const v = kernel.sys(Number(c.rax), c.args);
        if (v && typeof v === 'object') { stage_view.setUint32(v.buf - BACKING, v.status, true); results.push(v.ret); }
        else results.push(v);
      }
      rounds[rounds.length - 1].completed = true;
      prev = results;
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  stage_viewGlobal = null;
  const find = p => beacons.find(b => p.test(b)) || null;
  return { beacons, rounds, kernel, died, api, find,
    route: find(/^ROUTE_SUM /), kq: find(/^KQ_SUM /), kq2: find(/^KQ2_SUM /),
    call: find(/^IPMI_CALL /), sum: find(/^IPMI_SUM /), kqx: find(/^KQX_SUM /) };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined && detail !== '' ? '  [' + detail + ']' : '')); };

/* plan shape -- checked in every scenario because it is the safety-critical part */
for (const mode of ['clean', 'retry', 'refused', 'ipmi_kill', 'kqx_kill']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  const p0 = s.rounds[0] && s.rounds[0].plan;
  check(tag + 'round 0 is the Dec 9 route batch: socket, setsockopt, write, nanosleep, recvfrom, close',
    p0 && p0.length === 6 && Number(p0[0].rax) === 97 && Number(p0[1].rax) === 105 && Number(p0[2].rax) === 4 &&
    Number(p0[3].rax) === 240 && Number(p0[4].rax) === 29 && Number(p0[5].rax) === 6,
    p0 ? p0.map(c => Number(c.rax).toString(16)).join(',') : 'none');
  check(tag + 'socket is AF_ROUTE(17)/SOCK_RAW(3)/proto 0', p0 && p0[0].args.length === 3 && Number(p0[0].args[0]) === 17 && Number(p0[0].args[1]) === 3 && Number(p0[0].args[2]) === 0);
  check(tag + 'setsockopt is SO_RCVTIMEO on fd 5: (5, SOL_SOCKET, 0x1006, tv, 16)',
    p0 && Number(p0[1].args[0]) === 5 && Number(p0[1].args[1]) === 0xffff && Number(p0[1].args[2]) === 0x1006 && Number(p0[1].args[4]) === 16,
    p0 ? p0[1].args.join(',') : '');
  check(tag + 'write and recv use the literal fd 5 with len 0x1f0',
    p0 && Number(p0[2].args[0]) === 5 && Number(p0[2].args[2]) === 0x1f0 && Number(p0[4].args[0]) === 5 && Number(p0[4].args[2]) === 0x1f0);
  check(tag + 'POC_ROUNDS is 7 (retry-path length, clamp-safe)', s.api.gt.POC_ROUNDS === 7, 'rounds=' + s.api.gt.POC_ROUNDS);
  const outs = s.api.gt.PROBE_OUTPUTS || [];
  check(tag + 'PROBE_OUTPUTS: the six Dec 9 windows with exact tags and lengths',
    outs.length === 6 && outs[0].tag === 'req_098' && outs[0].length === 32 && outs[1].tag === 'req_0f0' && outs[1].length === 48 &&
    outs[2].tag === 'rep_0c8' && outs[3].tag === 'rep_108' && outs[4].tag === 'rep_148' && outs[5].tag === 'rep_188' &&
    outs.slice(2).every(o => o.length === 64),
    outs.map(o => o.tag + ':' + o.length).join(','));
  check(tag + 'reply windows stay inside the 0x200 reply buffer',
    outs.length === 6 && Number(outs[5].addr) + 64 <= s.api.S.rep + 0x200,
    'last=0x' + (outs.length === 6 ? (Number(outs[5].addr) + 64 - s.api.S.rep).toString(16) : '?'));
  check(tag + 'no SAFETY-VIOLATION ever left the payload', !/SAFETY-VIOLATION/.test(s.died || ''), s.died || '');
}

/* clean: everything lands, and the ordering guarantee holds */
{
  const s = runScenario('clean');
  check('[clean] no death', s.died === null, s.died || '');
  check('[clean] ROUTE_SUM replays the pid-217 qwords and mlen 0x1c8',
    !!s.route && /mlen=0x1c8/.test(s.route) && /r110=0xffffffffd3643db7/.test(s.route) && /r138=0xffffffffd53dd910/.test(s.route) &&
    /r148=0x226fbb1ca2308628/.test(s.route) && /r170=0xffffffffd67bc310/.test(s.route), s.route || 'none');
  check('[clean] KQ_SUM sees the kqueue fd', !!s.kq && /kqfd=5/.test(s.kq), s.kq || 'none');
  check('[clean] KQ2_SUM: kevent drain 0, F_GETFL 2, F_GETFD 0 on our own fd',
    !!s.kq2 && /kev_ret=0\b/.test(s.kq2) && /getfl=2\b/.test(s.kq2) && /getfd=0\b/.test(s.kq2), s.kq2 || 'none');
  check('[clean] IPMI_SUM: dispatched ret 0x0, status 8002004e, touched',
    !!s.sum && /ret=0x0\b/.test(s.sum) && /buf0_10=8002004e,/.test(s.sum) && /touched=1/.test(s.sum), s.sum || 'none');
  check('[clean] KQX_SUM: EINVAL 22', !!s.kqx && /ret=22\b/.test(s.kqx), s.kqx || 'none');
  check('[clean] exactly one 622 call', s.kernel.calls622 === 1, 'calls=' + s.kernel.calls622);
  check('[clean] ends after round 5 (6 plans)', s.rounds.length === 6, 'plans=' + s.rounds.length);
  const order = ['ROUTE_SUM', 'KQ_SUM', 'KQ2_SUM', 'IPMI_CALL', 'IPMI_SUM', 'KQX_SUM']
    .map(t => s.beacons.findIndex(b => b.indexOf(t + ' ') === 0));
  check('[clean] summaries ship in order: route before kq before the 622 call',
    order.every(i => i >= 0) && order.every((v, i) => i === 0 || v > order[i - 1]), order.join(','));
  const r3 = s.rounds[3];
  check('[clean] the 622 round carries exactly one call (nothing after it to lose)',
    r3 && r3.plan.length === 1 && Number(r3.plan[0].rax) === 622, r3 ? r3.plan.map(c => Number(c.rax)).join(',') : 'none');
}

/* retry: the socket lands on fd 6 */
{
  const s = runScenario('retry');
  check('[retry] no death', s.died === null, s.died || '');
  check('[retry] the retry round targets the real fd 6 on the four fd-carrying calls',
    s.rounds[1] && s.rounds[1].plan.length === 5 &&
    [0, 1, 3, 4].every(i => Number(s.rounds[1].plan[i].args[0]) === 6) &&
    Number(s.rounds[1].plan[2].rax) === 240,
    s.rounds[1] ? s.rounds[1].plan.map(c => Number(c.rax).toString(16) + '/a0=' + Number(c.args[0])).join(',') : 'none');
  check('[retry] ROUTE_SUM still lands (from the retry round)', !!s.route && /r110=0xffffffffd3643db7/.test(s.route), s.route || 'none');
  check('[retry] KQ_SUM notes the retry fd', !!s.kq && /retry_fd=6/.test(s.kq), s.kq || 'none');
  check('[retry] full pipeline still completes through KQX_SUM', !!s.kqx && /ret=22/.test(s.kqx), s.kqx || 'none');
  check('[retry] ends after round 6 (7 plans)', s.rounds.length === 7, 'plans=' + s.rounds.length);
}

/* refused: the lead-closing shape */
{
  const s = runScenario('refused');
  check('[refused] no death', s.died === null, s.died || '');
  check('[refused] IPMI_SUM reports the raw -1 with the buffer untouched',
    !!s.sum && /ret=0xffffffffffffffff\b/.test(s.sum) && /touched=0/.test(s.sum), s.sum || 'none');
  check('[refused] kqueueex still runs after the refusal', !!s.kqx && /ret=22/.test(s.kqx), s.kqx || 'none');
}

/* ipmi_kill: the 622 call kills -- everything before it is already on the wire */
{
  const s = runScenario('ipmi_kill');
  check('[ipmi_kill] the death is reported as PROCESS-KILLED-BY-IPMI', /PROCESS-KILLED-BY-IPMI/.test(s.died || ''), s.died || '');
  check('[ipmi_kill] ROUTE_SUM, KQ_SUM, KQ2_SUM and IPMI_CALL all shipped BEFORE the kill',
    !!s.route && !!s.kq && !!s.kq2 && !!s.call, [s.route, s.kq, s.kq2, s.call].map(x => x ? 'y' : 'n').join(','));
  check('[ipmi_kill] no IPMI_SUM or KQX_SUM is fabricated after the death', !s.sum && !s.kqx, s.sum || s.kqx || '(none)');
  check('[ipmi_kill] the kill round never completed', s.rounds.length === 4 && s.rounds[3].completed === false, 'plans=' + s.rounds.length);
}

/* kqx_kill: kqueueex kills -- it is the last call of the last risky round */
{
  const s = runScenario('kqx_kill');
  check('[kqx_kill] the death is reported as PROCESS-KILLED-BY-KQUEUEEX', /PROCESS-KILLED-BY-KQUEUEEX/.test(s.died || ''), s.died || '');
  check('[kqx_kill] all four summaries shipped before the bonus call',
    !!s.route && !!s.kq && !!s.kq2 && !!s.sum, [s.route, s.kq, s.kq2, s.sum].map(x => x ? 'y' : 'n').join(','));
  check('[kqx_kill] no KQX_SUM is fabricated', !s.kqx, s.kqx || '(none)');
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
