// p913 -- is kevent filter -15 a timer whose timespec address is `data`? (bench hex0x42424242, 2026-12-16)
//
// !!! DO NOT RUN AS WRITTEN !!! (2026-12-16)
// Round 5 issues a receive-only kevent: kevent(kq, 0, 0, ev, 1, &zero_timespec). findings/DEAD_ENDS.md:73
// records exactly this call (probe 1473b, 2026-11-09): it NEVER RETURNS on 14.10, it blocked the
// loader thread, and the console had to be powered off at the wall. The dry-run cannot see this
// (its model returns from the poll), which is why the probe reached commit. It was never served
// to the console. To reuse it, the poll has to become a shape that is known to return: p901's
// setsockopt(SO_RCVTIMEO {1s,0}) on the kqueue before the poll, or the poll dropped and the
// verdict settled on the attach return alone. Fix that, re-run the dry-run, then serve.
//
// WHY: sections 2c to 2e measured EFAULT for filter -15 whatever the ident and whatever the
// buffer, and closed the filter with "nothing in the corpus says what it dereferences".
// Section 2l read the 13.60 image: slot -15 is populated, its attach does
//   copyin(kn+0x58, &ts, 0x10)        kn+0x58 is kev->data (0x312a1c: mov rax,[r12+0x10]; mov [rbx+0x58],rax)
//   EV_ONESHOT is rejected (22)       test byte [kn+0x3a],0x10
//   tv_sec <= 99, tv_nsec floored, then callout_reset(now + ts)
// ident is never read. Every earlier probe sent data = 0 and EV_ONESHOT set, so the copy was
// from address 0 every time. This probe sends what that body accepts.
//
// THE OBSTACLE, AND HOW IT IS HANDLED: the harness writes the stage only (write32/64). The
// kevent AND the timespec both have to live on the mmap page, so the chain paints them with
// store_rax ({rax: VALUE, address: store_rax, args: [addr]} = pop rax; V; pop rdi; addr;
// mov [rdi],rax; ret), the same item p907/p912 used. The page is read back before anything is
// built on it.
//
// Harness contract (boot.bench-ext.js): every plan runs behind one getpid, so POC_PREV[0] is
// the pid and POC_PREV[1..] are this plan's results in order, available in the NEXT round.
//
//   r0  kqueue(); mmap(0, 0x4000, 3, 0x1002, -1, 0)              -> r1 reads kq, page
//   r1  PAINT page: +0x00 ident 0 (already zero); +0x08 q1 = EV_ADD|filter -15;
//       +0x10 data = page+0x40; +0x40 ts.tv_sec = 1; +0x48 ts.tv_nsec = 0 (already zero)
//                                                                 -> r2 reads the page back
//   r2  kevent(kq, page, 1, 0, 0, 0); __error()        the ATTACH -> r3 reads ret, errno
//   r3  REPAINT the control: +0x08 q1 = EV_ADD|EV_ONESHOT|filter -15; +0x10 data = 0
//                                                                 -> r4 reads the page back
//   r4  kevent(kq, page, 1, 0, 0, 0)   the CONTROL, p904's exact shape -> r5 reads ret, errno
//   r5  store a sentinel into page+0x88 (the eventlist filter field), then
//       kevent(kq, 0, 0, page+0x80, 1, page+0x60): a poll with a ZERO timespec -> r6 reads it
//   r6  summary
//
// READING (the control must be EFAULT or the probe is VOID):
//   attach 0, poll 1, event filter -15     FILTER15_TIMER_FIRED    14.10's -15 is the 13.60 timer
//   attach 0, poll 0                       FILTER15_ATTACHED_NO_EVENT
//   attach -1 errno 14                     FAULT_NOT_DATA          14.10's -15 reads something else
//   attach -1 errno 22                     ATTACH_22               the attach rejects the shape
// errno is read only after a -1 (a success does not clear the slot). Re-assignable globals.
function ft_run() {
  const T = native_context.targets;
  const r = globalThis.POC_ROUND || 0;
  if (r === 0) globalThis.POC_ROUNDS = 7;

  if (!globalThis.FT) {
    globalThis.FT = { KQUEUE: 0x16a, KEVENT: 0x16b, MMAP: 477, EV_ADD: 1, EV_ONESHOT: 0x10, kq: 0, page: 0, done: false };
    const K = globalThis.FT;
    K.Q1_ADD = (BigInt(K.EV_ADD) << 16n) | 0xfff1n;                  // 0x0001fff1: filter -15, EV_ADD only
    K.Q1_OLD = (BigInt(K.EV_ADD | K.EV_ONESHOT) << 16n) | 0xfff1n;   // 0x0011fff1: the p904 shape
    K.SENT = 0xdeadbeefdeadbeefn;                                    // eventlist sentinel
  }
  const K = globalThis.FT;
  const P = globalThis.POC_PREV || [];
  const s64 = v => (v === undefined || v === null) ? 0 : Number(BigInt.asIntN(64, typeof v === 'bigint' ? v : BigInt(v)));
  const getpid = () => [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }];
  const call = (address, args) => ({ address: address, args: args });
  const sc = (id, args) => ({ rax: id, address: T.syscall_wrapper, args: args });
  const store = (val, addr) => ({ rax: val, address: T.store_rax, args: [addr] });
  const errnoAt = (ptr) => {
    if (typeof ptr !== 'bigint' || ptr === 0n) return 'no_pointer';
    try {
      const b = read_memory(Number(ptr), 4, 'ERRNO_FT');
      return String((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0);
    } catch (e) { return 'read_failed'; }
  };
  const pageQ = (off) => {
    const b = read_memory(Number(K.page) + off, 8, 'FT_PAGE');
    let q = 0n;
    for (let i = 7; i >= 0; i--) q = (q << 8n) | BigInt(b[i]);
    return q;
  };
  const code = (ret, e) => (ret === -1) ? e : '0';
  const finish = (verdict) => {
    beacon('FT_SUM', 'kqfd=' + K.kq + '|mmap=0x' + (K.page >>> 0).toString(16) +
      '|attach=' + K.r_add + '|errno_attach=' + code(K.r_add, K.e_add) +
      '|control=' + K.r_ctl + '|errno_control=' + code(K.r_ctl, K.e_ctl) +
      '|poll=' + K.r_poll + '|ev_filter=' + K.ev_filter +
      '|ctl_ok=' + (K.ctlOk ? 1 : 0) + '|verdict=' + verdict + '|done=1');
    flush_beacons();
    K.done = true;
  };

  let plan;
  if (r === 0) {
    plan = [sc(K.KQUEUE, []), sc(K.MMAP, [0, 0x4000, 3, 0x1002, 0xffffffff, 0])];
  } else if (r === 1) {
    K.kq = s64(P[1]);
    K.page = s64(P[2]);
    const kqOk = K.kq > 0 && K.kq < 64;
    const pageOk = Number.isSafeInteger(K.page) && K.page > 0x10000;
    K.r_add = 'na'; K.e_add = 'na'; K.r_ctl = 'na'; K.e_ctl = 'na'; K.r_poll = 'na'; K.ev_filter = 'na';
    beacon('FT_SETUP', 'kqfd=' + K.kq + '|mmap=0x' + (K.page >>> 0).toString(16) + '|done=1');
    flush_beacons();
    if (!kqOk || !pageOk) {
      K.ctlOk = false;
      finish(!kqOk ? 'kqueue_refused' : 'mmap_refused');
      plan = getpid();
    } else {
      plan = [
        store(K.Q1_ADD, K.page + 8),                   // kevent: filter -15, EV_ADD
        store(BigInt(K.page) + 0x40n, K.page + 0x10),  // kevent: data = &ts   <- the field under test
        store(1n, K.page + 0x40),                      // ts.tv_sec = 1
        getpid()[0],
      ];
      beacon('FT_CALL', 'op=paint|q1=0x' + K.Q1_ADD.toString(16) + '|data=page+0x40|tv_sec=1');
      flush_beacons();
    }
  } else if (r === 2) {
    if (K.done) { plan = getpid(); }
    else {
      const q0 = pageQ(0), q1 = pageQ(8), q2 = pageQ(0x10), q3 = pageQ(0x18), ts = pageQ(0x40), tn = pageQ(0x48);
      K.paintOk = (q0 === 0n && q1 === K.Q1_ADD && q2 === BigInt(K.page) + 0x40n && q3 === 0n && ts === 1n && tn === 0n);
      beacon('FT_WRITE', 'readback=' + (K.paintOk ? 'ok' : 'mismatch') +
        '|q1=0x' + q1.toString(16) + '|q2=0x' + q2.toString(16) + '|ts=' + ts + '|tn=' + tn + '|done=1');
      flush_beacons();
      if (!K.paintOk) {
        K.ctlOk = false;
        finish('WRITE_OUTSIDE_STAGE_FAILED');
        plan = getpid();
      } else {
        beacon('FT_CALL', 'op=attach|kq=' + K.kq + '|ptr=page|n=1');
        flush_beacons();
        plan = [sc(K.KEVENT, [K.kq, K.page, 1, 0, 0, 0]), call(T.errno_fn, [])];
      }
    }
  } else if (r === 3) {
    if (K.done) { plan = getpid(); }
    else {
      K.r_add = s64(P[1]);
      K.e_add = errnoAt(P[2]);
      beacon('FT_R1', 'attach=' + K.r_add + '|errno=' + code(K.r_add, K.e_add) + '|done=1');
      flush_beacons();
      plan = [store(K.Q1_OLD, K.page + 8), store(0n, K.page + 0x10), getpid()[0]];
      beacon('FT_CALL', 'op=repaint_control|q1=0x' + K.Q1_OLD.toString(16) + '|data=0');
      flush_beacons();
    }
  } else if (r === 4) {
    if (K.done) { plan = getpid(); }
    else {
      const ctlPaint = (pageQ(0) === 0n && pageQ(8) === K.Q1_OLD && pageQ(0x10) === 0n && pageQ(0x18) === 0n);
      beacon('FT_WRITE', 'which=control|readback=' + (ctlPaint ? 'ok' : 'mismatch') + '|done=1');
      flush_beacons();
      if (!ctlPaint) {
        K.ctlOk = false;
        finish('CONTROL_REPAINT_FAILED');
        plan = getpid();
      } else {
        beacon('FT_CALL', 'op=control_old_shape|kq=' + K.kq + '|ptr=page|n=1');
        flush_beacons();
        plan = [sc(K.KEVENT, [K.kq, K.page, 1, 0, 0, 0]), call(T.errno_fn, [])];
      }
    }
  } else if (r === 5) {
    if (K.done) { plan = getpid(); }
    else {
      K.r_ctl = s64(P[1]);
      K.e_ctl = errnoAt(P[2]);
      K.ctlOk = (K.r_ctl === -1 && K.e_ctl === '14');
      beacon('FT_R2', 'control=' + K.r_ctl + '|errno=' + code(K.r_ctl, K.e_ctl) + '|ctl_ok=' + (K.ctlOk ? 1 : 0) + '|done=1');
      flush_beacons();
      // the poll: eventlist at page+0x80, timeout = page+0x60 (a zero timespec: never blocks)
      plan = [
        store(K.SENT, K.page + 0x88),                  // sentinel in the event's filter/flags qword
        sc(K.KEVENT, [K.kq, 0, 0, K.page + 0x80, 1, K.page + 0x60]),
      ];
      beacon('FT_CALL', 'op=poll|kq=' + K.kq + '|ev=page+0x80|n=1|timeout=page+0x60');
      flush_beacons();
    }
  } else if (r === 6) {
    if (K.done) { plan = getpid(); }
    else {
      K.r_poll = s64(P[2]);
      const evq = pageQ(0x88);
      K.ev_filter = (evq === K.SENT) ? 'none' : ('0x' + BigInt.asUintN(16, evq & 0xffffn).toString(16));
      let verdict;
      if (!K.ctlOk) verdict = 'VOID_control_not_EFAULT';
      else if (K.r_add === 0 && K.r_poll === 1 && K.ev_filter === '0xfff1') verdict = 'FILTER15_TIMER_FIRED';
      else if (K.r_add === 0) verdict = 'FILTER15_ATTACHED_NO_EVENT';
      else if (K.r_add === -1 && K.e_add === '14') verdict = 'FAULT_NOT_DATA';
      else if (K.r_add === -1) verdict = 'ATTACH_' + K.e_add;
      else verdict = 'ATTACH_RET_' + K.r_add;
      finish(verdict);
      plan = getpid();
    }
  } else {
    plan = getpid();
  }

  globalThis.POC_TAGS = ['call0', 'call1', 'call2'];
  return plan;
}

function ft_done() {
  return (globalThis.POC_ROUND || 0) >= 6;
}

var poc_run = ft_run;
var poc_done = ft_done;
