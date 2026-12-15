// p906 -- is ident a user address for kevent filter -15? (bench hex0x42424242, 2026-12-14)
//
// WHY: p904 (20 runs) and p905 (3 runs) together show that a kevent naming filter -15 with
// ident 0 faults with EFAULT from an arena address that copies in fine when the kevent is
// all zero. The handler runs and fails a user-memory access. Section 16.19 describes the
// Sony filter -12 as "watch a user memory value", where ident is the watched address. If
// -15 is that family, ident 0 asks it to touch address 0.
//
// ONE RUN, THREE KEVENTS on one kq, identical except for ident:
//   r1  ident = 0            -> the p904 case, must be EFAULT again (control)
//   r2  ident = mmap page    -> a valid, mapped, writable user address
//   r3  ident = arena buffer -> a valid user address inside the FontFace backing
// flags EV_ADD|EV_ONESHOT, fflags 0, udata 0 throughout; errno read after each.
//
// READING:
//   ident 0 -> EFAULT and ident page -> not EFAULT   ident is a user address; filter -15
//                                                     ATTACHES from WebContent on 14.10
//   all three EFAULT                                 the fault is not ident; something else
//   ident page -> EINVAL                             the filter rejects a real address: it
//                                                     exists but is not this simple
//   process dies                                     recorded by the beacon emitted before it
// Re-assignable globals only.
function fi_run() {
  const T = native_context.targets;
  const r = globalThis.POC_ROUND || 0;
  if (r === 0) globalThis.POC_ROUNDS = 6;

  if (!globalThis.FI) {
    globalThis.FI = { KQUEUE: 0x16a, KEVENT: 0x16b, MMAP: 477, EV_ADD: 1, EV_ONESHOT: 0x10, kq: 0, page: 0, res: [] };
    const K = globalThis.FI;
    K.ev = malloc(0x40);
    for (let i = 0; i < 0x40; i += 4) write32(K.ev + i, 0);
    // the kevent: ident at +0 (filled per round), filter -15 at +8, flags at +10
    write16(K.ev + 8, 0xfff1);
    write16(K.ev + 10, K.EV_ADD | K.EV_ONESHOT);
  }
  const K = globalThis.FI;
  const P = globalThis.POC_PREV || [];
  const s64 = v => (v === undefined || v === null) ? 0 : Number(BigInt.asIntN(64, typeof v === 'bigint' ? v : BigInt(v)));
  const getpid = () => [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }];
  const call = (address, args) => ({ address: address, args: args });
  const sc = (id, args) => ({ rax: id, address: T.syscall_wrapper, args: args });
  const errnoAt = (ptr) => {
    if (typeof ptr !== 'bigint' || ptr === 0n) return 'no_pointer';
    try {
      const b = read_memory(Number(ptr), 4, 'ERRNO_FI');
      return String((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0);
    } catch (e) { return 'read_failed'; }
  };

  let plan;
  if (r === 0) {
    plan = [sc(K.KQUEUE, []), sc(K.MMAP, [0, 0x4000, 3, 0x1002, 0xffffffff, 0])];
  } else if (r === 1) {
    K.kq = s64(P[1]);
    K.page = s64(P[2]);
    const kqOk = K.kq > 0 && K.kq < 64;
    const pageOk = Number.isSafeInteger(K.page) && K.page > 0x10000;
    beacon('FI_SETUP', 'kqfd=' + K.kq + '|mmap=0x' + (K.page >>> 0).toString(16) + '|ev=0x' + K.ev.toString(16) + '|done=1');
    flush_beacons();
    if (!kqOk) {
      beacon('FI_SUM', 'kqfd=' + K.kq + '|verdict=kqueue_refused|done=1');
      flush_beacons();
      K.done = true;
      plan = getpid();
    } else {
      K.pageOk = pageOk;
      write64(K.ev, 0);                                  // ident = 0: the p904 case, the control
      beacon('FI_CALL', 'op=ident0|kq=' + K.kq + '|ident=0x0');
      flush_beacons();
      plan = [sc(K.KEVENT, [K.kq, K.ev, 1, 0, 0, 0]), call(T.errno_fn, [])];
    }
  } else if (r === 2) {
    if (K.done) { plan = getpid(); }
    else {
    K.res.push({ tag: 'ident0', ret: s64(P[1]), errno: errnoAt(P[2]) });
    beacon('FI_R1', 'ident0=' + K.res[0].ret + '|errno=' + K.res[0].errno + '|done=1');
    flush_beacons();
    if (!K.pageOk) {                                     // no page: fall back to the arena buffer
      write64(K.ev, K.ev + 0x20);
      beacon('FI_CALL', 'op=ident_arena|kq=' + K.kq + '|ident=ev+0x20');
      K.ident2 = 'arena';
    } else {
      write64(K.ev, K.page);
      beacon('FI_CALL', 'op=ident_page|kq=' + K.kq + '|ident=0x' + K.page.toString(16));
      K.ident2 = 'page';
    }
    flush_beacons();
    plan = [sc(K.KEVENT, [K.kq, K.ev, 1, 0, 0, 0]), call(T.errno_fn, [])];
    }
  } else if (r === 3) {
    if (K.done) { plan = getpid(); }
    else {
    K.res.push({ tag: 'ident_' + K.ident2, ret: s64(P[1]), errno: errnoAt(P[2]) });
    beacon('FI_R2', 'ident_' + K.ident2 + '=' + K.res[1].ret + '|errno=' + K.res[1].errno + '|done=1');
    flush_beacons();
    write64(K.ev, K.ev + 0x20);                          // a second valid address, in the arena
    beacon('FI_CALL', 'op=ident_arena|kq=' + K.kq + '|ident=ev+0x20');
    flush_beacons();
    plan = [sc(K.KEVENT, [K.kq, K.ev, 1, 0, 0, 0]), call(T.errno_fn, [])];
    }
  } else {
    if (K.done) { plan = getpid(); }
    else {
    K.res.push({ tag: 'ident_arena', ret: s64(P[1]), errno: errnoAt(P[2]) });
    // errno is only meaningful after a -1: a successful call does not clear the slot, so a 0
    // return with a stale errno from the previous call must not be read as a fault.
    const code = x => (x.ret === -1) ? x.errno : '0';
    const e0 = code(K.res[0]), e1 = code(K.res[1]), e2 = code(K.res[2]);
    const ctlOk = (e0 === '14');                         // ident 0 must reproduce p904
    let verdict;
    if (!ctlOk) verdict = 'VOID_ident0_not_EFAULT';
    else if (e1 === '14' && e2 === '14') verdict = 'FAULT_NOT_IDENT';
    else if (e1 !== '14' && e2 !== '14') verdict = 'IDENT_IS_USER_ADDRESS';
    else verdict = 'PARTIAL_one_address_works';          // exactly one of the two addresses is accepted
    beacon('FI_SUM', 'kqfd=' + K.kq +
      '|ident0=' + K.res[0].ret + '|errno0=' + e0 +
      '|ident_' + K.ident2 + '=' + K.res[1].ret + '|errno1=' + e1 +
      '|ident_arena=' + K.res[2].ret + '|errno2=' + e2 +
      '|raw_errno1=' + K.res[1].errno + '|raw_errno2=' + K.res[2].errno +
      '|ctl_ok=' + (ctlOk ? 1 : 0) + '|verdict=' + verdict + '|alive=1|done=1');
    flush_beacons();
    plan = getpid();
    }
  }

  globalThis.POC_TAGS = ['call0', 'call1'];
  return plan;
}

function fi_done() {
  return (globalThis.POC_ROUND || 0) >= 4;
}

var poc_run = fi_run;
var poc_done = fi_done;
