// p905 -- does the kernel copyin from an mmap'd page where it fails on the arena? (bench hex0x42424242, 2026-12-14)
//
// WHY: p904 (9 runs, pids 95-102/106) measured kevent's changelist copyin failing with EFAULT
// from the chain's arena, with write(-1, arena) answering EBADF, so the arena itself is what
// the kernel cannot read. The arena is the backing of a FontFace. If a plain anonymous mmap
// page is readable by copyin, the limit belongs to the arena and not to the process, and
// every struct-taking syscall reopens for this chain through an mmap'd buffer. mmap(477)
// already runs from WebContent (SESSION_2026-12-01 section 16.10: "anon mmap baseline ok").
//
// WHAT THIS CALLS:
//   r0  kqueue(); mmap(0, 0x4000, 3, 0x1002, 0xffffffff, 0)     the form 30+ Lua probes ran
//   r1  kevent(kq, mmap_page, 1, 0, 0, 0); __error()            one all-zero kevent
//   r2  kevent(kq, arena, 1, 0, 0, 0); __error()                CONTROL: same kq, same boot,
//                                                                arena buffer -> must be EFAULT again
// The mmap page is zero-filled by the kernel and the harness has no write outside the stage,
// so the changelist is {ident 0, filter 0, flags 0, fflags 0}. Filter 0 is not a real filter;
// that is fine, the only variable between the two readings is WHERE the buffer lives.
//
// READING THE RESULT (errno read through __error(), as in p903):
//   mmap page -> not EFAULT, arena -> EFAULT     the arena is the limit; mmap buffers work
//   both EFAULT                                the process cannot copyin at all: deeper limit
//   mmap -> -1                                  mmap refused: no reading, reported
//   either -> 0 or EINVAL                       the copyin succeeded and the handler judged
//                                                the (empty) kevent; record which
// Re-assignable globals only.
function cm_run() {
  const T = native_context.targets;
  const r = globalThis.POC_ROUND || 0;
  if (r === 0) globalThis.POC_ROUNDS = 4;

  if (!globalThis.CM) {
    globalThis.CM = { KQUEUE: 0x16a, KEVENT: 0x16b, MMAP: 477, kq: 0, page: 0, e_mmap: 'na', e_arena: 'na' };
    const K = globalThis.CM;
    K.arena = malloc(0x40);                    // the control buffer: in the stage arena, zeroed
  }
  const K = globalThis.CM;
  const P = globalThis.POC_PREV || [];
  const s64 = v => (v === undefined || v === null) ? 0 : Number(BigInt.asIntN(64, typeof v === 'bigint' ? v : BigInt(v)));
  const getpid = () => [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }];
  const call = (address, args) => ({ address: address, args: args });
  const sc = (id, args) => ({ rax: id, address: T.syscall_wrapper, args: args });
  const errnoAt = (ptr) => {
    if (typeof ptr !== 'bigint' || ptr === 0n) return 'no_pointer';
    try {
      const b = read_memory(Number(ptr), 4, 'ERRNO_CM');
      return String((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0);
    } catch (e) { return 'read_failed'; }
  };

  let plan;
  if (r === 0) {
    plan = [sc(K.KQUEUE, []), sc(K.MMAP, [0, 0x4000, 3, 0x1002, 0xffffffff, 0])];
  } else if (r === 1) {
    K.kq = s64(P[1]);
    K.page = s64(P[2]);
    beacon('CM_SETUP', 'kqfd=' + K.kq + '|mmap=0x' + (K.page >>> 0).toString(16) + '|arena=0x' + K.arena.toString(16) + '|done=1');
    flush_beacons();
    const kqOk = K.kq > 0 && K.kq < 64;
    const pageOk = K.page !== 0 && K.page !== -1 && Number.isSafeInteger(K.page) && K.page > 0x10000;
    if (!kqOk || !pageOk) {
      beacon('CM_SUM', 'kqfd=' + K.kq + '|mmap=0x' + (K.page >>> 0).toString(16) + '|verdict=' + (!kqOk ? 'kqueue_refused' : 'mmap_refused') + '|done=1');
      flush_beacons();
      K.done = true;
      plan = getpid();
    } else {
      beacon('CM_CALL', 'op=kevent_mmap|kq=' + K.kq + '|ptr=page|n=1');
      flush_beacons();
      plan = [sc(K.KEVENT, [K.kq, K.page, 1, 0, 0, 0]), call(T.errno_fn, [])];
    }
  } else if (r === 2) {
    if (K.done) { plan = getpid(); }
    else {
    K.r_mmap = s64(P[1]);
    K.e_mmap = errnoAt(P[2]);
    beacon('CM_R1', 'kevent_mmap=' + K.r_mmap + '|errno=' + K.e_mmap + '|done=1');
    flush_beacons();
    beacon('CM_CALL', 'op=kevent_arena_ctl|kq=' + K.kq + '|ptr=arena|n=1');
    flush_beacons();
    plan = [sc(K.KEVENT, [K.kq, K.arena, 1, 0, 0, 0]), call(T.errno_fn, [])];
    }
  } else {
    if (K.done) { plan = getpid(); }
    else {
    K.r_arena = s64(P[1]);
    K.e_arena = errnoAt(P[2]);
    let verdict;
    if (K.e_arena !== '14') verdict = 'VOID_arena_control_not_EFAULT';
    else if (K.e_mmap === '14') verdict = 'PROCESS_NO_COPYIN';
    else verdict = 'MMAP_COPYIN_OK';
    beacon('CM_SUM', 'kqfd=' + K.kq + '|mmap=0x' + (K.page >>> 0).toString(16) +
      '|kevent_mmap=' + K.r_mmap + '|errno_mmap=' + K.e_mmap +
      '|kevent_arena=' + K.r_arena + '|errno_arena=' + K.e_arena +
      '|verdict=' + verdict + '|alive=1|done=1');
    flush_beacons();
    plan = getpid();
    }
  }

  globalThis.POC_TAGS = ['call0', 'call1'];
  return plan;
}

function cm_done() {
  return (globalThis.POC_ROUND || 0) >= 3;
}

var poc_run = cm_run;
var poc_done = cm_done;
