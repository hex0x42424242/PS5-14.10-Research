// p910 -- why did socketpair return -1 from WebContent on 14.10? (bench hex0x42424242, 2026-12-15)
//
// WHY: p909 (8 runs, VERDICT 197-204) had socketpair(AF_UNIX, SOCK_STREAM, 0, sv) return -1
// every time, so the AIO delete-of-pending measurement never started. The same call returned
// fds 5/8 from WebContent on 2026-12-10 (SESSION_2026-12-01.md section 16.9, in prose). The
// syscall number is right (135 = socketpair in the sysent; present on 14.10). p909 did not
// read errno on that call. This probe reads it, with a control that is known to work:
//
//   r0  socketpair(AF_UNIX, SOCK_STREAM, 0, sv) ; __error()      -> the errno
//   r1  socket(AF_INET, SOCK_DGRAM, 0) ; __error()               -> control: a plain socket
//   r2  socketpair(AF_UNIX, SOCK_DGRAM, 0, sv2) ; __error()      -> SOCK_DGRAM variant
//   r3  close(any fd the control returned) ; SS_SUM
// errno is read only after a -1 return. Read-only: two socketpair attempts, one socket, closes.
//
// READING (FreeBSD x86-64 errno numbers):
//   socketpair -1 errno 24 (EMFILE) or 23 (ENFILE), control socket also -1  -> out of descriptors
//   socketpair -1 errno 14 (EFAULT)                                        -> the sv pointer was not writable for the kernel
//   socketpair -1 errno 43/41/22, control socket ok                        -> socketpair itself is refused
//   socketpair 0                                                            -> p909's -1 was transient; re-run p909
var SS = { SOCKETPAIR: 0x87, SOCKET: 0x61, CLOSE: 6, AF_UNIX: 1, AF_INET: 2, SOCK_STREAM: 1, SOCK_DGRAM: 2, ctlfd: -1 };

function ss_run() {
  const T = native_context.targets;
  const r = globalThis.POC_ROUND || 0;
  if (r === 0) globalThis.POC_ROUNDS = 4;
  const P = globalThis.POC_PREV || [];
  const s64 = v => (v === undefined || v === null) ? 0 : Number(BigInt.asIntN(64, typeof v === 'bigint' ? v : BigInt(v)));
  const getpid = () => [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }];
  const sc = (id, args) => ({ rax: id, address: T.syscall_wrapper, args: args });
  const errfn = () => ({ address: T.errno_fn, args: [] });
  const base = native_context.stage.backing;
  const u32 = a => stage_view.getUint32(a - base, true);
  const errnoAt = (ptr) => {
    if (typeof ptr !== 'bigint' || ptr === 0n) return 'no_pointer';
    try { const b = read_memory(Number(ptr), 4, 'ERRNO_SS'); return String((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0); }
    catch (e) { return 'read_failed'; }
  };
  if (!globalThis.SS) {
    globalThis.SS = SS;
    SS.sv = malloc(8); SS.sv2 = malloc(8);
  }
  const S = globalThis.SS;
  const code = (ret, ptr) => (ret === -1 ? 'errno=' + errnoAt(ptr) : 'errno=na');
  let plan;
  if (r === 0) {
    plan = [sc(S.SOCKETPAIR, [S.AF_UNIX, S.SOCK_STREAM, 0, S.sv]), errfn()];
  } else if (r === 1) {
    const sp = s64(P[1]);
    S.sp1 = { ret: sp, errno: sp === -1 ? errnoAt(P[2]) : null };
    beacon('SS_SP1', 'socketpair_stream=' + sp + '|' + code(sp, P[2]) + '|sv0=' + u32(S.sv) + '|sv1=' + u32(S.sv + 4) + '|done=1'); flush_beacons();
    plan = [sc(S.SOCKET, [S.AF_INET, S.SOCK_DGRAM, 0]), errfn()];
  } else if (r === 2) {
    const so = s64(P[1]);
    S.ctlfd = so;
    S.sock = { ret: so, errno: so === -1 ? errnoAt(P[2]) : null };
    beacon('SS_CTL', 'socket_dgram=' + so + '|' + code(so, P[2]) + '|done=1'); flush_beacons();
    plan = [sc(S.SOCKETPAIR, [S.AF_UNIX, S.SOCK_DGRAM, 0, S.sv2]), errfn()];
  } else {
    const sp2 = s64(P[1]);
    S.sp2 = { ret: sp2, errno: sp2 === -1 ? errnoAt(P[2]) : null };
    const e = S.sp1.errno;
    let verdict;
    if (S.sp1.ret !== -1) verdict = 'SOCKETPAIR_WORKS_rerun_p909';
    else if (S.sock.ret === -1) verdict = 'NO_DESCRIPTORS_ctl_also_-1_sperrno_' + e;
    else if (e === '14') verdict = 'EFAULT_sv_not_writable';
    else if (e === '24' || e === '23') verdict = 'OUT_OF_FDS_sperrno_' + e;
    else verdict = 'SOCKETPAIR_REFUSED_sperrno_' + e;
    beacon('SS_SP2', 'socketpair_dgram=' + sp2 + '|' + code(sp2, P[2]) + '|sv0=' + u32(S.sv2) + '|sv1=' + u32(S.sv2 + 4) + '|done=1');
    beacon('SS_SUM', 'sp_stream=' + S.sp1.ret + '|sp_errno=' + e + '|ctl_socket=' + S.sock.ret + '|ctl_errno=' + S.sock.errno +
      '|sp_dgram=' + sp2 + '|sp_dgram_errno=' + S.sp2.errno + '|verdict=' + verdict + '|done=1');
    flush_beacons();
    plan = [];
    if (S.ctlfd > 0 && S.ctlfd < 64) plan.push(sc(S.CLOSE, [S.ctlfd]));
    if (sp2 === 0) { plan.push(sc(S.CLOSE, [u32(S.sv2)])); plan.push(sc(S.CLOSE, [u32(S.sv2 + 4)])); }
    plan.push(getpid()[0]);
  }
  globalThis.POC_TAGS = ['c0', 'c1'];
  return plan;
}

function ss_done() {
  return (globalThis.POC_ROUND || 0) >= 3;
}

var poc_run = ss_run;
var poc_done = ss_done;
