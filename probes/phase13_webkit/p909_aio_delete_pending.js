// p909 -- what does aio_multi_delete do to a PENDING request on 14.10? (bench hex0x42424242, 2026-12-15)
//
// WHY: the one kernel path left open for this firmware is the AIO entry-refcount race
// (findings/state/STATE.md:6525): aio_multi_delete (662) holds the aio-info mutex while the
// I/O completion worker holds only lockmgr(entry+0x20), on the same 0x58 entry. On 14.00 the
// delete refuses a pending request with EBUSY (STATE.md:6550), which leaves only a microsecond
// window. On 14.10 the Dec 10 bench ran submit/poll/delete on a request that stayed PENDING
// and the delete returned 0, but that run's bytes are gone (no log survives; the session note
// has it in prose). The decompile says the delete releases the id-table entry FIRST
// (0x3afc67, nonzero -> 0x80020001) and only then checks for a linked waiter (0x3afddc ->
// 0x80020010) before wake and free. Which of those the 14.10 kernel does to a pending request
// decides whether the race has a window here at all.
//
// WHAT THIS CALLS (read/state only; the shape the Dec 10 bench and the upstream 497a ran):
//   r0  socketpair(AF_UNIX, SOCK_STREAM) -> fd0/fd1
//   r1  aio_submit_cmd(READ, reqs{1, fd0}, 1, 3, ids) -> id      (a blocking read nobody feeds)
//   r2  aio_multi_poll(ids, 1, errs)                          -> is it PENDING?
//   r3  aio_multi_delete(ids, 1, errs) ; __error()            -> ret, status, errno
//   r4  aio_multi_poll(ids, 1, errs) ; __error()              -> what the id resolves to now
//   r5  close(fd0); close(fd1); AIO_SUM
// Every syscall is followed by __error() so the errno is on the wire; a status is read from
// the errs buffer on the device. errno is read only after a -1 return (a success leaves the
// slot stale). Re-assignable globals only.
//
// READING:
//   r2 errs = 0x80020003 (DIED) or 1 (COMPLETED right away) -> the request never stayed
//        pending; there is no waiter to race, and the delete is a plain free.
//   r2 errs = 2 (PENDING) and r3 errs = 0, errno 0          -> the delete of a PENDING
//        request succeeds on 14.10: the id is released while the read is still blocked,
//        which is the lock-asymmetry window, in the open.
//   r2 errs = 2 and r3 errs = 0x80020010 (EBUSY)            -> as on 14.00: refused while a
//        waiter is linked; the window is microsecond.
//   anything else: recorded as is; no interpretation is forced.
var AE = { SOCKETPAIR: 0x87, SUBMIT: 0x29d, POLL: 0x298, DELETE: 0x296, CLOSE: 6,
  AF_UNIX: 1, SOCK_STREAM: 1, CMD_READ: 1, fd0: 0, fd1: 0, id: 0, res: [] };

function ae_run() {
  const T = native_context.targets;
  const r = globalThis.POC_ROUND || 0;
  if (r === 0) globalThis.POC_ROUNDS = 6;
  const P = globalThis.POC_PREV || [];
  const s64 = v => (v === undefined || v === null) ? 0 : Number(BigInt.asIntN(64, typeof v === 'bigint' ? v : BigInt(v)));
  const getpid = () => [{ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] }];
  const sc = (id, args) => ({ rax: id, address: T.syscall_wrapper, args: args });
  const errfn = () => ({ address: T.errno_fn, args: [] });
  const base = native_context.stage.backing;
  const u32 = a => stage_view.getUint32(a - base, true);
  const errnoAt = (ptr) => {
    if (typeof ptr !== 'bigint' || ptr === 0n) return 'no_pointer';
    try { const b = read_memory(Number(ptr), 4, 'ERRNO_AE'); return String((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0); }
    catch (e) { return 'read_failed'; }
  };
  const hx = v => '0x' + (v >>> 0).toString(16);

  if (!globalThis.AE) {
    globalThis.AE = AE;
    const S = AE;
    S.sv = malloc(8); S.reqs = malloc(0x28); S.ids = malloc(4); S.errs = malloc(4);
    for (let i = 0; i < 0x28; i++) write8(S.reqs + i, 0);
    write64(S.reqs + 0x08, 1);
    write32(S.ids, 0); write32(S.errs, 0xffffffff);
  }
  const S = globalThis.AE;
  let plan;
  if (r > 0 && S.done) {
    plan = getpid();
  } else if (r === 0) {
    plan = [sc(S.SOCKETPAIR, [S.AF_UNIX, S.SOCK_STREAM, 0, S.sv])];
  } else if (r === 1) {
    // socketpair writes the two descriptors into sv[0], sv[1]; the return is 0 on success
    S.fd0 = u32(S.sv); S.fd1 = u32(S.sv + 4);
    const spRet = s64(P[1]);
    beacon('AE_SP', 'ret=' + spRet + '|errno=' + (spRet === -1 ? errnoAt(P[2]) : 'na') + '|fd0=' + S.fd0 + '|fd1=' + S.fd1 + '|done=1'); flush_beacons();
    if (!(S.fd0 > 0 && S.fd0 < 64 && S.fd1 > 0 && S.fd1 < 64)) {
      beacon('AE_SUM', 'verdict=SOCKETPAIR_REFUSED|fd0=' + S.fd0 + '|fd1=' + S.fd1 + '|done=1'); flush_beacons();
      S.done = true; plan = getpid();
    } else {
      write32(S.reqs + 0x20, S.fd0);
      plan = [sc(S.SUBMIT, [S.CMD_READ, S.reqs, 1, 3, S.ids]), errfn()];
    }
  } else if (r === 2) {
    S.id = u32(S.ids);
    const sr = s64(P[1]);
    beacon('AE_SUBMIT', 'ret=' + sr + '|errno=' + (sr === -1 ? errnoAt(P[2]) : 'na') + '|id=' + S.id + '|done=1'); flush_beacons();
    if (sr === -1 || !(S.id > 0)) {
      beacon('AE_SUM', 'verdict=SUBMIT_REFUSED|ret=' + sr + '|id=' + S.id + '|done=1'); flush_beacons();
      S.done = true; plan = getpid();
    } else {
      write32(S.errs, 0xffffffff);
      plan = [sc(S.POLL, [S.ids, 1, S.errs]), errfn()];
    }
  } else if (r === 3) {
    const pe = u32(S.errs);
    S.res.push({ step: 'poll', ret: s64(P[1]), errs: pe });
    beacon('AE_POLL1', 'ret=' + s64(P[1]) + '|errno=' + (s64(P[1]) === -1 ? errnoAt(P[2]) : 'na') + '|errs=' + hx(pe) + '|done=1'); flush_beacons();
    write32(S.errs, 0xffffffff);
    plan = [sc(S.DELETE, [S.ids, 1, S.errs]), errfn()];
  } else if (r === 4) {
    const de = u32(S.errs), dr = s64(P[1]);
    S.res.push({ step: 'delete', ret: dr, errs: de, errno: dr === -1 ? errnoAt(P[2]) : null });
    beacon('AE_DELETE', 'ret=' + dr + '|errno=' + (dr === -1 ? errnoAt(P[2]) : 'na') + '|errs=' + hx(de) + '|done=1'); flush_beacons();
    write32(S.errs, 0xffffffff);
    plan = [sc(S.POLL, [S.ids, 1, S.errs]), errfn()];
  } else if (r === 5) {
    const pe2 = u32(S.errs), pr2 = s64(P[1]);
    S.res.push({ step: 'poll2', ret: pr2, errs: pe2, errno: pr2 === -1 ? errnoAt(P[2]) : null });
    const poll1 = S.res[0], del = S.res[1];
    let verdict;
    if (poll1.errs !== 2) verdict = 'NOT_PENDING_poll1_' + hx(poll1.errs);
    else if (del.errs === 0) verdict = 'DELETE_OF_PENDING_SUCCEEDS';
    else if (del.errs === 0x80020010) verdict = 'DELETE_REFUSED_EBUSY_as_14_00';
    else verdict = 'DELETE_STATUS_' + hx(del.errs);
    beacon('AE_POLL2', 'ret=' + pr2 + '|errno=' + (pr2 === -1 ? errnoAt(P[2]) : 'na') + '|errs=' + hx(pe2) + '|done=1');
    beacon('AE_SUM', 'id=' + S.id + '|poll1=' + hx(poll1.errs) + '|del_ret=' + del.ret + '|del_errs=' + hx(del.errs) +
      '|poll2=' + hx(pe2) + '|verdict=' + verdict + '|alive=1|done=1');
    flush_beacons();
    plan = [sc(S.CLOSE, [S.fd0]), sc(S.CLOSE, [S.fd1]), getpid()[0]];
  } else {
    plan = getpid();
  }
  globalThis.POC_TAGS = ['c0', 'c1', 'c2'];
  return plan;
}

function ae_done() {
  return (globalThis.POC_ROUND || 0) >= 5;
}

var poc_run = ae_run;
var poc_done = ae_done;
