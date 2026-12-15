// p912 -- the AIO delete-of-pending measurement, with every AIO buffer on an mmap page (bench hex0x42424242, 2026-12-15)
//
// WHY: p909 could not start: socketpair answers EFAULT when sv is the arena slot, and p911 showed
// it writes fds 5/8 into an mmap page. So all four AIO buffers go on one mmap page, laid out at
// fixed offsets, painted by the chain itself (the harness cannot write outside the stage from JS;
// p907 proved the store_rax plan item lands on an mmap page, readback exact 3/3):
//
//   page+0x000  sv     (8 bytes)   socketpair writes fd0, fd1
//   page+0x010  reqs   (0x28 bytes) aio_submit_cmd descriptor: +0x08 = 1, +0x20 = fd0
//   page+0x040  ids    (4 bytes)   the request id
//   page+0x050  errs   (4 bytes)   per-request status
//
//   r0  mmap(0, 0x4000, 3, 0x1002, 0xffffffff, 0) -> page (zero-filled by the kernel)
//   r1  socketpair(AF_UNIX, SOCK_STREAM, 0, page+0x000) ; __error()
//   r2  paint reqs+0x08 = 1 and reqs+0x20 = fd0 with store_rax (two items) ; getpid
//   r3  aio_submit_cmd(READ, reqs, 1, 3, ids) ; __error()        a blocking read nobody feeds
//   r4  aio_multi_poll(ids, 1, errs) ; __error()                 is it PENDING? (errs re-painted first)
//   r5  aio_multi_delete(ids, 1, errs) ; __error()               THE MEASUREMENT
//   r6  aio_multi_poll(ids, 1, errs) ; __error()                 what the id resolves to now
//   r7  close(fd0); close(fd1); AIO_SUM
// errs is re-painted 0xffffffff before each poll/delete with store_rax (a u64 store; the next 4
// bytes are the padding after errs). errno is read only after a -1. Read/state only.
//
// READING:
//   poll1 errs = 2 (PENDING), delete errs = 0            -> the delete of a pending request SUCCEEDS on
//                                                         14.10: the id is released while the read is
//                                                         still blocked. The lock-asymmetry window is open.
//   poll1 errs = 2, delete errs = 0x80020010 (EBUSY)    -> as on 14.00: refused while a waiter is linked.
//   poll1 errs = 1 / 0x80020003                          -> never pending: nothing to race.
//   socketpair -1                                         -> reported; the measurement does not start.
var AM = { MMAP: 477, SOCKETPAIR: 0x87, SUBMIT: 0x29d, POLL: 0x298, DELETE: 0x296, CLOSE: 6,
  AF_UNIX: 1, SOCK_STREAM: 1, CMD_READ: 1, page: 0, fd0: 0, fd1: 0, id: 0, res: [] };

function am_run() {
  const T = native_context.targets;
  const r = globalThis.POC_ROUND || 0;
  if (r === 0) globalThis.POC_ROUNDS = 8;
  const P = globalThis.POC_PREV || [];
  const s64 = v => (v === undefined || v === null) ? 0 : Number(BigInt.asIntN(64, typeof v === 'bigint' ? v : BigInt(v)));
  const getpid = () => ({ rax: SYSCALL.getpid, address: T.syscall_wrapper, args: [] });
  const sc = (id, args) => ({ rax: id, address: T.syscall_wrapper, args: args });
  const errfn = () => ({ address: T.errno_fn, args: [] });
  const st = (addr, val) => ({ rax: val, address: T.store_rax, args: [addr] });
  const errnoAt = (ptr) => {
    if (typeof ptr !== 'bigint' || ptr === 0n) return 'no_pointer';
    try { const b = read_memory(Number(ptr), 4, 'ERRNO_AM'); return String((b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0); }
    catch (e) { return 'read_failed'; }
  };
  const rd32 = (off) => { try { const b = read_memory(Number(AM.page) + off, 4, 'AM_RB'); return (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0; } catch (e) { return 0xffffffff; } };
  const hx = v => '0x' + (v >>> 0).toString(16);
  const code = (ret, ptr) => (ret === -1 ? 'errno=' + errnoAt(ptr) : 'errno=na');
  if (!globalThis.AM) globalThis.AM = AM;
  const S = globalThis.AM;
  const SV = 0x000, REQS = 0x010, IDS = 0x040, ERRS = 0x050;
  let plan;
  if (r === 0) {
    plan = [sc(S.MMAP, [0, 0x4000, 3, 0x1002, 0xffffffff, 0])];
  } else if (r === 1) {
    S.page = s64(P[1]);
    beacon('AM_PAGE', 'mmap=0x' + (S.page >>> 0).toString(16) + '|ok=' + ((S.page > 0x10000 && Number.isSafeInteger(S.page)) ? 1 : 0) + '|done=1'); flush_beacons();
    if (!(S.page > 0x10000 && Number.isSafeInteger(S.page))) { S.done = true; S.verdict = 'MMAP_REFUSED'; plan = getpid(); }
    else plan = [sc(S.SOCKETPAIR, [S.AF_UNIX, S.SOCK_STREAM, 0, S.page + SV]), errfn()];
  } else if (r > 1 && S.done) {
    plan = getpid();
  } else if (r === 2) {
    const sp = s64(P[1]);
    S.fd0 = rd32(SV); S.fd1 = rd32(SV + 4);
    beacon('AM_SP', 'socketpair=' + sp + '|' + code(sp, P[2]) + '|fd0=' + S.fd0 + '|fd1=' + S.fd1 + '|done=1'); flush_beacons();
    if (sp !== 0 || !(S.fd0 > 0 && S.fd0 < 64 && S.fd1 > 0 && S.fd1 < 64)) { S.done = true; S.verdict = 'SOCKETPAIR_REFUSED'; plan = getpid(); }
    else plan = [st(S.page + REQS + 0x08, 1), st(S.page + REQS + 0x20, S.fd0), getpid()];
  } else if (r === 3) {
    const r8 = read_memory(Number(S.page) + REQS + 0x08, 8, 'AM_R8'); const r20 = read_memory(Number(S.page) + REQS + 0x20, 4, 'AM_R20');
    const v8 = (BigInt(r8[0]) | (BigInt(r8[1]) << 8n) | (BigInt(r8[2]) << 16n) | (BigInt(r8[3]) << 24n) | (BigInt(r8[4]) << 32n) | (BigInt(r8[5]) << 40n) | (BigInt(r8[6]) << 48n) | (BigInt(r8[7]) << 56n));
    const v20 = (r20[0] | (r20[1] << 8) | (r20[2] << 16) | (r20[3] << 24)) >>> 0;
    beacon('AM_PAINT', 'reqs+08=' + v8 + '|reqs+20=' + v20 + '|ok=' + ((v8 === 1n && v20 === S.fd0) ? 1 : 0) + '|done=1'); flush_beacons();
    if (!(v8 === 1n && v20 === S.fd0)) { S.done = true; S.verdict = 'PAINT_FAILED'; plan = getpid(); }
    else plan = [sc(S.SUBMIT, [S.CMD_READ, S.page + REQS, 1, 3, S.page + IDS]), errfn()];
  } else if (r === 4) {
    const sr = s64(P[1]); S.id = rd32(IDS);
    beacon('AM_SUBMIT', 'ret=' + sr + '|' + code(sr, P[2]) + '|id=' + S.id + '|done=1'); flush_beacons();
    if (sr === -1 || !(S.id > 0)) { S.done = true; S.verdict = 'SUBMIT_REFUSED'; plan = getpid(); }
    else plan = [st(S.page + ERRS, 0xffffffffn), sc(S.POLL, [S.page + IDS, 1, S.page + ERRS]), errfn()];
  } else if (r === 5) {
    const pr = s64(P[2]); const pe = rd32(ERRS);
    S.res.push({ step: 'poll1', ret: pr, errs: pe });
    beacon('AM_POLL1', 'ret=' + pr + '|' + code(pr, P[3]) + '|errs=' + hx(pe) + '|done=1'); flush_beacons();
    plan = [st(S.page + ERRS, 0xffffffffn), sc(S.DELETE, [S.page + IDS, 1, S.page + ERRS]), errfn()];
  } else if (r === 6) {
    const dr = s64(P[2]); const de = rd32(ERRS);
    S.res.push({ step: 'delete', ret: dr, errs: de });
    beacon('AM_DELETE', 'ret=' + dr + '|' + code(dr, P[3]) + '|errs=' + hx(de) + '|done=1'); flush_beacons();
    plan = [st(S.page + ERRS, 0xffffffffn), sc(S.POLL, [S.page + IDS, 1, S.page + ERRS]), errfn()];
  } else {
    const p2r = s64(P[2]); const p2 = rd32(ERRS);
    S.res.push({ step: 'poll2', ret: p2r, errs: p2 });
    const poll1 = S.res[0], del = S.res[1];
    let verdict;
    if (poll1.errs !== 2) verdict = 'NOT_PENDING_poll1_' + hx(poll1.errs);
    else if (del.errs === 0) verdict = 'DELETE_OF_PENDING_SUCCEEDS';
    else if (del.errs === 0x80020010) verdict = 'DELETE_REFUSED_EBUSY_as_14_00';
    else verdict = 'DELETE_STATUS_' + hx(del.errs);
    beacon('AM_POLL2', 'ret=' + p2r + '|' + code(p2r, P[3]) + '|errs=' + hx(p2) + '|done=1');
    beacon('AM_SUM', 'id=' + S.id + '|poll1=' + hx(poll1.errs) + '|del_ret=' + del.ret + '|del_errs=' + hx(del.errs) +
      '|poll2=' + hx(p2) + '|verdict=' + verdict + '|alive=1|done=1');
    flush_beacons();
    plan = [sc(S.CLOSE, [S.fd0]), sc(S.CLOSE, [S.fd1]), getpid()];
  }
  globalThis.POC_TAGS = ['c0', 'c1', 'c2'];
  return plan;
}

function am_done() {
  return (globalThis.POC_ROUND || 0) >= 7;
}

var poc_run = am_run;
var poc_done = am_done;
