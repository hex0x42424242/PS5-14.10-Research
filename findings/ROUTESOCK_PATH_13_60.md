# The routing socket's request path in the 13.60 image, decoded

Date: 2026-12-14. Offline static analysis of the full live 13.60 capture
(`findings/dumps_13.60/live/kernel-13.60-live.bin.gz`, 103,468,880 bytes decompressed, md5
`49a383fa2e7af69cd9f1d442f8d1350e`). Text VA in that capture is `0xffffffff9e3f0000`; every
offset below is a file offset, which equals the RVA. Nothing here was run on a console, and no
13.60 offset is carried to 14.10 as if it held there.

Why this family: the AF_ROUTE leak is the only kernel-pointer disclosure measured from
WebContent on 14.10, and three audits of the syscall copyout helper (616 sites) never saw it,
because the routing socket enters through the protocol's indirect dispatch, which no audit
followed. This is the first read of that family.

## Validation

The copyout stub at `0x2591d0` decodes as `push rbp; mov rbp,rsp; mov rax,gs:[0x20]`, as
`findings/COPYOUT_LENGTH_AUDIT_14_10.md` describes. copyin `0x259280`, bzero `0x258ff0` and
memcpy `0x2590b0` match byte for byte.

## Dispatch (read from the bytes; corrects the reader's section C)

`protosw` for the route domain is at `0x28cd8e0` (`{3, 0x28cd790 "route", 0, 3}`); its
`pr_usrreqs` pointer at `0x28cd938` holds `0xffffffffa0cbd800`, which is file offset
`0x28cd800`. The 15 slots there are DIRECT pointers to 5-byte `E9 rel32` stubs (not stubs
themselves, as first reported):

| slot | stub | target |
|---|---|---|
| `+0x00` pru_accept | `0x264940` | `0xae3100` |
| `+0x10` pru_connect | `0x268ab8` | `0xae3150` |
| `+0x18` pru_control | `0x2698f0` | `0xae3230` |
| `+0x50` pru_send | `0x266d88` | `0xae3400` |
| others | `0x26xxxx` | `0x50cexx` (`mov eax,0x2d; ret`) |

`pru_send` (`0xae3400`) is a fingerprint-checked wrapper (`lea`/`sub`/`ror rcx,3`/`cmp rcx,0x3a5`)
whose tail jump lands on `0xa6ab00` = `mov eax,0x39; ret`. A `write()` is NOT served by
`pru_send` on this socket. It is served by the protosw OUTPUT field at `0x28cd900`, the only
data pointer in the image to stub `0x271f88`, the only code path to `route_output`.

## route_output at 0xae2120

Identified by its checks, not by shape: `cmp r13,0x98` (length >= sizeof rt_msghdr); `cmp r13d,[m_data]`
(length == rtm_msglen); `cmp byte [rbx+2],5` (rtm_version 5); `lea r12,[rbx+0x98]` (addresses
follow the header); `cmp byte [rbx+3],4` (RTM_GET) at `0xae25db`, with non-GET routed to a
privilege check (`call 0xadfa30`).

Call graph: `0xae2120` -> `0xa18970` (m_copydata into a `roundup(len,0x400)` cluster) ->
in-line parser `0xae2290..0xae2302` -> `0x3f21e0` (lookup fills `info`) -> `0xae1e40` (rt_msg2).

## Copies whose length comes from a request field

Checked byte for byte by the author: `0xae22a1`, `0x3f22a8`, `0xae098f`, `0xae1fd4`,
`0xae2d58` and the RTM_GET compare at `0xae25db`. The length sources, source buffers and
bounds are the reader's and were not re-derived.

| offset | length source | source buffer | bound | over-read |
|---|---|---|---|---|
| `0xae22a1` | sa_len | request cluster | `r12+sa_len <= rbx+m_pkthdr.len` | no |
| `0x3f22a8` | `rt_key->sa_len` (kernel) | heap (rt) | <= request DST sa_len | no |
| `0xae098f` (inside `0xae0950`, reached by `call 0xae0950` at `0xae2c1b`) | `[rt+0x20]->sa_len` (kernel) | heap | bzero span only | not determined |
| `0xae1fd4` | `SA_SIZE(sa_len)` | `info.rti_info[i]`: for AUTHOR, the request cluster | destination only; source unbounded | yes: 0x100 bytes from a 0xff-byte sockaddr, 1 byte past rtm_msglen, inside the 0x400 cluster (heap) |
| `0xae2d58` | rtm_msglen | request cluster | == m_pkthdr.len | no |

The one unbounded over-read (`0xae1fd4`, `call 0x259be0`, dst=rbx, src=rdx, len=r14) reads
one byte past the message into the request's own heap cluster. It does not reach the stack.

## The count that does not close

| what 13.60's rt_msg2 would emit (header 0x98 for RTM_GET) | length |
|---|---|
| DST `sa_len 0x58` + AUTHOR `0xff` (the request as sent) | `0x98+0x58+0x100` = `0x1f0` |
| DST replaced by a 16-byte route key + AUTHOR `0xff` | `0x98+0x10+0x100` = `0x1a8` |
| **measured reply on 14.10** (p901, 6 runs) | **`0x1c8` = `0x98+0x30+0x100`** |

On 14.10 the DST that reaches rt_msg2 carries a `sa_len` in `(0x28, 0x30]`. No path decoded in
13.60 produces that length, and no 13.60 copy in this path reads the stack into the reply. So
the leak measured on 14.10 is NOT explained by the 13.60 bytes. This is a measured difference
between the two kernels, at the exact site of the only leak.

## Not established

Which buffer supplies the 0x30 DST on 14.10; whether 14.10's route_output has this layout;
what `0x259be0` does with a source on its caller's stack (it has a `cmp rsi,[rbp+0x10]; jge`
check that was not decoded past `0x259c0d`).

Next measurement (read-only, one run): one reply with `rtm_addrs=0x1` (DST only, `sa_len 0x58`)
and one with `rtm_addrs=0x40` (AUTHOR only, `sa_len 0xff`). Lengths of `0x98+0x58` and
`0x98+0x100` would confirm both slots are echoed from the request on 14.10; anything else
identifies which slot is replaced, and with what length.

Scratch scripts under `tmp/rtsock/` (untracked): `common.py`, `s1_validate.py`, `s2_strings.py`,
`s2b_structs.py`, `s2c_protosw.py`, `s2d_domain.py`, `s2e_block.py`, `s3a_island.py`,
`s3e_usrreqs.py`, `s3f_stubs.py`, `s3h_index.py`, `xrefs.py`, `kdis.py`, `fnstart.py`,
`s5_evidence.py`.
## Addendum 2026-12-15: the copy marked "not determined" is not a leak

`0xae0950`, read from its entry (clean decode through `ret` at `0xae09af`). It takes
`(mask, src, dst)` and does, in order: `bzero(dst, dst->sa_len)` (`call 0x258ff0` at `0xae0980`,
length from `byte [rdi]` = the destination's own sa_len); `memcpy(dst, src, src->sa_len)`
(`call 0x2590b0` at `0xae098f`, length `movzx edx, byte [r14]` = the source's sa_len); then
overwrites `dst[0]` and `dst[1]` with `mask[0]` and `mask[1]` (sa_len and family).

So the copy's length is the SOURCE's, and the destination was zeroed by its OWN length. If
`src->sa_len` exceeds `dst->sa_len` the copy runs past the zeroed span: a kernel-internal
overwrite bounded by two lengths that both come from kernel route objects, neither from the
request. It copies kernel memory to kernel memory and never hands bytes to userland. Not
the leak, and not reachable from the request's fields.

With this read, every copy in the decoded 13.60 path is classified, and none reads the
stack into the reply. The stack residue in the 14.10 reply has no counterpart in the 13.60
code. That is the measured state: the two kernels differ at the one site that leaks.