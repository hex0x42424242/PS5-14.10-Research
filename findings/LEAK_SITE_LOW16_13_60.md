# The +0x110 leak site: what the 13.60 image can and cannot tell

image: findings/dumps_13.60/kernel_text.bin  (0xe6e5c0 bytes, base 0xffffffff8a9c0000, file offset == RVA)
validation: the copyout stub at RVA 0x2591d0 decodes byte-for-byte as COPYOUT_LENGTH_AUDIT
describes (push rbp; mov rbp,rsp; mov rax,gs:[0x20]); the image and the decoder are right.
Sony log helper = RVA 0xc1a3e0 (start verified). An earlier guess of 0x1a1a3e0 was wrong.

known from the 14.10 leak (p901, 6 runs; low16 fixed across boots and across 14.00/14.10):
  +0x110 low16 3db7  a return address;  +0x138 low16 d910 (lock class);  +0x170 low16 c310 (&__stack_chk_guard)
  r138-r110 = 0x1d99b59, r170-r110 = 0x3178559

result 1: 231 offsets carry low16 3db7; 4 are real call sites (E8 rel32 before, target in image):
  RVA 0x4b3db7 (fn 0x4b2570, 9524 B)   RVA 0x5f3db7 (fn 0x5f35c0, 3244 B)
  RVA 0x883db7 (fn 0x883870, 4161 B)   RVA 0xc73db7 (fn 0xc73c40, 4348 B)
result 2: for all four, +0x1d99b59 and +0x3178559 lie OUTSIDE the text image (0x22..0x3d M >
  0xe6e5c0). The lock class and the guard are past .text, in a region no dump covers, so
  the inter-site distances cannot pick the site.
result 3: none of the four containing functions is a syscall handler: 0 log-helper calls,
  0 curthread (gs:0) loads, 0 copyout, 0 copyin in all four.
result 4: 0x4b3db7 read instruction by instruction (clean linear decode into the call):
    call 0x2bbc40; cmp eax,2; jne; mov ebx,[rbp-0x58]; three getters on ebx (0x968da0,
    0x968dc0, 0x968de0) -> r14, r15; bzero(r14, eax_of_3rd); call the 3rd again;
    bzero(r15, eax); movabs rax,0x4730700100020002; mov byte [r14+1],0x10 ...
  Two freshly zeroed buffers are filled with fixed constants after a count was compared to
  2. Nothing in the window derives from a request, so this is not a reply being built from
  one. Its low16 match is a coincidence. (Two earlier drafts over-read this window: as
  "ifnet setup with MTU 0x5dc" (the 0x5dc is not in the window) and as "object construction"
  (a guess at what the constants mean). Both withdrawn; the instruction list is the finding.)
result 5: the three copyout audits (616 sites) never saw this leak, and result 3 is consistent
  with that: the leak's return address does not sit in a copyout-calling function. HOW the
  route reply is assembled (memcpy into an mbuf, or another path) was NOT read here.

NOT ESTABLISHED: which function holds the +0x110 site on 13.60, or that the 13.60 site is the
same function as 14.10's. With no 14.10 base, the low16 of one leaked return address does not
identify a site in a 14 MB image. The route_output address quoted in the repo
(0xffffffff80d0a0b0) is on the 14.22 decompile base and is not an RVA into this image.
