#!/usr/bin/env python3
"""Decode a 1001a kernel map sweep capture and print the kernel image base.

The 1001a pod writes 0x80 bytes of the faulting thread context per probe (from
ctx+0x100), not the 0x100 bytes tools/decode_fault_scan.py assumes, so that CLI
loses sync after the first record. This one is specific to the 1001a shape:

  "[Tnnn] 0xADDRESS\\n"  followed by exactly 128 bytes of context
  u32 at +0x30 (= ctx+0x130): low byte is the trap (0x0E), the byte above is the
  page-fault error word; nibble 5 = page present (supervisor), 4 = not present.

Presence only -- the image bytes are never read. The image base is the first
present step after the canonical stub step at 0xFFFFFFFF80000000.

usage: python tools/decode_kernel_sweep.py <capture.txt>
"""
import re
import struct
import sys
from pathlib import Path

BLOB = 0x80
DISC = 0x30
STUB = 0xFFFFFFFF80000000


def decode(data: bytes):
    out = []
    pos = 0
    pat = re.compile(rb"\[T(\d{3})\] (0x[0-9A-Fa-f]+)\n")
    while True:
        m = pat.search(data, pos)
        if not m:
            break
        start = m.end()
        if start + BLOB > len(data):
            break
        blob = data[start:start + BLOB]
        if blob[0] != 0x3B:            # the dump starts with ';' in every committed capture
            pos = m.end()
            continue
        disc = struct.unpack_from("<I", blob, DISC)[0]
        out.append((int(m.group(1)), int(m.group(2), 16), (disc >> 8) & 0xF, disc))
        pos = start + BLOB
    return out


def main():
    if len(sys.argv) < 2:
        print("usage: decode_kernel_sweep.py <capture.txt>", file=sys.stderr)
        sys.exit(1)
    path = Path(sys.argv[1])
    data = path.read_bytes()
    recs = decode(data)
    print(f"File: {path.name} ({len(data)} bytes)")
    if not recs:
        print("No 1001a records found.")
        sys.exit(1)

    mapped = [(n, a) for n, a, nib, _ in recs if nib == 5]
    unknown = [n for n, _, nib, _ in recs if nib not in (4, 5)]
    print(f"records: {len(recs)}  mapped: {len(mapped)}  unmapped: {len(recs) - len(mapped) - len(unknown)}  unknown: {len(unknown)}")

    runs = []
    for n, a in mapped:
        if runs and a == runs[-1][1] + 0x200000:
            runs[-1][1] = a
            runs[-1][2] += 1
        else:
            runs.append([a, a, 1])
    print("\nmapped runs (2 MB steps):")
    for lo, hi, count in runs:
        tag = "  <- canonical stub, not the image" if lo == STUB and count == 1 else ""
        print(f"  0x{lo:016X} .. 0x{hi:016X}  {count} step(s){tag}")

    image = [r for r in runs if not (r[0] == STUB and r[2] == 1)]
    if len(image) == 1:
        base = image[0][0]
        print(f"\nKERNEL IMAGE BASE: 0x{base:016X}   (slide vs canonical: +0x{base - STUB:X})")
        print(f"first step: 0x{base:016X}   last step: 0x{image[0][1]:016X}   span: 0x{image[0][1] - base + 0x200000:X}")
    elif not image:
        print("\nNO IMAGE RUN FOUND: nothing mapped besides (or including) the stub.")
        print("The sweep range 0xFFFFFFFF80000000..0xFFFFFFFFBFE00000 does not hold the image on this boot.")
    else:
        print(f"\nAMBIGUOUS: {len(image)} image runs. Print all of them and resolve by hand.")
    if unknown:
        print(f"\nwarning: {len(unknown)} records with a nibble other than 4/5 (first indices: {unknown[:8]})")


if __name__ == "__main__":
    main()
