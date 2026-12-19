#!/usr/bin/env python3
"""Disassemble one stock-FreeBSD function of the 13.60 kernel text by RVA.

usage: python tools/read_kernel_fn.py <rva_hex|symbol_name> [size]
       python tools/read_kernel_fn.py vm_map_check_protection
       python tools/read_kernel_fn.py 0x4d8a00 152

The RVA comes from kernel-recon/symbols_named_14.22.csv (address - 0xffffffff80000000).
14.22 names are used only to know WHAT to look for; the bytes read are 13.60's
(findings/dumps_13.60/kernel_text.bin, a text dump whose file offset 0 is KERNBASE).
A named lookup is refused when the size column is empty: 13.60 may differ from 14.22.

MEASURED 2026-12-19: it does differ. vm_map_check_protection is 0x4d8a00/152 in the 14.22 map; the
13.60 bytes at that RVA are another function (two printf-style string pointers, a line-number 0x451,
struct offsets of +0xdd328). A 14.22 name tells you WHAT to look for; only bytes found in the
13.60 image tell you WHERE it is. Find functions in 13.60 by signature, never by 14.22 RVA.
"""
import csv
import sys

KERNBASE = 0xffffffff80000000
IMAGE = r'findings/dumps_13.60/kernel_text.bin'
MAP = r'kernel-recon/symbols_named_14.22.csv'


def lookup(name):
    with open(MAP, newline='') as f:
        for row in csv.DictReader(f):
            if row['name'] == name:
                return int(row['address'], 16) - KERNBASE, int(row['size']) if row['size'] else None
    return None, None


def main():
    if len(len_args := sys.argv) < 2:
        print(__doc__)
        return 2
    what = sys.argv[1]
    if what.startswith('0x') or what.isdigit():
        rva = int(what, 16) if what.startswith('0x') else int(what)
        size = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x80
    else:
        rva, size = lookup(what)
        if rva is None:
            print('not in the 14.22 map: ' + what)
            return 1
        if size is None:
            print('named without a size; pass the RVA and a size: ' + what)
            return 1
        if len(sys.argv) > 2:
            size = int(sys.argv[2], 0)
    data = open(IMAGE, 'rb').read(rva + size)[rva:]
    try:
        import capstone
    except ImportError:
        print('capstone is not installed; hex only')
        for i in range(0, len(data), 16):
            print('%08x  %s' % (rva + i, data[i:i + 16].hex(' ')))
        return 0
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False
    for ins in md.disasm(data, KERNBASE + rva):
        print('%016x  %-24s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return 0


if __name__ == '__main__':
    sys.exit(main())
