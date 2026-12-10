# merger.py — build tool: merge our no-password code with the original layout
# ---------------------------------------------------------------------------
# The final exe = the original container's headers and sections VERBATIM
# (ImageBase 0x400000, RWX sections, its real import table) + our freestanding
# code (host_min.c + loader.c + nopass.c) appended as extra sections directly
# after the original image (contiguous - the OS loader rejects a gap), with the
# code's internal pointers fixed via its own .reloc.
#
# The process image IS then the original loader layout: payload at 0x40C000,
# relocation delta exactly 0xC000, the loader's own imports resolved by the OS;
# on top of that, nopass.c hooks ExitProcess and patches the tweaker app's
# password branches at run time.
#
# Usage:  keep this folder so that the GRANDPARENT directory (..\..) contains
#         "LujiangzTweak loader.exe"; then run build.bat (or this script).
import struct, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ORIG = os.path.normpath(os.path.join(HERE, r"..\..\LujiangzTweak loader.exe"))

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def w16(b, o, v): struct.pack_into("<H", b, o, v)
def w32(b, o, v): struct.pack_into("<I", b, o, v)

def merge(ours_path, out_path):
    o = bytearray(open(ORIG, "rb").read())
    u = bytearray(open(ours_path, "rb").read())
    ol = u32(o, 0x3C); ul = u32(u, 0x3C)
    ons = u16(o, ol + 6); uns = u16(u, ul + 6)

    secs = []
    for i in range(uns):
        sh = ul + 0xF8 + i * 0x28
        secs.append([bytes(u[sh:sh + 8]), u32(u, sh + 8), u32(u, sh + 0xC),
                     u32(u, sh + 0x10), u32(u, sh + 0x14), u32(u, sh + 0x24)])
    shift = 0x374000 - secs[0][2]
    assert shift > 0, hex(shift)

    def rva2off(buf, lfanew, rva):
        n = u16(buf, lfanew + 6)
        for i in range(n):
            sh = lfanew + 0xF8 + i * 0x28
            va = u32(buf, sh + 0xC)
            size = max(u32(buf, sh + 8), u32(buf, sh + 0x10))
            if va <= rva < va + size:
                return u32(buf, sh + 0x14) + (rva - va)
        return None

    urel = u32(u, ul + 0xA0); usz = u32(u, ul + 0xA4)
    targets = []
    if urel and usz:
        rel_off = rva2off(u, ul, urel)
        assert rel_off is not None, "reloc table rva not mapped"
        p = rel_off
        end = min(rel_off + usz, len(u))
        while p + 8 <= end:
            page = u32(u, p); blk = u32(u, p + 4)
            if page == 0 or blk < 8 or p + blk > len(u):
                break
            q = p + 8
            while q + 1 < p + blk and q + 1 < end:
                w = u16(u, q)
                if (w >> 12) == 3:
                    targets.append(page + (w & 0xFFF))
                q += 2
            p += blk
    for t in targets:
        off = rva2off(u, ul, t)
        assert off is not None, hex(t)
        w32(u, off, (u32(u, off) + shift) & 0xFFFFFFFF)

    o2 = bytearray(o)
    sec_tbl = ol + 0xF8
    for j, (name, vsz, va, rawsz, raw, chars) in enumerate(secs):
        if name[:1] == b"/":
            name = b".z" + name[1:7].ljust(6, b"\0")
        rawsz_al = (rawsz + 0xFFF) & ~0xFFF
        if rawsz:
            data = u[raw:raw + rawsz]
            if len(data) < rawsz_al:
                data += b"\x00" * (rawsz_al - len(data))
            off = (len(o2) + 0xFFF) & ~0xFFF
            if off > len(o2):
                o2.extend(b"\x00" * (off - len(o2)))
            o2.extend(data)
        else:
            off = 0
        dst = sec_tbl + (ons + j) * 0x28
        o2[dst:dst + 0x28] = b"\x00" * 0x28
        o2[dst:dst + 8] = name
        w32(o2, dst + 8, vsz); w32(o2, dst + 0xC, va + shift)
        w32(o2, dst + 0x10, rawsz_al); w32(o2, dst + 0x14, off)
        w32(o2, dst + 0x18, 0); w32(o2, dst + 0x1C, 0)
        w32(o2, dst + 0x24, chars)

    w16(o2, ol + 6, ons + len(secs))
    uep = u32(u, ul + 0x28) + shift
    w32(o2, ol + 0x28, uep)
    end_ours = 0
    for (name, vsz, va, rawsz, raw, chars) in secs:
        e = (va + shift) + ((vsz + 0xFFF) & ~0xFFF)
        if e > end_ours: end_ours = e
    so = max(u32(o2, ol + 0x18 + 0x38), end_ours)
    w32(o2, ol + 0x18 + 0x38, so)
    w32(o2, ol + 0x18 + 0x40, 0)

    open(out_path, "wb").write(o2)
    print(f"{os.path.basename(out_path)}: EP={uep:#x} SizeOfImage={so:#x} "
          f"sections={ons + len(secs)} reloc_fixed={len(targets)} size={len(o2)}")

def main():
    src = os.path.join(HERE, "_build", "ours.exe")
    dst = os.path.join(HERE, "loader-nopass.exe")
    if os.path.exists(src):
        merge(src, dst)
    else:
        print(f"(skip: {os.path.relpath(src, HERE)} not built)")
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
