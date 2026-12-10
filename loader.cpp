/*
 * loader.cpp — C++ source of the loader reconstruction (final program)
 * ============================================================================
 * This is the C++ form of the loader reconstruction that is part of
 * loader-complete.exe.  It is a behaviorally faithful reconstruction of the
 * unpacking stub of the shipped container "LujiangzTweak Loader.exe"
 * (32-bit PE, ImageBase 0x400000, EP RVA 0x371238).
 *
 * It is NOT the author's original source file: compilation discards
 * identifiers, comments, types and layout, and no tool can recover a
 * byte-exact original from a compiled binary.  This is the closest
 * attainable: a complete, validated, logic-exact reconstruction.
 *
 * Written as freestanding C++: no C/C++ runtime, no STL, no exceptions/RTTI
 * (the merged executable must be CRT-free and import-free).  The tail-jump is
 * hand-written assembly, exactly like the original hand-off.
 *
 * SAMPLE IDENTITY (sha256)
 *   container  "LujiangzTweak Loader.exe"          4f544bcdbf4d0cdc1c2184281a41918629d160a6c2043805afa6420789060537
 *   payload    extracted image (stage-2 output)    4a98c3b11acec87648b26fa2cb9936fc1b41caeddce9fd26a935b82e595ba9f0
 *
 * LOADER CHAIN  (all addresses are RVAs in the loader's own image)
 *   EP 0x371238   base finder (pop ebp / sub imm) then XOR-byte 0x33 over
 *                 [0x371284, +1491)  -> decrypts the second-stage block
 *   0x371288      stage 2: destination = base + section[4].VirtualAddress
 *                 (section index 4, VA 0xC000, VSize 0x285000);
 *                 XOR-dword 0xD0B59863 over [0x295D2F, +0xDB508) = packed blob
 *   0x37132D      decompress blob into destination (aPLib-style LZ77 variant)
 *   0x371343      pointer fix-up pass: E8/E9 rel32 operands -= position;
 *                 FF25 disp32 thunk slots -= running counter (step -4)
 *   0x371574      XOR-byte 0x78 over [0x3715B1, +678)  -> PE-loader block
 *   0x3715B5      apply HIGHLOW relocations, delta = actual base - ImageBase
 *   0x37163B      XOR-byte 0xE1 over [0x37165E, +505)  -> resolver block
 *   0x371662      resolve payload imports (12 DLLs, 533 functions) through the
 *                 loader's own three thunks held at base+0x294E7C/E80/E88
 *   0x37173D      seed the original stack frame/registers and jmp to the
 *                 payload entry point (payload + e_lfanew + 0x28)
 *
 * VALIDATION (see the project notes): decompression, fix-up and relocation
 * stages were machine-verified byte-for-byte against the original loader's own
 * code; the final program was verified to behave like the original container
 * (it launches the payload, the application starts, the loader exits cleanly).
 *
 * ----------------------------------------------------------------------------
 * ANNOTATED EDITION — every statement carries a short comment saying what it
 * does; the C++ specifics (extern "C", reinterpret_cast) are exactly those
 * required because the final binary is built as freestanding C++ without the
 * C++ runtime.  Code content is unchanged from the verified build.
 * ----------------------------------------------------------------------------
 */

#include <stdint.h>     // uint8_t / uint16_t / uint32_t / uintptr_t
#include <stddef.h>     // size_t

#ifndef LJ_NO_LIBC
#include <string.h>     // normal builds: use libc memcpy/memset
#else
/* freestanding builds get these from the host translation unit
   (extern "C": the host unit defines them as C symbols, no name mangling) */
extern "C" {
void *memcpy(void *d, const void *s, size_t n);   // implemented in host.cpp
void *memset(void *d, int c, size_t n);           // implemented in host.cpp
}
#endif

#ifdef LJ_HARNESS
/* ---- test-only hooks (enabled with -DLJ_HARNESS) --------------------
   Used by the equivalence harness: captures the decompressed image and stops
   before the payload jump, so the payload is never executed during
   verification. */
#ifndef LJ_NO_LIBC
#include <stdlib.h>     // normal builds: real malloc for the capture buffers
#else
extern "C" void *malloc(size_t n);   // freestanding stub in host.cpp (returns 0 -> captures off)
#endif
void    *g_lj_image_base;            // captured: loader image base
void    *g_lj_payload_base;          // captured: payload image (destination)
uint32_t g_lj_payload_size;          // captured: decompressed payload size
void    *g_lj_stage_depack_copy;     // captured: image right after decompression
void    *g_lj_stage_fix_copy;        // captured: image after pointer fix-ups
void    *g_lj_stage_reloc_copy;      // captured: image after relocations
#endif

#ifndef _WIN32
#define __stdcall                    // (for non-Windows syntax checks only)
#endif

/* ------------------------------------------------------------------ */
/* configuration constants (observed in the binary)                    */
/* ------------------------------------------------------------------ */
#define ENTRY_RVA               0x00371238u  /* also the base-finder anchor    */   // original EP
#define XOR33_REGION_RVA        0x00371284u                                        // stage-1 region start
#define XOR33_REGION_LEN        1491u        /* 0x5D3                          */   // stage-1 region length
#define BLOB_RVA                0x00295D2Fu                                        // packed blob start (in headers' image)
#define BLOB_LEN                0x000DB508u  /* 898,312                        */   // packed blob length
#define XOR_BLOB_KEY            0xD0B59863u  /* low byte & dl used as the key  */   // dword XOR key for blob
#define XOR_PE_REGION_RVA       0x003715B1u                                        // PE-loader block start
#define XOR_PE_REGION_LEN       678u         /* 0x2A6                          */   // PE-loader block length
#define XOR_PE_KEY              0x78u        /* imm 0x854C2278 (dl)            */   // byte XOR key (low byte)
#define XOR_RES_REGION_RVA      0x0037165Eu                                        // resolver block start
#define XOR_RES_REGION_LEN      505u         /* 0x1F9                          */   // resolver block length
#define XOR_RES_KEY             0xE1u        /* imm 0xC059F0E1 (dl)            */   // byte XOR key (low byte)
#define PAYLOAD_SECTION_INDEX   4u           /* 0-based; header skip = 4*0x28  */   // destination section
#define IMAGE_BASE_FIELD_OFF    0x34u        /* OptionalHeader.ImageBase       */   // PE field offset
#define RELOC_DIR_OFF           0xA0u        /* DataDirectory[5] in NT headers */   // reloc dir entry
#define IMPORT_DIR_OFF          0x80u        /* DataDirectory[1] in NT headers */   // import dir entry
#define EP_FIELD_OFF            0x28u        /* OptionalHeader.AddressOfEntryPoint */   // EP field
#define RETURN_FRAME_RVA        0x00371858u  /* literal pushed as far-return   */   // frame slot value
#define GMH_IAT_RVA             0x00294E7Cu  /* loader's own IAT slots         */   // GetModuleHandleA slot
#define GPA_IAT_RVA             0x00294E80u                                        // GetProcAddress slot
#define LLA_IAT_RVA             0x00294E88u                                        // LoadLibraryA slot

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */
static uint16_t rd16(const void *p) { uint16_t v; memcpy(&v, p, sizeof v); return v; }   // unaligned 16-bit read
static uint32_t rd32(const void *p) { uint32_t v; memcpy(&v, p, sizeof v); return v; }   // unaligned 32-bit read
static void     wr32(void *p, uint32_t v) { memcpy(p, &v, sizeof v); }                   // unaligned 32-bit write

static void xor_bytes(uint8_t key, uint8_t *p, uint32_t len)
{
    while (len--) *p++ ^= key;                             // XOR len bytes in place with the key
}

/* The dword-XOR routine is called with a full 32-bit immediate whose low byte
   is the intended key (the code does `mov edx, imm32` / `xor [eax], dl`).
   It processes `len >> 2` dwords and ignores any trailing bytes. */
static void xor_dwords(uint32_t key, void *buf, uint32_t len)
{
    uint32_t *p = (uint32_t *)buf;                         // treat the buffer as dwords
    uint32_t  n = len >> 2;                                // number of whole dwords
    while (n--) *p++ ^= key;                               // XOR each dword with the full 32-bit key
}

/* ------------------------------------------------------------------ */
/* bit reader — exact semantics of the compiled sequence:              */
/*     add dl,dl / jne skip / mov dl,[esi] / inc esi / adc dl,dl       */
/* The queue holds the next bits in bits 7..1 with a 1 sentinel in      */
/* bit 0, so it can never decay to zero until 8 bits were consumed.    */
/* ------------------------------------------------------------------ */
struct bitstream {
    const uint8_t *src;        // input cursor over the compressed data
    uint8_t        q;          /* bit queue, starts as 0x80 (empty) */   // packed pending bits + sentinel
};

static int lj_getbit(bitstream *b)
{
    uint8_t old = b->q;                                    // current queue value
    b->q = (uint8_t)(old << 1);                            // shift it left: next bit moves to bit 7
    if (b->q == 0) {                 /* queue empty: reload one byte      */
        uint8_t v = *b->src++;                             // fetch the next compressed byte
        b->q = (uint8_t)((v << 1) | 1);                    // place its 7 low bits + sentinel
        return v >> 7;               /* CF out of the adc                 */   // bit 7 of the loaded byte is the result
    }
    return old >> 7;                 /* CF out of the plain add           */   // consumed bit was bit 7 of the old queue
}

/* ------------------------------------------------------------------ */
/* decompressor (aPLib-style LZ77 variant, reconstructed 1:1)          */
/* ------------------------------------------------------------------ */
static uint32_t lj_depack(const uint8_t *src, uint8_t *dst)
{
    uint8_t   *dst0 = dst;                                 // remember output start (to compute the size)
    bitstream  bs   = { src, 0x80 };                       // bit reader over the packed data
    uint32_t   state = 2;   /* compiled in ebx: 2 = "fresh", 1 = "after a match"  */   // distance-bias state
    uint32_t   last  = 0;   /* compiled in ebp: last long distance.  The encoder
                               never emits a repeat before a match has set it.  */   // last used distance

    *dst++ = *bs.src++;     /* first byte is stored literally */   // seed: first output byte copied verbatim

    for (;;) {                                             // main token loop
        /* token 0 */
        if (lj_getbit(&bs) == 0) {                 /* literal byte */
            *dst++ = *bs.src++;                            // single literal byte from the input
            state = 2;                                     // a literal resets the distance bias
            continue;
        }
        /* token 10 */
        if (lj_getbit(&bs) == 0) {                         // match with an encoded distance
            uint32_t v = 1, len, dist, i;                  // working values
            do { v = v * 2 + lj_getbit(&bs); } while (lj_getbit(&bs));   // Elias-style: value then "continue?" bit
            v -= state;                            /* 2 or 1, as above */   // remove the bias (2 fresh / 1 repeat)
            state = 1;                                     // following matches assume the bias 1
            if (v == 0) {                          /* repeat previous distance */
                len = 1;                                   // length starts at 1
                do { len = len * 2 + lj_getbit(&bs); } while (lj_getbit(&bs));   // read the copy length
                for (i = 0; i < len; i++) { *dst = *(dst - last); dst++; }       // copy from the previous distance
            } else {
                dist = ((v - 1) << 8) | *bs.src++; /* 8 more bits of distance  */   // distance = high bits + one raw byte
                last = dist;                               // remember it for repeat matches
                len = 1;                                   // length starts at 1
                do { len = len * 2 + lj_getbit(&bs); } while (lj_getbit(&bs));   // read the copy length
                if (dist >= 32000) len++;          /* observed thresholds      */   // length adjustments exactly
                if (dist >= 1280)  len++;                                          // as in the original code
                if (dist <  128)   len += 2;
                for (i = 0; i < len; i++) { *dst = *(dst - dist); dst++; }       // copy len bytes from dist back
            }
            continue;
        }
        /* token 110 */
        if (lj_getbit(&bs) == 0) {                 /* short block copy */
            uint8_t  b    = *bs.src++;                     // one flag+length byte
            uint32_t dist = b >> 1;                        // distance = byte >> 1
            uint32_t len, i;                               // working values
            if (dist == 0)                         /* 0 / 1 byte = end marker */
                return (uint32_t)(dst - dst0);             // end of stream: return decompressed size
            len = 2 + (b & 1);                             // length = 2 or 3
            last = dist;                                   // remember the distance
            for (i = 0; i < len; i++) { *dst = *(dst - dist); dst++; }           // copy 2..3 bytes
            state = 1;                                     // NOTE: short copies leave bias 1 (as compiled)
            continue;
        }
        /* token 111x xxxx */
        {
            uint32_t e = 0;                                // 4-bit distance
            int      i;                                    // bit counter
            for (i = 0; i < 4; i++) e = (e << 1) | lj_getbit(&bs);   // read 4 bits
            if (e) {
                *dst = *(dst - e);                 /* copy 1 byte from distance */   // copy single byte, distance 1..15
                dst++;
            } else {
                *dst = 0;                          /* token 0 -> literal zero
                                                      (AL of the zeroed
                                                      accumulator, as compiled) */   // NOTE: 4-bit zero emits 0x00
                dst++;
            }
            state = 2;                                     // these tokens reset the bias
        }
    }
}

/* ------------------------------------------------------------------ */
/* pointer fix-up pass (E8/E9 rel32 / FF25 disp32)                     */
/* ------------------------------------------------------------------ */
static void lj_fix_thunk_pointers(uint8_t *img, uint32_t size)
{
    uint32_t off = 0;             /* ecx: scan position                    */   // current image offset
    uint32_t counter = 0;         /* edx: FF25 slot counter, step -4       */   // thunk slot counter
    int32_t  remaining = (int32_t)(size - 5);   /* eax: scan budget          */   // loop budget (as compiled)

    for (;;) {
        remaining--;                                           // consume one budget unit per scan step
        if (remaining <= 0)
            break;                                             // budget exhausted: done

        if (img[off] == 0xE8 || img[off] == 0xE9) {        /* call/jmp rel32 */
            uint32_t v = rd32(img + off + 1);                  // read the rel32 operand
            wr32(img + off + 1, v - off);                      // subtract the instruction position
            off += 5;                                          // skip the 5-byte instruction
            remaining -= 4;                                    // 4 more budget units consumed
        } else if (img[off] == 0xFF && img[off + 1] == 0x25) { /* jmp [disp32] */
            uint32_t v = rd32(img + off + 2);                  // read the disp32 slot operand
            wr32(img + off + 2, v - counter);                  // subtract the running counter (0, -4, -8, ...)
            counter -= 4;                                      // NOTE: counter goes negative in two's complement
            off += 6;                                          // skip the 6-byte instruction
            remaining -= 5;                                    // 5 more budget units consumed
        } else {
            off++;                                             // not a pattern: advance one byte
        }
    }
}

/* ------------------------------------------------------------------ */
/* relocation pass — HIGHLOW only (type 3), delta = base - ImageBase   */
/* ------------------------------------------------------------------ */
static void lj_relocate_payload(uint8_t *img, int32_t delta)
{
    uint32_t lfanew = rd32(img + 0x3C);                        // payload's e_lfanew
    uint8_t *block  = img + rd32(img + lfanew + RELOC_DIR_OFF);   // first relocation block (RVA resolved)

    for (;;) {
        uint32_t block_va   = rd32(block);                     // block page RVA
        uint32_t block_size = rd32(block + 4);                 // block size in bytes
        uint8_t *entry;                                        // WORD cursor inside the block
        uint32_t left;                                         // bytes left in this block

        if (block_va == 0)
            break;                                             // page RVA 0 = end of blocks

        entry = block + 8;                                     // entries start after the 8-byte header
        left  = block_size - 8;                                // entry bytes remaining
        while (left) {
            uint16_t w = rd16(entry);                          // one relocation WORD
            if (((w >> 12) & 0xF) == 3) {               /* IMAGE_REL_BASED_HIGHLOW */   // type 3 = 32-bit add
                uint8_t *t = img + block_va + (w & 0xFFF);     // target = page + 12-bit offset
                wr32(t, rd32(t) + (uint32_t)delta);            // add the load delta to the stored dword
            }
            entry += 2;                                        // next WORD
            left  -= 2;
        }
        block += block_size;                                   // next block
    }
}

/* ------------------------------------------------------------------ */
/* import resolution (through the loader's own thunks)                 */
/* ------------------------------------------------------------------ */
typedef void *(__stdcall *P_GetModuleHandleA)(const char *);      // kernel32!GetModuleHandleA
typedef void *(__stdcall *P_LoadLibraryA)(const char *);          // kernel32!LoadLibraryA
typedef void *(__stdcall *P_GetProcAddress)(void *, const char *);   // kernel32!GetProcAddress

static void lj_resolve_imports(uint8_t *img, uint8_t *loader_base)
{
    uint32_t lfanew = rd32(img + 0x3C);                        // payload's e_lfanew
    uint8_t *desc   = img + rd32(img + lfanew + IMPORT_DIR_OFF);   // import descriptor array (RVA resolved)
    P_GetModuleHandleA GetModuleHandleA = *(P_GetModuleHandleA *)(void *)(loader_base + GMH_IAT_RVA);   // loader's own resolved import
    P_LoadLibraryA     LoadLibraryA     = *(P_LoadLibraryA     *)(void *)(loader_base + LLA_IAT_RVA);   //   .
    P_GetProcAddress   GetProcAddress   = *(P_GetProcAddress   *)(void *)(loader_base + GPA_IAT_RVA);   //   .

    for (;;) {
        uint32_t name_rva = rd32(desc + 0xC);                  // descriptor.Name (DLL name RVA)
        const char *dll;                                       // DLL name pointer
        void *hmod;                                            // module handle
        uint32_t oft, ft, thunk_rva;                           // thunk table RVAs

        if (name_rva == 0)                     /* end of descriptor array */
            break;                                             // null terminator -> done

        dll  = (const char *)(img + name_rva);                 // DLL name (inside the payload image)
        hmod = GetModuleHandleA(dll);                          // already loaded?
        if (hmod == 0)
            hmod = LoadLibraryA(dll);                          // NOTE: fallback load, as compiled

        oft = rd32(desc);                      /* OriginalFirstThunk          */   // names/ordinals array
        ft  = rd32(desc + 0x10);               /* FirstThunk (where we store) */   // IAT slots to fill
        thunk_rva = oft ? oft : ft;            /* observed fallback           */   // if OFT missing use FT

        if (thunk_rva) {
            const uint32_t *th    = (const uint32_t *)(img + thunk_rva);   // source thunks
            uint32_t       *slots = (uint32_t *)(img + ft);                // destination IAT slots
            uint32_t        i;                                             // thunk index
            for (i = 0; th[i] != 0; i++) {
                if (th[i] & 0x80000000u)       /* import by ordinal           */   // high bit = ordinal
                    slots[i] = (uint32_t)(uintptr_t)GetProcAddress(hmod, (const char *)(uintptr_t)th[i]);   // resolve ordinal (low 16 bits)
                else                           /* name RVA: skip hint/ordinal */
                    slots[i] = (uint32_t)(uintptr_t)GetProcAddress(hmod, (const char *)(img + th[i] + 2));   // +2 skips the WORD hint
            }
        }
        desc += 0x14;                                          // descriptor is 20 bytes
    }
}

/* ------------------------------------------------------------------ */
/* transfer of control to the payload                                  */
/* ------------------------------------------------------------------ */
#if defined(__i386__)
/* raw assembly tail-jump: sets the registers exactly as the original loader
   does at its hand-off and seeds the same stack frame. The payload's startup
   code depends on these registers ([esi+...], [ebp+...], [ebx+...]).
   declared stdcall: payload, loader_base, entry, delta, frame0. */
#ifndef FRAME0_VALUE
/* the original pushed dword ptr ds:[0] into this frame slot; empirically the
   slot must hold 0 for the payload's VB6 runtime paths (with 0 the loader
   behaves exactly like the original — spawns the app, exits cleanly). */
#define FRAME0_VALUE 0x00000000u
#endif
extern "C" void __stdcall lj_tail_jump(void *payload, void *loader_base, void *entry, uint32_t delta, uint32_t frame0);   // C name (no mangling)
__asm__(
    ".text\n"
    ".globl _lj_tail_jump\n"     // export the symbol (leading underscore, 32-bit PE convention)
    "_lj_tail_jump:\n"
    "movl 4(%esp), %esi\n"       /* esi = payload base */            // arg1: payload image base
    "movl 8(%esp), %ebp\n"       /* ebp = loader image base */       // arg2: loader image base (0x400000)
    "movl 12(%esp), %eax\n"      /* eax = payload entry point */     // arg3: entry to jump to
    "movl 16(%esp), %ebx\n"      /* ebx = relocation delta (0xC000) */   // arg4: delta the payload expects
    "movl 20(%esp), %ecx\n"      /* ecx = frame slot 2 (original: dword [0]) */   // arg5: frame slot [2] value
    "pushl %esp\n"               // push current esp as frame slot [0] (fs-independent copy of esp)
    "pushl %ecx\n"               // push frame0 value as slot [1] (original: dword ptr ds:[0])
    "pushl $0x00371858\n"        /* return slot RVA, as compiled */   // slot [2]: fake return address (loader RVA)
    "pushl %ebp\n"               // slot [3]: loader base
    "pushl %esi\n"               // slot [4]: payload base (deepest pushed = first dword at new esp)
    "jmp *%eax\n"                // tail-jump: payload runs with the exact original register/frame state
);
#endif

static void lj_enter_payload(uint8_t *img, uint8_t *loader_base)
{
    uint32_t  lfanew = rd32(img + 0x3C);                       // payload's e_lfanew
    uint8_t  *entry  = img + rd32(img + lfanew + EP_FIELD_OFF);   // payload entry point (image pointer)
    uint32_t  delta  = (uint32_t)((uintptr_t)img - (uintptr_t)rd32(img + lfanew + IMAGE_BASE_FIELD_OFF));   // actual base - declared ImageBase

#if defined(__i386__)
    lj_tail_jump(img, loader_base, entry, delta, FRAME0_VALUE);   // hand-off with the original registers/frame
    __builtin_unreachable();                                   // control never returns here
#else
    ((void (*)(void))entry)();                                 // non-x86 fallback (not used for the build)
#endif
}

/* ------------------------------------------------------------------ */
/* the loader itself                                                   */
/* ------------------------------------------------------------------ */
extern "C" void lj_loader(void *image_base)                    // C name: matches host.cpp's declaration
{
    uint8_t *base = (uint8_t *)image_base;                     // the loader image base (0x400000)
    uint32_t lfanew, dest_rva, out_size;                       // e_lfanew / destination section RVA / depacked size
    uint8_t *payload;                                          // payload image pointer
    int32_t  delta;                                            // relocation delta for the payload

    /* stage 1 (EP 0x371238): base finder, then decrypt the stage-2 block */
    xor_bytes(0x33, base + XOR33_REGION_RVA, XOR33_REGION_LEN);   // decrypt [0x371284,+1491) with byte 0x33

    /* stage 2 (0x371288): destination section + blob decrypt + unpack + fix-ups */
    lfanew   = rd32(base + 0x3C);                              // loader's e_lfanew
    dest_rva = rd32(base + lfanew + 0xF8 + PAYLOAD_SECTION_INDEX * 0x28 + 0xC);   // section[4].VirtualAddress

    payload = base + dest_rva;                                 // payload destination (0x40C000 in our image)
    xor_dwords(XOR_BLOB_KEY, base + BLOB_RVA, BLOB_LEN);       // decrypt the packed blob with key 0xD0B59863
    out_size = lj_depack(base + BLOB_RVA, payload);            // aPLib-style decompression into the section
#ifdef LJ_HARNESS
    g_lj_image_base   = base;                                  // capture: loader base
    g_lj_payload_base = payload;                               // capture: payload pointer
    g_lj_payload_size = out_size;                              // capture: payload size
    g_lj_stage_depack_copy = malloc(out_size);                 // capture: post-decompress image
    if (g_lj_stage_depack_copy) memcpy(g_lj_stage_depack_copy, payload, out_size);
#endif
    lj_fix_thunk_pointers(payload, out_size);                  // E8/E9/FF25 pointer arithmetic pass
#ifdef LJ_HARNESS
    g_lj_stage_fix_copy = malloc(out_size);                    // capture: post-fixup image
    if (g_lj_stage_fix_copy) memcpy(g_lj_stage_fix_copy, payload, out_size);
#endif

    /* stage 3 (0x371574 / 0x3715B5): decrypt PE-loader block, relocate */
    xor_bytes(XOR_PE_KEY, base + XOR_PE_REGION_RVA, XOR_PE_REGION_LEN);   // decrypt [0x3715B1,+678) with 0x78
    delta = (int32_t)((uintptr_t)payload -
                      (uintptr_t)rd32(payload + rd32(payload + 0x3C) + IMAGE_BASE_FIELD_OFF));   // delta from the payload's OWN ImageBase
    lj_relocate_payload(payload, delta);                       // apply HIGHLOW relocations with that delta
#ifdef LJ_HARNESS
    g_lj_stage_reloc_copy = malloc(out_size);                  // capture: post-relocation image
    if (g_lj_stage_reloc_copy) memcpy(g_lj_stage_reloc_copy, payload, out_size);
#endif

    /* stage 4 (0x37163B / 0x371662): decrypt resolver block, resolve imports */
    xor_bytes(XOR_RES_KEY, base + XOR_RES_REGION_RVA, XOR_RES_REGION_LEN);   // decrypt [0x37165E,+505) with 0xE1
    lj_resolve_imports(payload, base);                         // fill the payload IAT via loader's own thunks

    /* stage 5 (0x37173D): jump to the payload entry point */
#ifdef LJ_HARNESS
    return;                          /* verification build: payload never runs */   // stop here in dry-run
#else
    lj_enter_payload(payload, base);                           // hand-off to the payload (never returns)
#endif
}
