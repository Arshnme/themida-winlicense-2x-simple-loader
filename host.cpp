/* host.cpp — freestanding entry point of the final program (loader-complete.exe)
 * ==========================================================================
 * The executable is built so that ITS OWN image reproduces the original
 * loader's memory layout: ImageBase 0x400000 with the original container's
 * headers and sections embedded verbatim (see merger.py). Therefore:
 *
 *   - no image mapping/copying is needed: the process IS the loader layout,
 *   - the container's own imports are resolved by the OS exactly like for the
 *     original loader (stage 4 reads its IAT slots at base+0x294E7C etc.),
 *   - the reconstruction runs in place: stages -> decompress into the section
 *     at 0x40C000 -> relocations with delta exactly 0xC000 (as in the original
 *     environment) -> imports -> hand-off to the payload at 0x40C000.
 *
 * No C/C++ runtime, no imports: the few kernel32 functions used here are
 * resolved through the PEB.  All messages go to loader-complete.log next to
 * the exe (plus console if one is attached).
 *
 * Build: see build.bat / README.md in this folder.
 *
 * ----------------------------------------------------------------------------
 * ANNOTATED EDITION — every statement carries a short comment saying what it
 * does.  Code content is unchanged from the verified build.
 * ----------------------------------------------------------------------------
 */
#include <stdint.h>     // uint8_t / uint16_t / uint32_t / uintptr_t
#include <stddef.h>     // size_t

extern "C" void lj_loader(void *image_base);   // reconstruction entry (loader.cpp); arg = image base
extern "C" void lj_nopass_install(void *exitproc);   // no-password extension (nopass.cpp): hooks ExitProcess

#ifdef LJ_HARNESS
/* dry-run builds capture stage images via malloc; the freestanding build has no
   heap yet, so the captures are simply skipped (loader.cpp guards for NULL). */
extern "C" void *malloc(size_t n) { (void)n; return 0; }   // stub heap: always fails -> captures off
#endif

/* ---- freestanding string/memory helpers (extern "C": C symbols, no mangling) ---- */
extern "C" void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = (uint8_t *)d; const uint8_t *b = (const uint8_t *)s; while (n--) *a++ = *b++; return d; }   // copy n bytes; return dst
extern "C" void *memset(void *d, int c, size_t n) { uint8_t *a = (uint8_t *)d; while (n--) *a++ = (uint8_t)c; return d; }                                           // fill n bytes; return dst

typedef void        *HANDLE_;      // == Windows HANDLE (kernel object handle)
typedef unsigned long DWORD_;      // == Windows DWORD (32-bit unsigned)
typedef int          BOOL_;        // == Windows BOOL (32-bit signed)
typedef const char  *LPCSTR_;      // == Windows LPCSTR (pointer to ANSI string)

/* ---- kernel32 functions used here (resolved via PEB) ---- */
typedef HANDLE_ (__stdcall *PFN_CreateFileA)(LPCSTR_, DWORD_, DWORD_, void*, DWORD_, DWORD_, HANDLE_);   // create/open a file
typedef BOOL_   (__stdcall *PFN_WriteFile)(HANDLE_, const void*, DWORD_, DWORD_*, void*);                // write bytes to a handle
typedef BOOL_   (__stdcall *PFN_CloseHandle)(HANDLE_);                                                   // close a handle
typedef HANDLE_ (__stdcall *PFN_GetStdHandle)(DWORD_);                                                   // get console handle
typedef DWORD_  (__stdcall *PFN_GetModuleFileNameA)(HANDLE_, char*, DWORD_);                             // path of this exe
typedef void    (__stdcall *PFN_SetUnhandledExceptionFilter)(void*);                                     // crash-report hook
typedef BOOL_   (__stdcall *PFN_SetProcessDEPPolicy)(DWORD_);                                            // optional DEP tweak
typedef void    (__stdcall *PFN_ExitProcess)(DWORD_);                                                    // terminate process
typedef int     (__stdcall *PFN_VirtualQuery)(void*, void*, unsigned long);                              // address-space info

static PFN_CreateFileA   pCreateFileA;                     // resolved pointers (0 until resolved)
static PFN_WriteFile     pWriteFile;                       //   .
static PFN_CloseHandle   pCloseHandle;                     //   .
static PFN_GetStdHandle  pGetStdHandle;                    //   .
static PFN_GetModuleFileNameA pGetModuleFileNameA;         //   .
static PFN_SetUnhandledExceptionFilter pSetUnhandledExceptionFilter;   //   .
static PFN_SetProcessDEPPolicy pSetProcessDEPPolicy;       //   .
static PFN_ExitProcess   pExitProcess;                     //   .

/* ---- find kernel32.dll base address through the PEB ----
   (classic loader technique: call OS APIs without any import table) */
static uint8_t *k32_base()
{
    uint8_t *peb, *ldr, *head, *cur;                       // PEB / PEB_LDR_DATA / list head / cursor
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));    // read PEB pointer from fs:[0x30]
    ldr  = *(uint8_t **)(peb + 0x0C);        /* PEB->Ldr */   // loader data (module lists)
    head = ldr + 0x14;                       /* InMemoryOrderModuleList */   // address of list head
    cur  = *(uint8_t **)head;                              // first module entry (Flink)
    for (; cur != head; cur = *(uint8_t **)cur) {          // walk circular list until back at head
        /* cur points at the InMemoryOrderLinks field (entry+0x08), so relative
           to cur: DllBase = +0x10, BaseDllName = +0x24 (Length) / +0x28 (Buffer) */
        uint8_t *base = *(uint8_t **)(cur + 0x10);         // module base address
        uint16_t len  = *(uint16_t *)(cur + 0x24);         // BaseDllName.Length (bytes)
        uint16_t *nm  = *(uint16_t **)(cur + 0x28);        // BaseDllName.Buffer (UTF-16)
        static const char k[] = "kernel32.dll";
        int i, ok = (len == 24);                           // name is 12 chars -> 24 UTF-16 bytes
        for (i = 0; ok && i < 12; i++) {                   // compare 12 UTF-16 chars, ASCII-folded
            uint16_t ch = nm[i];                           // current UTF-16 char
            if (ch >= 'A' && ch <= 'Z') ch += 32;          // lowercase it
            if (ch != (uint16_t)(uint8_t)k[i]) ok = 0;     // mismatch -> not kernel32
        }
        if (ok) return base;                               // found: return kernel32 base
    }
    return 0;                                              // not found (should not happen)
}

/* ---- resolve an export by name from kernel32.dll ---- */
static void *k32(const char *name)
{
    uint8_t *b = k32_base();                               // kernel32 base (0 = failed)
    uint32_t lfanew, exp, nf, af, naf, nao, i;             // PE offsets / loop counter
    if (!b) return 0;                                      // no base -> no symbol
    lfanew = *(uint32_t *)(b + 0x3C);                      // e_lfanew (PE header position)
    exp = *(uint32_t *)(b + lfanew + 0x78);         /* DD[0] Export */   // export-directory RVA
    if (!exp) return 0;                                    // no export directory -> give up
    nf  = *(uint32_t *)(b + exp + 0x18);                   // NumberOfNames
    af  = *(uint32_t *)(b + exp + 0x1C);                   // AddressOfFunctions (RVAs)
    naf = *(uint32_t *)(b + exp + 0x20);                   // AddressOfNames (name RVAs)
    nao = *(uint32_t *)(b + exp + 0x24);                   // AddressOfNameOrdinals (WORDs)
    for (i = 0; i < nf; i++) {                             // scan all exported names
        const char *n = (const char *)(b + *(uint32_t *)(b + naf + 4 * i));   // i-th export name
        const char *t = name, *m = n;                      // t = wanted, m = candidate
        while (*t && *t == *m) { t++; m++; }               // walk both strings
        if (!*t && !*m)                                    // both ended -> exact match
            return (void *)(b + *(uint32_t *)(b + af + 4 * (uint16_t)*(uint16_t *)(b + nao + 2 * i)));   // function address
    }
    return 0;                                              // name not found
}

/* ---- tiny logging ---- */
static HANDLE_ g_log = 0, g_out = 0;                       // log-file handle / console handle
static void put(HANDLE_ h, const char *s, uint32_t n)      // write n bytes to handle h
{
    DWORD_ w;                                              // bytes-written out-param (ignored)
    if (h) pWriteFile(h, s, n, &w, 0);                     // raw WinAPI write
}
static void outs(const char *s)                            // write a NUL-terminated string to log+console
{
    uint32_t n = 0;                                        // length accumulator
    while (s[n]) n++;                                      // strlen (freestanding)
    put(g_log, s, n);                                      // to the log file
    put(g_out, s, n);                                      // to the console (if attached)
}
static void outhex(uint32_t v)                             // print "0xXXXXXXXX\n"
{
    char b[11];                                            // 10 chars + newline
    int i;
    static const char hx[] = "0123456789abcdef";           // hex alphabet
    b[0] = '0'; b[1] = 'x';                                // prefix
    for (i = 0; i < 8; i++) b[2 + i] = hx[(v >> ((7 - i) * 4)) & 0xF];   // 8 nibbles, high first
    b[10] = '\n';                                          // newline
    put(g_log, b, 11);                                     // to the log file
    put(g_out, b, 11);                                     // to the console
}

/* ---- crash reporter: print fault info + registers + stack, then die ---- */
static long __stdcall crash_filter(void *ep)
{
    uint32_t *er = ((uint32_t **)ep)[0];   /* EXCEPTION_RECORD */   // ex[0]=code ex[3]=addr ex[5]=op ex[6]=bad
    uint32_t *cr = ((uint32_t **)ep)[1];   /* CONTEXT (x86) */      // CPU context at fault
    uint32_t *sp = (uint32_t *)(uintptr_t)cr[0xC4 / 4];            // CONTEXT.Esp -> stack view
    int i;
    outs("[!] exception\r\n  code       = ");  outhex(er[0]);      // exception code (e.g. C0000005)
    outs("  address    = ");  outhex(er[3]);                       // faulting EIP
    outs("  operation  = ");  outhex(er[5]);   /* 0 read, 1 write, 8 execute */   // access type
    outs("  bad addr   = ");  outhex(er[6]);                       // offending address
    outs("  eax ");  outhex(cr[0xB0 / 4]);                         // EAX
    outs("  ebx ");  outhex(cr[0xA4 / 4]);                         // EBX
    outs("  ecx ");  outhex(cr[0xAC / 4]);                         // ECX
    outs("  edx ");  outhex(cr[0xA8 / 4]);                         // EDX
    outs("  esi ");  outhex(cr[0xA0 / 4]);                         // ESI
    outs("  edi ");  outhex(cr[0x9C / 4]);                         // EDI
    outs("  ebp ");  outhex(cr[0xB4 / 4]);                         // EBP
    outs("  eip ");  outhex(cr[0xB8 / 4]);                         // EIP
    outs("  esp ");  outhex(cr[0xC4 / 4]);                         // ESP
    for (i = 0; i < 8; i++) { outs("  stk "); outhex(sp[i]); }     // first 8 stack dwords
    return 1;                                    /* EXCEPTION_EXECUTE_HANDLER */   // terminate after printing
}

/* ---- program entry point (set with -Wl,--entry,entry; no CRT startup) ---- */
extern "C" void entry(void)
{
    char path[300];                                        // buffer for this exe's full path
    DWORD_ n;                                              // path length / scan cursor

    pCreateFileA   = reinterpret_cast<PFN_CreateFileA>(k32("CreateFileA"));                     // resolve APIs we need from kernel32
    pWriteFile     = reinterpret_cast<PFN_WriteFile>(k32("WriteFile"));                         //   .
    pCloseHandle   = reinterpret_cast<PFN_CloseHandle>(k32("CloseHandle"));                     //   .
    pGetStdHandle  = reinterpret_cast<PFN_GetStdHandle>(k32("GetStdHandle"));                   //   .
    pGetModuleFileNameA = reinterpret_cast<PFN_GetModuleFileNameA>(k32("GetModuleFileNameA"));  //   .
    pSetUnhandledExceptionFilter = reinterpret_cast<PFN_SetUnhandledExceptionFilter>(k32("SetUnhandledExceptionFilter"));   //   .
    pSetProcessDEPPolicy = reinterpret_cast<PFN_SetProcessDEPPolicy>(k32("SetProcessDEPPolicy"));   //   (may be absent on old systems)
    pExitProcess   = reinterpret_cast<PFN_ExitProcess>(k32("ExitProcess"));                     //   .

    if (!pCreateFileA || !pWriteFile || !pExitProcess) { for (;;) { } }   /* API resolution failed */   // hard stop

    /* log file next to the exe */
    n = pGetModuleFileNameA(0, path, sizeof path);         // full path of the current exe
    if (n) { while (n && path[n] != '\\') n--; }           // walk back to the last backslash
    {
        static const char lname[] = "loader-complete.log"; // file name to append
        uint32_t i = 0;                                    // append index
        path[n + 1] = 0;                                   // cut path right after the backslash
        while (lname[i]) { path[n + 1 + i] = lname[i]; i++; }   // append file name
        path[n + 1 + i] = 0;                               // NUL-terminate
    }
    g_log = pCreateFileA(path, 0x40000000 /*GENERIC_WRITE*/, 1 /*FILE_SHARE_READ*/, 0, 2 /*CREATE_ALWAYS*/, 0x80, 0);   // open/overwrite log
    g_out = pGetStdHandle((DWORD_)-11);          /* STD_OUTPUT_HANDLE */   // console output (may be 0)

    outs("loader reconstruction (merged layout) - module base is 0x400000\r\n");   // banner line
    {
        /* informational: the original read dword ptr ds:[0] for its frame */
        PFN_VirtualQuery pQ = reinterpret_cast<PFN_VirtualQuery>(k32("VirtualQuery"));   // resolve VirtualQuery
        struct { uint32_t base, allocbase, allocprot, size, state, protect, type; } mbi;   // MEMORY_BASIC_INFORMATION-ish
        if (pQ && pQ(0, &mbi, sizeof mbi)) {               // query page 0
            outs("addr0: state="); outhex(mbi.state);      // log its state (0x10000 = MEM_FREE on modern Windows)
        }
    }
    outs("running: XOR stages -> decompress -> fix-ups -> relocations -> imports\r\n");   // progress line
    outs("transferring control to the payload at 0x40C000...\r\n");                       // progress line

    if (pSetUnhandledExceptionFilter) pSetUnhandledExceptionFilter(reinterpret_cast<void *>(&crash_filter));   // install crash logger
    if (pSetProcessDEPPolicy) pSetProcessDEPPolicy(0);     // try to disable DEP (legacy friendliness)

    /* NO-PASSWORD BUILDS ONLY: hook kernel32!ExitProcess before the hand-off.
       The payload exits the process right after it has spawned the tweaker
       app; the hook turns that exit into nopass.cpp's watcher (patches the
       app's password branches and auto-dismisses its dialogs). */
    if (pExitProcess) lj_nopass_install(reinterpret_cast<void *>(pExitProcess));   // install the no-password watcher

    lj_loader((void *)0x400000);                           // RUN the whole loader chain on our own image

    outs("payload returned.\r\n");                         // only reached if the payload returned
    if (g_log) pCloseHandle(g_log);                        // close/flush the log
    if (pExitProcess) pExitProcess(0);                     // exit with code 0
    for (;;) { }                                           // fallback: never leave
}
