/* nopass.cpp — the "no password" extension of the loader (C++ edition)
 * ==========================================================================
 * WHAT IT DOES
 *   The tweaker application (LujiangzTweak.exe) that the loader starts shows
 *   two dialogs: "Lujiangz Tweak License" (OK) and "Password prompt" (edit +
 *   OK).  The password dialog's OK handler hands the typed text to the app's
 *   login routine; two conditional branches around that routine enforce the
 *   password.  This module removes the password requirement WITHOUT knowing
 *   the password:
 *
 *     1) before the hand-off to the payload, we hook kernel32!ExitProcess in
 *        OUR process (the payload runs inside this process).  The payload
 *        exits right after it has spawned the tweaker app; the hook turns
 *        that exit into a call to our watcher below.
 *
 *     2) the watcher finds the freshly spawned child (parent pid == ours),
 *        opens it and patches two branches of its decrypted login code:
 *
 *          0x4022A6:  0F 85 B0 00 00 00  ->  90 90 90 90 90 90
 *                     (jump-exit when the entered text is empty -> disabled)
 *
 *          0x4022FF:  75 59              ->  EB 59
 *                     (conditional branch -> unconditional: the "accepted"
 *                      continuation is taken whatever was entered)
 *
 *        Both sites are found by byte fingerprint; if the fingerprints do not
 *        match (a different app build), patching is skipped and the app simply
 *        keeps its normal password prompt - we never write blind.
 *
 *     3) finally the watcher auto-dismisses the two dialogs (clicks their OK
 *        buttons) when they appear, so the application ends up running with
 *        NO user interaction at all.
 *
 *     4) the loader then exits with the code the payload intended.
 *
 * Addresses/fingerprints are for the app build
 *   LujiangzTweak.exe  sha256 8eaa97b3ed8ea994e3909fe48c1f27daa6b5c85b3cb7e1445b867ba09617c226
 * (ImageBase 0x400000, no ASLR).  Freestanding C++: no runtime, no STL,
 * all APIs resolved through the PEB, exactly like the rest of this program.
 *
 * ---------------------------------------------------------------------------
 * ANNOTATED EDITION — every line carries a short comment saying what it does.
 * ---------------------------------------------------------------------------
 */
#include <stdint.h>   // fixed-width integer types
#include <stddef.h>   // size_t

/* ---- minimal Windows types (no SDK here) ---- */
typedef void          *HANDLE_;      // kernel object handle
typedef uint32_t       DWORD_;       // 32-bit unsigned
typedef int            BOOL_;        // 32-bit signed boolean
typedef uint32_t       ULONG_PTR_;   // pointer-sized unsigned (32-bit here)
typedef const char    *LPCSTR_;      // ANSI string pointer
typedef void          *HWND_;        // window handle

/* memory copy helper (defined by the host translation unit) */
extern "C" void *memcpy(void *d, const void *s, size_t n);   // copy n bytes

/* ---- child-side patch sites (VA inside LujiangzTweak.exe, base 0x400000) ---- */
static const uint32_t NP_SITE1_VA    = 0x004022A6u;   // branch #1 (early exit on empty text)
static const uint32_t NP_SITE1_FP_VA = 0x0040229Bu;   // 11-byte prefix fingerprint for #1
static const uint32_t NP_SITE2_VA    = 0x004022FFu;   // branch #2 (password comparison result)
static const uint32_t NP_SITE2_FP_VA = 0x004022F1u;   // 14-byte prefix fingerprint for #2
static const char    *NP_EXENAME     = "lujiangztweak.exe";   // child process image name

/* fingerprints (validated on the live decrypted code; see the write-up) */
static const uint8_t NP_FP1[11] = { 0x8B,0x54,0x24,0x08,0x31,0xC9,0xE8,0x7A,0x2E,0x00,0x00 };  // mov edx,[esp+8]; xor ecx,ecx; call 0x405120
static const uint8_t NP_JE1[6]  = { 0x0F,0x85,0xB0,0x00,0x00,0x00 };   // jne 0x40235C (empty text -> exit)
static const uint8_t NP_NOP6[6]  = { 0x90,0x90,0x90,0x90,0x90,0x90 };   // replacement: disable that branch
static const uint8_t NP_FP2[14] = { 0xFF,0x74,0x24,0x0C,0x8B,0x54,0x24,0x04,0x59,0xE8,0x21,0x2E,0x00,0x00 };  // push [esp+0xc]; mov edx,[esp+4]; pop ecx; call 0x405120
static const uint8_t NP_JE2[2]  = { 0x75,0x59 };                       // jne +0x59 (conditional)
static const uint8_t NP_JMP2[2] = { 0xEB,0x59 };                       // -> unconditional jmp +0x59 (accepted path)

/* ---- PFN typedefs for the APIs we resolve ---- */
typedef HANDLE_ (__stdcall *PFN_CreateToolhelp32Snapshot)(DWORD_, DWORD_);   // process list snapshot
typedef BOOL_   (__stdcall *PFN_Process32First)(HANDLE_, void *);            // first process entry
typedef BOOL_   (__stdcall *PFN_Process32Next)(HANDLE_, void *);             // next process entry
typedef HANDLE_ (__stdcall *PFN_OpenProcess)(DWORD_, BOOL_, DWORD_);         // open a process
typedef BOOL_   (__stdcall *PFN_ReadProcessMemory)(HANDLE_, const void *, void *, size_t, size_t *);   // read foreign memory
typedef BOOL_   (__stdcall *PFN_WriteProcessMemory)(HANDLE_, void *, const void *, size_t, size_t *);  // write foreign memory
typedef BOOL_   (__stdcall *PFN_VirtualProtect)(void *, size_t, DWORD_, DWORD_ *);    // change page protection (own process)
typedef BOOL_   (__stdcall *PFN_FlushInstructionCache)(HANDLE_, const void *, size_t); // invalidate icache after code patch
typedef DWORD_  (__stdcall *PFN_GetCurrentProcessId)(void);                  // our own pid
typedef void    (__stdcall *PFN_Sleep)(DWORD_);                              // sleep milliseconds
typedef BOOL_   (__stdcall *PFN_CloseHandle)(HANDLE_);                       // close a handle
typedef HANDLE_ (__stdcall *PFN_LoadLibraryA)(LPCSTR_);                      // load a dll (user32 fallback)
typedef BOOL_   (__stdcall *PFN_EnumWindows)(void *, uint32_t);              // enumerate top-level windows
typedef BOOL_   (__stdcall *PFN_EnumChildWindows)(HWND_, void *, uint32_t);  // enumerate child windows
typedef DWORD_  (__stdcall *PFN_GetWindowThreadProcessId)(HWND_, DWORD_ *);  // window -> owning pid
typedef int     (__stdcall *PFN_GetClassNameA)(HWND_, char *, int);          // window class name (ANSI)
typedef int     (__stdcall *PFN_GetWindowTextA)(HWND_, char *, int);         // window title (ANSI)
typedef BOOL_   (__stdcall *PFN_PostMessageA)(HWND_, DWORD_, uint32_t, uint32_t);   // post a message (BM_CLICK)

/* resolved API pointers (0 until lj_nopass_install runs) */
static PFN_CreateToolhelp32Snapshot pSnap;     // kernel32!CreateToolhelp32Snapshot
static PFN_Process32First           pP32F;     // kernel32!Process32First
static PFN_Process32Next            pP32N;     // kernel32!Process32Next
static PFN_OpenProcess              pOpen;     // kernel32!OpenProcess
static PFN_ReadProcessMemory        pRPM;      // kernel32!ReadProcessMemory
static PFN_WriteProcessMemory       pWPM;      // kernel32!WriteProcessMemory
static PFN_VirtualProtect           pVProt;    // kernel32!VirtualProtect
static PFN_FlushInstructionCache    pFlush;    // kernel32!FlushInstructionCache
static PFN_GetCurrentProcessId      pGetPid;   // kernel32!GetCurrentProcessId
static PFN_Sleep                    pSleep;    // kernel32!Sleep
static PFN_CloseHandle              pClose;    // kernel32!CloseHandle
static PFN_LoadLibraryA             pLoadLib;  // kernel32!LoadLibraryA
static PFN_EnumWindows              pEnumW;    // user32!EnumWindows
static PFN_EnumChildWindows         pEnumC;    // user32!EnumChildWindows
static PFN_GetWindowThreadProcessId pWndPid;   // user32!GetWindowThreadProcessId
static PFN_GetClassNameA            pCls;      // user32!GetClassNameA
static PFN_GetWindowTextA           pTxt;      // user32!GetWindowTextA
static PFN_PostMessageA             pPost;     // user32!PostMessageA

/* ---- state of the ExitProcess hook ---- */
static void   *g_real_exit;        // real kernel32!ExitProcess address
static uint8_t g_saved[5];         // the original 5 entry bytes (for restore)
static int     g_exit_hooked;      // 1 once the entry jmp is installed

/* ======================= tiny string helpers ======================= */

/* compare two ASCII strings case-insensitively (exact match) */
static int np_ieq(const char *a, const char *b)
{
    while (*a && *b) {                               // walk both strings
        char ca = *a, cb = *b;                       // current chars
        if (ca >= 'A' && ca <= 'Z') ca += 32;        // lowercase a
        if (cb >= 'A' && cb <= 'Z') cb += 32;        // lowercase b
        if (ca != cb) return 0;                      // differ -> not equal
        a++; b++;                                    // next chars
    }
    return *a == 0 && *b == 0;                       // equal only if both ended
}

/* case-insensitive substring search (ASCII) */
static int np_contains(const char *hay, const char *needle)
{
    while (*hay) {                                   // for each start position
        const char *h = hay, *n = needle;            // cursors
        while (*h && *n) {                           // try to match here
            char ch = *h, cn = *n;                   // current chars
            if (ch >= 'A' && ch <= 'Z') ch += 32;    // fold case
            if (cn >= 'A' && cn <= 'Z') cn += 32;    // fold case
            if (ch != cn) break;                     // mismatch -> stop
            h++; n++;                                // next chars
        }
        if (!*n) return 1;                           // needle exhausted -> found
        hay++;                                       // slide the window
    }
    return 0;                                        // not found
}

/* byte-compare (freestanding memcmp replacement) */
static int np_meq(const void *a, const void *b, size_t n)
{
    const uint8_t *x = reinterpret_cast<const uint8_t *>(a);   // first buffer
    const uint8_t *y = reinterpret_cast<const uint8_t *>(b);   // second buffer
    while (n--) if (*x++ != *y++) return 0;          // any difference -> 0
    return 1;                                        // identical
}

/* ======================= PEB-based resolvers ======================= */

/* find a loaded module's base by name (walk PEB->Ldr InMemoryOrder list) */
static uint8_t *np_module_base(const char *name)
{
    uint8_t *peb, *ldr, *head, *cur;                 // PEB / loader data / list head / cursor
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));   // fs:[0x30] = PEB
    ldr  = *reinterpret_cast<uint8_t **>(peb + 0x0C);     // PEB->Ldr
    head = ldr + 0x14;                               // &InMemoryOrderModuleList
    cur  = *reinterpret_cast<uint8_t **>(head);      // first entry (Flink)
    while (cur != head) {                            // walk the circular list
        uint8_t *base = *reinterpret_cast<uint8_t **>(cur + 0x10);   // entry: DllBase at +0x10 (cur = entry+8)
        uint16_t len  = *reinterpret_cast<uint16_t *>(cur + 0x24);   // BaseDllName.Length (bytes)
        uint16_t *nm  = *reinterpret_cast<uint16_t **>(cur + 0x28);  // BaseDllName.Buffer (UTF-16)
        uint32_t i = 0;                              // character index
        const char *w = name;                        // wanted name (ASCII)
        int ok = 1;                                  // candidate flag
        while (w[i] && i * 2 < len) {                // compare up to the wanted length
            uint16_t ch = nm[i];                     // current UTF-16 char
            if (ch >= 'A' && ch <= 'Z') ch += 32;    // lowercase ASCII letters
            if (ch != static_cast<uint16_t>(static_cast<uint8_t>(w[i]))) { ok = 0; break; }   // mismatch -> reject
            i++;                                     // next char
        }
        if (ok && i * 2 == len)                      // also require identical length
            return base;                             // found
        cur = *reinterpret_cast<uint8_t **>(cur);    // next module
    }
    return 0;                                        // not found
}

/* resolve an exported function of a module by name */
static void *np_export(uint8_t *base, const char *name)
{
    if (!base) return 0;                             // no module -> no symbol
    uint32_t lfanew = *reinterpret_cast<uint32_t *>(base + 0x3C);    // e_lfanew
    uint32_t exp = *reinterpret_cast<uint32_t *>(base + lfanew + 0x78);   // export directory RVA
    if (!exp) return 0;                              // module exports nothing
    uint32_t nf  = *reinterpret_cast<uint32_t *>(base + exp + 0x18); // NumberOfNames
    uint32_t af  = *reinterpret_cast<uint32_t *>(base + exp + 0x1C); // AddressOfFunctions
    uint32_t naf = *reinterpret_cast<uint32_t *>(base + exp + 0x20); // AddressOfNames
    uint32_t nao = *reinterpret_cast<uint32_t *>(base + exp + 0x24); // AddressOfNameOrdinals
    uint32_t i;                                      // loop counter
    for (i = 0; i < nf; i++) {                       // scan the name table
        const char *n = reinterpret_cast<const char *>(base + *reinterpret_cast<uint32_t *>(base + naf + 4 * i));   // i-th name
        const char *t = name;                        // wanted
        const char *m = n;                           // candidate
        while (*t && *t == *m) { t++; m++; }         // walk both strings
        if (!*t && !*m)                              // equal?
            return base + *reinterpret_cast<uint32_t *>(base + af + 4 * *reinterpret_cast<uint16_t *>(base + nao + 2 * i));   // function VA
    }
    return 0;                                        // name not found
}

/* get an API: use the module given, optionally loading it first */
static void *np_api(const char *mod, const char *name, int try_load)
{
    uint8_t *b = np_module_base(mod);                // already loaded?
    if (!b && try_load && pLoadLib)                  // caller allows loading
        b = reinterpret_cast<uint8_t *>(pLoadLib(mod));   // let the OS map it
    return np_export(b, name);                       // resolve the export
}

/* ======================= ExitProcess hook ======================= */

/* restore the original first 5 bytes of ExitProcess (idempotent) */
static void np_restore_exit(void)
{
    DWORD_ old;                                      // old page protection
    if (!g_exit_hooked) return;                      // nothing to restore
    pVProt(g_real_exit, 8, 0x40 /*PAGE_EXECUTE_READWRITE*/, &old);   // make writable
    memcpy(g_real_exit, g_saved, 5);                 // write the original bytes back
    pVProt(g_real_exit, 8, old, &old);               // restore protection
    pFlush(reinterpret_cast<HANDLE_>(static_cast<intptr_t>(-1)), g_real_exit, 5);   // flush instruction cache
    g_exit_hooked = 0;                               // mark as restored
}

/* forward declaration of the watcher (defined below) */
static void np_watch(void);

/* the hook target: reached when the payload calls ExitProcess.
 * __stdcall with one DWORD argument: the original exit code sits at [esp+4]
 * exactly as for ExitProcess, so the jmp lands here with a valid argument. */
extern "C" void __stdcall lj_np_exit(uint32_t code)
{
    np_restore_exit();                               // put ExitProcess back (so it can be called)
    np_watch();                                      // run the whole no-password job
    reinterpret_cast<void (__stdcall *)(uint32_t)>(g_real_exit)(code);   // call the real ExitProcess (never returns)
    for (;;) { }                                     // paranoid fallback
}

/* install the 5-byte jmp at kernel32!ExitProcess (called from the host
 * BEFORE the payload hand-off; exitproc = resolved address of ExitProcess) */
extern "C" void lj_nopass_install(void *exitproc)
{
    uint8_t jmp5[5];                                 // the jump instruction we install
    DWORD_ old;                                      // old page protection
    intptr_t rel;                                    // relative displacement

    /* resolve everything we need while the environment is still clean */
    pSnap   = reinterpret_cast<PFN_CreateToolhelp32Snapshot>(np_api("kernel32.dll", "CreateToolhelp32Snapshot", 0));
    pP32F   = reinterpret_cast<PFN_Process32First>(np_api("kernel32.dll", "Process32First", 0));
    pP32N   = reinterpret_cast<PFN_Process32Next>(np_api("kernel32.dll", "Process32Next", 0));
    pOpen   = reinterpret_cast<PFN_OpenProcess>(np_api("kernel32.dll", "OpenProcess", 0));
    pRPM    = reinterpret_cast<PFN_ReadProcessMemory>(np_api("kernel32.dll", "ReadProcessMemory", 0));
    pWPM    = reinterpret_cast<PFN_WriteProcessMemory>(np_api("kernel32.dll", "WriteProcessMemory", 0));
    pVProt  = reinterpret_cast<PFN_VirtualProtect>(np_api("kernel32.dll", "VirtualProtect", 0));
    pFlush  = reinterpret_cast<PFN_FlushInstructionCache>(np_api("kernel32.dll", "FlushInstructionCache", 0));
    pGetPid = reinterpret_cast<PFN_GetCurrentProcessId>(np_api("kernel32.dll", "GetCurrentProcessId", 0));
    pSleep  = reinterpret_cast<PFN_Sleep>(np_api("kernel32.dll", "Sleep", 0));
    pClose  = reinterpret_cast<PFN_CloseHandle>(np_api("kernel32.dll", "CloseHandle", 0));
    pLoadLib= reinterpret_cast<PFN_LoadLibraryA>(np_api("kernel32.dll", "LoadLibraryA", 0));
    pEnumW  = reinterpret_cast<PFN_EnumWindows>(np_api("user32.dll", "EnumWindows", 1));    // load user32 if needed
    pEnumC  = reinterpret_cast<PFN_EnumChildWindows>(np_api("user32.dll", "EnumChildWindows", 0));
    pWndPid = reinterpret_cast<PFN_GetWindowThreadProcessId>(np_api("user32.dll", "GetWindowThreadProcessId", 0));
    pCls    = reinterpret_cast<PFN_GetClassNameA>(np_api("user32.dll", "GetClassNameA", 0));
    pTxt    = reinterpret_cast<PFN_GetWindowTextA>(np_api("user32.dll", "GetWindowTextA", 0));
    pPost   = reinterpret_cast<PFN_PostMessageA>(np_api("user32.dll", "PostMessageA", 0));

    if (!exitproc || !pVProt) return;                // cannot work without these
    g_real_exit = exitproc;                          // remember the real address
    memcpy(g_saved, exitproc, 5);                    // save the original 5 bytes
    jmp5[0] = 0xE9;                                  // opcode: jmp rel32
    rel = reinterpret_cast<intptr_t>(&lj_np_exit) - (reinterpret_cast<intptr_t>(exitproc) + 5);   // displacement
    memcpy(jmp5 + 1, &rel, 4);                       // store displacement
    pVProt(exitproc, 8, 0x40, &old);                 // make the entry writable
    memcpy(exitproc, jmp5, 5);                       // install the hook
    pVProt(exitproc, 8, old, &old);                  // restore protection
    pFlush(reinterpret_cast<HANDLE_>(static_cast<intptr_t>(-1)), exitproc, 5);   // flush instruction cache
    g_exit_hooked = 1;                               // hook live
}

/* ======================= the watcher ======================= */

/* PROCESSENTRY32 (x86 layout; only the fields we touch) */
struct NP_PROCESSENTRY32 {
    DWORD_     dwSize;                // 0x00: sizeof(PROCESSENTRY32)
    DWORD_     cntUsage;              // 0x04
    DWORD_     th32ProcessID;         // 0x08: pid
    ULONG_PTR_ th32DefaultHeapID;     // 0x0C
    DWORD_     th32ModuleID;          // 0x10
    DWORD_     cntThreads;            // 0x14
    DWORD_     th32ParentProcessID;   // 0x18: parent pid
    long       pcPriClassBase;        // 0x1C
    DWORD_     dwFlags;               // 0x20
    char       szExeFile[260];        // 0x24: image name
};

/* find the tweaker child: exe name matches and parent pid == our pid */
static uint32_t np_find_child(uint32_t mypid)
{
    HANDLE_ snap = pSnap(0x2 /*TH32CS_SNAPPROCESS*/, 0);   // snapshot all processes
    NP_PROCESSENTRY32 pe;                            // entry buffer
    uint32_t found = 0;                              // result pid
    if (!snap || reinterpret_cast<intptr_t>(snap) == -1) return 0;   // snapshot failed
    pe.dwSize = sizeof(pe);                          // required by the API
    if (pP32F(snap, &pe)) {                          // first entry
        for (;;) {                                   // iterate all entries
            if (pe.th32ParentProcessID == mypid &&   // our direct child
                np_ieq(pe.szExeFile, NP_EXENAME)) {  // ... and the tweaker image
                found = pe.th32ProcessID;            // remember it
                break;                               // done
            }
            if (!pP32N(snap, &pe)) break;            // next (or end)
        }
    }
    pClose(snap);                                    // release the snapshot
    return found;                                    // 0 if not found
}

/* find a child window of a given class (first match, depth-first) */
static HWND_ g_cw_result;                            // result of the scan
static const char *g_cw_class;                       // wanted class
static BOOL_ __stdcall np_child_cb(HWND_ k, uint32_t lp)
{
    char cls[64];                                    // class buffer
    (void)lp;                                        // unused parameter
    cls[0] = 0;                                      // clear buffer
    pCls(k, cls, sizeof(cls) - 1);                   // read its class
    if (np_ieq(cls, g_cw_class)) {                   // match?
        g_cw_result = k;                             // remember
        return 0;                                    // stop enumerating
    }
    return 1;                                        // keep going
}
static HWND_ np_child_of_class(HWND_ parent, const char *cls)
{
    g_cw_result = 0;                                 // no result yet
    g_cw_class = cls;                                // wanted class
    pEnumC(parent, reinterpret_cast<void *>(np_child_cb), 0);   // run the scan
    return g_cw_result;                              // first match (or 0)
}

/* state + callback for the top-level window enumeration */
struct NP_WINSCAN {
    uint32_t child;                  // pid we are looking for
    HWND_    last_pw;                // last password dialog we clicked
    HWND_    last_lic;               // last license dialog we clicked
    int      round;                  // scan round (for click retries)
    int      license_seen;           // license window seen this round
    int      password_seen;          // password window seen this round
};

/* per-window callback: dismiss the two dialogs of the child when they appear */
static int np_click_rec;                             // re-arm counter (see below)
static BOOL_ __stdcall np_win_cb(HWND_ h, uint32_t lp)
{
    NP_WINSCAN *s = reinterpret_cast<NP_WINSCAN *>(lp);   // our state
    char cls[64];                                    // class buffer
    char title[128];                                 // title buffer
    DWORD_ pid = 0;                                  // owning pid
    pWndPid(h, &pid);                                // query ownership
    if (pid != s->child) return 1;                   // not the tweaker -> skip
    cls[0] = 0; title[0] = 0;                        // clear buffers
    pCls(h, cls, sizeof(cls) - 1);                   // read class name
    pTxt(h, title, sizeof(title) - 1);               // read title
    if (np_ieq(cls, "InputRequester")) {             // the password prompt?
        s->password_seen = 1;                        // note it
        if (h != s->last_pw || s->round == np_click_rec) {   // not clicked yet (or retry due)?
            HWND_ k = np_child_of_class(h, "Button");        // find its OK button
            if (k) {                                 // found?
                pPost(k, 0x00F5 /*BM_CLICK*/, 0, 0); // post a click: dismiss + accept
                s->last_pw = h;                      // remember which dialog we clicked
                np_click_rec = s->round + 20;        // retry in ~3 s if it is still there
            }
        }
    } else if (np_ieq(cls, "#32770") && np_contains(title, "Lujiangz")) {   // the license box?
        s->license_seen = 1;                         // note it
        if (h != s->last_lic || s->round == np_click_rec) {   // click once (with retry)
            HWND_ k = np_child_of_class(h, "Button");         // find its OK button
            if (k) {                                 // found?
                pPost(k, 0x00F5, 0, 0);              // click OK
                s->last_lic = h;                     // remember
                np_click_rec = s->round + 20;        // retry in ~3 s if needed
            }
        }
    }
    return 1;                                        // keep enumerating
}

/* the watcher: find the child -> patch it -> dismiss dialogs (time-bounded) */
static void np_watch(void)
{
    uint32_t mypid = pGetPid();                      // our pid (the payload parented the child)
    uint32_t child = 0;                              // child pid
    HANDLE_  hc = 0;                                 // child process handle
    int      i;                                      // loop counter
    int      site1_done = 0, site2_done = 0;         // patch state
    int      pw_clicks = 0;                          // password dialogs dismissed
    int      idle = 0;                               // quiet rounds counter
    NP_WINSCAN scan;                                 // persistent scan state

    if (!pSnap || !pEnumW || !pOpen) return;         // watcher cannot run
    scan.child = 0; scan.last_pw = 0; scan.last_lic = 0;   // init scan state
    scan.round = 0; scan.license_seen = 0; scan.password_seen = 0;

    /* 1) wait for the child to appear (the payload spawns it just before exit) */
    for (i = 0; i < 250 && !child; i++) {            // up to ~25 s
        child = np_find_child(mypid);                // look for it
        if (!child) pSleep(100);                     // retry shortly
    }
    if (!child) return;                              // nothing spawned -> nothing to do
    scan.child = child;                              // IMPORTANT: remember the pid for the window scan

    /* 2) open the child for reading/writing its code */
    for (i = 0; i < 100 && !hc; i++) {               // up to ~10 s
        hc = pOpen(0x438 /*VM_OP|VM_READ|VM_WRITE|QUERY*/, 0, child);
        if (!hc) pSleep(100);                        // retry (process still starting)
    }
    if (!hc) return;                                 // cannot patch -> leave the prompt

    /* 3) wait for the login code pages to be decrypted, then patch both sites */
    for (i = 0; i < 400 && !(site1_done && site2_done); i++) {   // up to ~40 s
        uint8_t buf[20];                             // read buffer
        if (!site1_done &&                           // site #1 still pending?
            pRPM(hc, reinterpret_cast<void *>(NP_SITE1_FP_VA), buf, 17, 0) &&   // read prefix + branch
            np_meq(buf, NP_FP1, 11)) {               // fingerprint matches?
            if (np_meq(buf + 11, NP_NOP6, 6))        // already patched?
                site1_done = 1;                      // treat as done
            else if (np_meq(buf + 11, NP_JE1, 6)) {  // original branch?
                size_t w = 0;                        // written-bytes out
                if (pWPM(hc, reinterpret_cast<void *>(NP_SITE1_VA), NP_NOP6, 6, &w) && w == 6)
                    site1_done = 1;                  // patched
            }
        }
        if (!site2_done &&                           // site #2 still pending?
            pRPM(hc, reinterpret_cast<void *>(NP_SITE2_FP_VA), buf, 16, 0) &&   // read prefix + branch
            np_meq(buf, NP_FP2, 14)) {               // fingerprint matches?
            if (np_meq(buf + 14, NP_JMP2, 2))        // already patched?
                site2_done = 1;                      // treat as done
            else if (np_meq(buf + 14, NP_JE2, 2)) {  // original branch?
                size_t w = 0;                        // written-bytes out
                if (pWPM(hc, reinterpret_cast<void *>(NP_SITE2_VA), NP_JMP2, 2, &w) && w == 2)
                    site2_done = 1;                  // patched
            }
        }
        if (site1_done && site2_done) break;         // both patched -> move on
        pSleep(100);                                 // wait for decrypted code
    }

    /* 4) dismiss the dialogs as they appear (license first, then password) */
    for (i = 0; i < 500; i++) {                      // up to ~75 s overall
        scan.round = i;                              // current round number
        scan.license_seen = 0;                       // reset per-round flags
        scan.password_seen = 0;                      //   .
        pEnumW(reinterpret_cast<void *>(np_win_cb), static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&scan)));   // scan + click
        if (scan.password_seen) pw_clicks++;         // count password activity
        if (scan.license_seen || scan.password_seen) idle = 0;   // activity -> not idle
        else idle++;                                 // quiet round
        if (site1_done && site2_done && pw_clicks > 0 && idle > 20)   // prompt handled + quiet
            break;                                   // we are done
        if (idle > 200) break;                       // ~30 s with no dialogs -> stop
        pSleep(150);                                 // pacing
    }
    /* leave hc open; the child keeps running. (process cleanup is not ours) */
}
