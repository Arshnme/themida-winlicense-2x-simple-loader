# Themida/WinLicense 2.x.x — simple loader for bypassing the license HWID lock and password prompt with expired license

A freestanding C++ reconstruction of a Themida/WinLicense 2.x.x loader for a
protected application, extended with a **no-password module** that removes the
license HWID lock and password prompt at run time: no password is needed, and
**nothing on disk is ever modified** — everything happens in memory.

> **The full build story — how every piece was found, assembled and verified, from the first disassembly to the deterministic build — is in [DEVELOPMENT.md](DEVELOPMENT.md).**
>
> **How the app's license/HWID lock and its startup password dialog are bypassed at run time — and the loader that does it — the complete walkthrough (every step, problem, fix and log) is in [TRY-TO-HACK-ME-GUIDE.md](TRY-TO-HACK-ME-GUIDE.md).**

---

## What it does

- Reproduces the full loader chain: staged XOR decryption → decompression →
  pointer fix-ups → relocations → import resolution → hand-off to the payload.
- Hooks `kernel32!ExitProcess` before the hand-off, so the payload's exit
  becomes a watcher call.
- The watcher finds the freshly spawned application, patches the two password
  branches of its decrypted login code (located by byte fingerprints), and
  auto-dismisses the license and password dialogs.
- The loader then exits with the exit code the payload intended.

## End-to-end flow — launch to unlock

A complete run, in order: what actually happens from the moment the loader is
started until the application runs gate-free. The wait windows below are the
upper bounds built into the code; a normal run is much faster (≈ 7 s total on
the test machine).

```
                 loader-nopass.exe — fixed base 0x400000, no ASLR
                                    │
         ① process start ──────────┘  the OS jumps to the linker-set entry
                                    ▼
 ┌────────────────────────────────────────────────────────────────────┐
 │ host.cpp · entry                                                   │
 │   • PEB walk → kernel32 → resolve the own API set    (no imports)  │
 │   • crash filter                                                   │
 │   • lj_nopass_install(ExitProcess)    ◄── ② the hook is armed      │
 └──────────────────────────────────┬─────────────────────────────────┘
                                    │ lj_loader(0x400000)
                                    ▼
 ┌────────────────────────────────────────────────────────────────────┐
 │ loader.cpp · lj_loader — the five stages                           │
 │   XOR 0x33        → decrypt the stage-2 block                      │
 │   XOR 0xD0B59863  → decrypt the packed blob                        │
 │   decompress      → the payload image lands at 0x40C000            │
 │   fix-ups         → E8/E9 rel32 operands · FF25 thunk slots        │
 │   XOR 0x78        → HIGHLOW relocations, delta 0xC000              │
 │   XOR 0xE1        → imports: 12 DLLs / 533 functions               │
 │   hand-off        → seed the frame → jmp to the payload entry      │
 └──────────────────────────────────┬─────────────────────────────────┘
                                    ▼
                          payload runs in-process
                                    │
             ┌── spawns the target app (child) ──► the app starts and
             │                                     decrypts its login code
             │                                     as it runs
             └── calls ExitProcess ──► ③ the hook: lj_np_exit
                                    │
                                    ▼
 ┌────────────────────────────────────────────────────────────────────┐
 │ nopass.cpp · np_watch — the watcher                                │
 │   ④ restore ExitProcess bytes                                      │
 │   ⑤ find the child: parent pid == ours · image name match          │
 │   ⑥ open it: VM_OPERATION|VM_READ|VM_WRITE|QUERY_INFORMATION       │
 │   ⑦ poll, then patch the two login branches (fingerprint-guarded): │
 │        0x4022A6   0F 85 B0 00 00 00   →   90 90 90 90 90 90        │
 │        0x4022FF   75 59               →   EB 59                    │
 │   ⑧ click OK: license dialog + password prompt                     │
 │   ⑨ call the real ExitProcess(code) — the loader exits cleanly     │
 └────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
  the app stays open — gate passed in RAM only, nothing written to disk
```

**1 — Launch.** `loader-nopass.exe` starts at its fixed base `0x400000`. There
is no CRT: control enters the freestanding `entry` in `host.cpp`, which resolves
its kernel32 calls through the PEB and installs a crash filter.

**2 — The hook is armed before anything runs.** `nopass.cpp` resolves its own
API set (kernel32 + user32, loaded on demand), saves the first 5 bytes of
`kernel32!ExitProcess` and writes a 5-byte `jmp` to its own `lj_np_exit` over
them (`VirtualProtect` toggled, instruction cache flushed). From this point on,
any `ExitProcess` call in this process lands in our code first.

**3 — The loader chain unpacks everything.** `lj_loader` runs its five stages in
order:

- XOR-byte `0x33` decrypts the stage-2 block;
- XOR-dword `0xD0B59863` decrypts the packed blob; the decompressor expands it
  into section 4 — the payload image now sits at `0x40C000`;
- a pointer fix-up pass walks the whole image: `E8/E9` rel32 operands are
  corrected by their position, `FF25` thunk slots by the running counter
  (step −4);
- XOR-byte `0x78` decrypts the PE-loader block; HIGHLOW relocations are applied
  to the payload with delta `0xC000` (`0x40C000 − 0x400000`);
- XOR-byte `0xE1` decrypts the resolver block; the payload's imports
  (12 DLLs / 533 functions) are resolved through the loader's own thunks.

Then the registers and the stack frame are seeded exactly as in the original
and control tail-jumps to the payload entry point.

**4 — Payload runs and spawns the app.** The unpacked payload executes inside
this same process. It starts the target application as a **child process** and,
right after that, calls `ExitProcess` to finish its own job.

**5 — That exit becomes the watcher.** Because of step 2, the payload's
`ExitProcess` call lands in `lj_np_exit` first: the hook restores the original
`ExitProcess` bytes (so the API can be called again later) and hands over to
`np_watch`.

**6 — Watcher: find and open the child.** It polls a process snapshot (up to
~25 s): the entry whose **parent pid is ours** and whose image name matches
case-insensitively is the app. It is then opened with
`PROCESS_VM_OPERATION|VM_READ|VM_WRITE|QUERY_INFORMATION` (retried while the app
is still starting).

**7 — Watcher: patch the login code (fingerprint-guarded).** The app decrypts
its login code in memory as it runs, so the watcher polls the two sites (up to
~40 s, every 100 ms) and writes **only** when the 11/14-byte prefix fingerprint
matches the expected build:

- `0x4022A6`: `0F 85 B0 00 00 00` → `90 90 90 90 90 90` — the empty-input
  early-exit branch is neutralized: submitting nothing no longer aborts the
  login;
- `0x4022FF`: `75 59` → `EB 59` — the conditional jump becomes unconditional:
  the "accepted" continuation is taken no matter what was entered.

If a fingerprint does not match, **nothing is written** — a different build
simply keeps its normal behavior.

**8 — Watcher: dismiss the dialogs.** Every ~150 ms it enumerates the child's
top-level windows and clicks (BM_CLICK) their OK buttons as they appear:

- the license dialog (class `#32770`, title of the app) — the license gate is
  acknowledged automatically;
- the password prompt (class `InputRequester`) — OK is pressed with the field
  left empty; thanks to step 7 that is all it takes: the empty-text exit branch
  is gone and the accepted path is forced.

Clicking stops once both patches are in place and the dialogs stay quiet
(~3 s), or after ~30 s with no dialogs.

**9 — Done: loader exits, app stays open.** The watcher returns, the hook calls
the real `ExitProcess` with the exit code the payload intended, and the loader
process disappears cleanly. The application keeps running, its license and
password gate already passed — with **nothing on disk modified**: every patch
lives in its RAM only. A fresh run starts from zero again (nothing is
persistent).

On a timeline:

```
   ≈ 0 s       loader starts → hook armed → the five stages run
   ≈ 1–2 s     payload spawns the app as a child, then exits → watcher starts
   ≈ 2–4 s     license dialog appears and is clicked; login code gets patched
   ≈ 4–5 s     password prompt appears and is clicked (empty field) → accepted
   ≈ 7 s       windows stay quiet → watcher done → loader exits
   after       the app keeps running — gate passed in memory, nothing on disk
```

> If the child never appears (or cannot be opened), the watcher simply gives up
> and the loader exits normally — no side effects.

## Repository layout

```
themida-winlicense-2x-simple-loader/
├── README.md             # this file
├── DEVELOPMENT.md        # how it was built — the full build story (from zero)
├── TRY-TO-HACK-ME-GUIDE.md # the full walkthrough: license/HWID lock + startup password bypass, zero to a hundred
├── build.bat             # one-click build: compile → merge
├── host.cpp              # freestanding entry point; PEB-based API resolver, logging, crash filter
├── loader.cpp            # the loader reconstruction (stages 1–5)
├── nopass.cpp            # the no-password module (hook, child patches, dialog clicks)
├── merger.py             # merge tool: original container layout + our code
├── loader-nopass.exe     # built result — run next to the target app
├── loader-complete.log   # sample log from a successful run
└── .gitignore            # excludes _build/ intermediates
```

## How it works

### The loader at a glance

All addresses are RVAs in the loader's own image.

| # | RVA | what happens |
|---|-----|--------------|
| 1 | `0x371238` | base finder; XOR-byte `0x33` decrypts the stage-2 block |
| 2 | `0x371288` | XOR-dword `0xD0B59863` decrypts the packed blob |
| 3 | `0x37132D` | decompression (aPLib-style LZ77) into the payload section (`0x40C000`) |
| 4 | `0x371343` | pointer fix-up pass: `E8/E9` rel32 operands, `FF25` thunk slots |
| 5 | `0x371574` | XOR-byte `0x78` decrypts the PE-loader block |
| 6 | `0x3715B5` | HIGHLOW relocations, delta `0xC000` |
| 7 | `0x37163B` | XOR-byte `0xE1` decrypts the resolver block |
| 8 | `0x371662` | payload imports resolved through the loader's own three thunks |
| 9 | `0x37173D` | stack frame/registers seeded exactly as the original; tail-jump to the payload entry point |

### How every address is found

Nothing here is a number that was "discovered" on one machine: everything is
either baked into the binary or derived at run time from the structures
themselves.

The merged image, as seen in RVA space:

```
 RVA        what
 0x000000   PE headers — copied verbatim from the original container
 0x001000…  the container's sections (the unpacking stub's code and data)
 0x294E7C   the loader's own three IAT slots
              (GetModuleHandleA · GetProcAddress · LoadLibraryA)
 0x295D2F   the packed blob                0xDB508 bytes · XOR 0xD0B59863
 0x371238   stage 1 — the original entry point (the original's first code)
 0x371284   XOR-0x33 region                1491 bytes
 0x3715B1   XOR-0x78 region                678 bytes
 0x37165E   XOR-0xE1 region                505 bytes
 0x374000   our own code, appended as extra sections (entry at 0x374240)
 0x40C000   section 4 — where the decompressed payload lands (delta 0xC000)
```

**The base.** The image is linked with `-Wl,--image-base=0x400000`, the
container's headers are copied in verbatim, and `DllCharacteristics` carries no
`DYNAMIC_BASE` — so the OS maps it at exactly `0x400000` on every system and
every absolute address is simply `0x400000 + RVA`, known before the first
instruction executes. (The *original* stub could not assume this: its stage 1
began with `pop ebp` / `sub <imm>` to derive its own load base from a return
address at run time. The reconstruction does not need that trick — `lj_loader`
receives the base as an argument — but the fixed base is why `0x40C000`, the
`0xC000` delta and all the slots above are identical everywhere.)

**PE navigation.** From the base, everything else is reached through the PE
header with fixed offsets (PE32):

```
 base (0x400000)
   │
   ├─ +0x3C               e_lfanew ─────────────► NT headers
   │
   │   NT headers + 0x18  ──────────────────────► OptionalHeader (PE32, 0xE0 bytes)
   │                                                ├─ +0x10  AddressOfEntryPoint (RVA)
   │                                                ├─ +0x1C  ImageBase
   │                                                └─ +0x60  DataDirectory[0..]
   │                                                            [0] export · [1] import · [5] reloc
   │
   └─ NT headers + 0xF8  ───────────────────────► section table (0x28 bytes per section)
                                                    ├─ +0x08  VirtualSize
                                                    ├─ +0x0C  VirtualAddress   ← section[4] = 0xC000
                                                    ├─ +0x10  SizeOfRawData
                                                    ├─ +0x14  PointerToRawData (RVA → file offset)
                                                    └─ +0x24  Characteristics
```

| what | where | used for |
|---|---|---|
| `e_lfanew` | base `+0x3C` | entry into the NT headers |
| `AddressOfEntryPoint` | `NT + 0x28` | the **payload's** entry point |
| `ImageBase` | `NT + 0x34` | relocation delta = actual address − declared base |
| `DataDirectory[0]` | `NT + 0x78` | export directory (API resolution) |
| `DataDirectory[1]` | `NT + 0x80` | import directory (payload imports) |
| `DataDirectory[5]` | `NT + 0xA0` | relocation directory (payload relocations) |
| section table | `NT + 0xF8` | section[4] = destination; RVA→file offset |

**The payload's entry point.** After decompression and relocation, the loader
computes it exactly the way the OS would for a normal exe:

```
  payload_base = 0x40C000
  e_lfanew     = *(uint32_t *)(payload_base + 0x3C)
  entry        = payload_base + *(uint32_t *)(payload_base + e_lfanew + 0x28)
  delta        = payload_base − *(uint32_t *)(payload_base + e_lfanew + 0x34)
```

and tail-jumps to `entry` with the seeded register/frame state (below).

**Why this is system-independent:**

- RVAs are stored in the binary itself, and with the fixed base `VA = base + RVA`
  is identical on every machine;
- the payload's structure (its `e_lfanew`, section table, import and relocation
  directories) is read from the payload itself at run time;
- the two patch sites are fixed VAs inside the target application
  (`ImageBase 0x400000`, no ASLR), and every write is guarded by a byte
  fingerprint — a build that differs is skipped, never patched blind.

### Finding APIs with no import table

The program must not depend on anyone's import table, so the few kernel32
functions it calls are found by walking the PEB — and that same resolver is
reused later for `user32`:

```
 fs:[0x30] ──► PEB
                 └─ +0x0C  Ldr ──► PEB_LDR_DATA
                                    └─ +0x14  InMemoryOrderModuleList (circular)
       walk Flink until back at the head; the cursor points at entry+0x08:
              +0x10   DllBase
              +0x24   BaseDllName.Length  (bytes)
              +0x28   BaseDllName.Buffer  (UTF-16)

   match "kernel32.dll": 12 UTF-16 chars compare case-folded ──► DllBase

   inside a module: NT headers + 0x78 = export directory
              +0x18   NumberOfNames
              +0x1C   AddressOfFunctions      (RVAs)
              +0x20   AddressOfNames          (name RVAs)
              +0x24   AddressOfNameOrdinals   (WORDs)
   scan the name table with an exact compare ──► AddressOfFunctions[ordinal]
```

`host.cpp` uses it for its kernel32 set (`CreateFileA`, `WriteFile`,
`CloseHandle`, `GetStdHandle`, `GetModuleFileNameA`,
`SetUnhandledExceptionFilter`, `SetProcessDEPPolicy`, `ExitProcess`, and
`VirtualQuery`), and `nopass.cpp` resolves its own set the same way — plus
`user32.dll`, loaded on demand if it is not mapped yet.

### The decompressor

The packed blob expands with an aPLib-style LZ77 variant, reproduced 1:1
including its bit reader. Bits arrive through a small queue
(`add dl,dl` / `jne skip` / `mov dl,[src++]` / `adc dl,dl`): the queue holds the
next seven bits with a **sentinel 1 in bit 0**, so it cannot decay to zero
before eight bits have been consumed.

| token | meaning |
|---|---|
| `0` | **literal** — copy the next input byte; resets the distance bias |
| `10` | **long match** — encoded distance (or repeat) + length |
| `110` | **short copy** — one byte `b`: distance `b >> 1`, length `2 + (b & 1)`; `b >> 1 == 0` is the **end marker** |
| `111` + 4 bits | distance `1..15` — copy one byte; an all-zero distance emits a literal `0x00` |

Long matches carry a bias state (`2` right after a literal, `1` afterwards): the
distance value is read with a value+stop-bit loop (`v = v*2 + bit` until a stop
bit), then `v -= bias`. `v == 0` means "repeat the last distance"; otherwise the
distance is `((v − 1) << 8) | next input byte`. The copy length uses the same
value+stop-bit loop, with the exact length tweaks of the original: `+1` for
distances ≥ 32000, `+1` for ≥ 1280, and `+2` for < 128. The very first output
byte is copied literally (the stream's seed byte).

### The pointer fix-up pass

After decompression the image still carries the packer's pointer form, so one
linear pass restores it (scan budget `size − 5`, exactly as compiled):

- at `E8`/`E9` (call/jmp rel32): the 32-bit operand is decreased by the
  instruction's position, the cursor advances 5 bytes, and the budget is
  charged 4 extra steps;
- at `FF 25` (jmp [disp32]): the operand is decreased by a running counter that
  itself steps by −4 per slot (two's-complement: 0, −4, −8, …); cursor +6,
  budget −5;
- anywhere else: cursor +1.

The loop ends when the budget runs out.

### Relocations

The loader reads the payload's own relocation directory (`DataDirectory[5]`)
and iterates its `IMAGE_BASE_RELOCATION` blocks (page RVA + block size, then
2-byte entries, terminated by a zero page RVA). Only type `3` (HIGHLOW) is
processed: the dword at `payload + page_rva + (entry & 0xFFF)` gets `delta`
added, where `delta = 0x40C000 − the payload's declared ImageBase` — exactly
`0xC000` in this layout.

### Import resolution

The payload's import descriptors (20 bytes each) are walked in order:

1. `Name` (descriptor `+0xC`) points at the DLL name inside the payload image;
2. the module is fetched with `GetModuleHandleA`, falling back to
   `LoadLibraryA`;
3. the thunk source is `OriginalFirstThunk` (`+0x0`), or `FirstThunk` (`+0x10`)
   when the OFT is missing;
4. each thunk is either an ordinal (`bit 31` set — resolved with the ordinal as
   the second argument) or a name RVA — `+2` skips the hint WORD so
   `GetProcAddress` sees the plain name;
5. the resolved address is stored into the `FirstThunk` slot.

Those three APIs are not resolved again: they are read from the **loader's own
IAT slots** (`0x294E7C` / `0x294E80` / `0x294E88`), which the OS has already
filled while mapping this image — the merged exe carries the container's real
import table. 12 DLLs / 533 functions end up resolved.

### The hand-off (tail-jump)

The payload's startup code expects an exact register and stack state, so the
loader seeds it with hand-written assembly, like the original:

- `esi` = payload base, `ebp` = loader base, `eax` = payload entry,
  `ebx` = relocation delta, `ecx` = frame slot (0);
- five dwords are pushed — current `esp`, the frame value, the literal
  `0x371858` (the original's fake return slot), loader base, payload base —
  then `jmp eax`.

Nothing after that belongs to us: the payload is in charge.

### No-password module — `nopass.cpp`

#### Arming the hook

`host.cpp` resolves `kernel32!ExitProcess` through the PEB and passes it to
`lj_nopass_install`, which:

1. resolves the module's own API set up front, while the environment is clean;
2. saves the first **5 bytes** of the real `ExitProcess`;
3. writes a 5-byte `jmp` (`E9 rel32`, `rel = lj_np_exit − (ExitProcess + 5)`)
   to its own `lj_np_exit`;
4. toggles the page to `PAGE_EXECUTE_READWRITE` for the write with
   `VirtualProtect`, then restores the previous protection;
5. flushes the instruction cache (`FlushInstructionCache` with the pseudo-handle
   −1).

Why hook `ExitProcess` at all? Because the payload's own exit is a perfectly
timed, deterministic signal: it happens right after the child process was
spawned — exactly when the watcher should start.

#### Finding the child

`np_watch` polls a Toolhelp process snapshot (up to ~25 s) and matches on two
fields of `PROCESSENTRY32` (x86 layout):

| offset | field | test |
|---|---|---|
| `0x08` | `th32ProcessID` | the candidate's pid |
| `0x18` | `th32ParentProcessID` | must equal our pid |
| `0x24` | `szExeFile` | image name — case-insensitive match |

The matching pid is then opened with `PROCESS_VM_OPERATION | VM_READ |
VM_WRITE | QUERY_INFORMATION`, retrying while the app is still initializing, so
the two patch sites become writable.

#### The two patch sites

The app decrypts its login code in memory while starting, so the watcher polls
the two known locations (up to ~40 s, 100 ms apart) and treats each site
independently:

| site | fingerprint read at | fingerprint prefix (meaning) | original | patched |
|---|---|---|---|---|
| 1 | `0x40229B` (11 bytes) | `mov edx,[esp+8]; xor ecx,ecx; call 0x405120` | `0x4022A6`: `0F 85 B0 00 00 00` | `90 90 90 90 90 90` |
| 2 | `0x4022F1` (14 bytes) | `push [esp+0xC]; mov edx,[esp+4]; pop ecx; call 0x405120` | `0x4022FF`: `75 59` | `EB 59` |

Effect: submitting an empty field can no longer abort the login, and the
"accepted" continuation is taken unconditionally. Each write happens **only**
when the prefix fingerprint matches the expected build — otherwise that site is
left alone; nothing is ever written blind. (Fixed VAs: the target application
carries `ImageBase 0x400000` and no ASLR.)

#### Dismissing the dialogs

While the patches settle — and for as long as the app shows windows — the
watcher enumerates the child's top-level windows (filtered by
`GetWindowThreadProcessId`) and handles two of them:

- **license dialog** — window class `#32770` with the app's title: the first
  child window of class `Button` receives a `BM_CLICK` (`0x00F5`) through
  `PostMessageA`;
- **password prompt** — window class `InputRequester`: the same button
  treatment; OK is pressed with the field left empty, and the patched branches
  make that pass.

A click is re-issued if the dialog is still around ~3 s later; the loop ends
once both patches are in place, the password prompt has been handled and the
windows stay quiet (~3 s), or after ~30 s without any dialog at all.

## Build

Requirements:

- Python with `ziglang` — `pip install ziglang`
- The original loader executable in the **grandparent** directory (`..\..`) —
  the merge step reuses its container layout verbatim.

One-click: double-click **`build.bat`**. Manually:

```
python -m ziglang c++ -O2 -target x86-windows-gnu -nostdlib -fno-stack-protector -fno-exceptions -fno-rtti -fno-threadsafe-statics -DLJ_NO_LIBC -Wl,--entry,entry -Wl,--image-base=0x400000 -Wl,/Brepro -o _build\ours.exe host.cpp loader.cpp nopass.cpp
python merger.py
```

The build is deterministic (`-Wl,/Brepro`): rebuilding with these commands
reproduces `loader-nopass.exe` byte-for-byte.

## Run

Put `loader-nopass.exe` next to the target application's main executable and run
it. Sample run:

```
loader reconstruction (merged layout) - module base is 0x400000
addr0: state=0x00010000
running: XOR stages -> decompress -> fix-ups -> relocations -> imports
transferring control to the payload at 0x40C000...
```

## Notes

- The two patch sites are tied to one specific application build — sha256
  `8eaa97b3ed8ea994e3909fe48c1f27daa6b5c85b3cb7e1445b867ba09617c226`. Other
  builds are safely skipped (fingerprint check).
- **Nothing on disk is modified** — all logic is in memory only.
- The watcher only ever touches the child process the payload itself spawned;
  other running instances are never touched.
- `loader-nopass.exe` sha256:
  `8ada43f93fcc572080283b3a19ac4b8f3afcda0b423a1252a3a3ee3d4fa6be73`
