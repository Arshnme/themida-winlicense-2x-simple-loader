# How it was built — from zero to the working loader

This repository is the C++ edition of a program with two jobs:

1. **Reproduce the unpacking chain** of a packed container executable around a
   protected application — byte-for-byte, without ever executing the
   container's own stub;
2. **Remove the application's startup password gate** at run time, in memory
   only.

`README.md` documents *what it is and how it works*. This document is the build
story: **how every number in the sources was found, what was written in which
order, and how each piece was proven correct** — from the first disassembly to
the deterministic, hash-recorded build.

Every step below is anchored to artifacts that still exist in the project:
analysis dumps, scripts, verification logs and hashes.

Three honest notes before we start:

- **Nothing on disk is ever modified.** Every patch happens in the live memory
  of the processes; the container file and the application files are untouched.
- **"Bypassing the protector" here means: its stub is never executed.** We
  implemented the same transformations ourselves, with code that was
  *machine-verified byte-for-byte* against the original stages — not a guess,
  not a blind patch.
- **What exactly is and is not bypassed** is spelled out in section 11: the
  application's own password gate is neutralized; the framework's license-file
  check stays exactly where it is.

## The work at a glance

```
 ┌───────────────┐   ┌────────────────────┐   ┌───────────────────┐   ┌────────────────┐
 │ 1 · recon     │──►│ 2 · map the stages │──►│ 3 · re-implement  │──►│ 4 · verify     │
 │ hashes · PE   │   │ locations · keys   │   │ the chain (C/C++) │   │ byte-exact     │
 └───────────────┘   └────────────────────┘   └───────────────────┘   └────────────────┘
                                                             │
                                                             ▼
 ┌───────────────────────────┐   ┌────────────────────────┐   ┌──────────────────┐
 │ 5 · merged-layout build   │──►│ 6 · no-password module │──►│ 7 · live tests   │
 │ our exe *is* the layout   │   │ discovery → hook →     │   │ end-to-end runs  │
 │ of the container          │   │ patcher → watcher      │   │ + recorded hashes │
 └───────────────────────────┘   └────────────────────────┘   └──────────────────┘
```

Chronology of the project (real dates):

| phase | when | what came out of it |
|---|---|---|
| identification + deep static analysis | Nov 29 | evidence dumps (post-unpack memory image, extracted payload image, string map), full analysis docs |
| reconstruction + verification | Dec 1 | `loader.c`, then `loader.cpp`; verification checks all green; self-verifying dry build |
| merged-layout build | Dec 2 | the exe that *is* the container layout (`merger.py`), end-to-end equal behaviour |
| no-password module | Dec 2 | discovery chain → live patch test → hook + watcher → `nopass.cpp` (C first, then C++) |
| this repository | Dec 10 | the C++ edition committed to this repository |

## 1 — What we started from

Two executables and a goal.

**The container.** A release build of a "loader" around the application:

| property | value |
|---|---|
| file size | 1,146,880 bytes |
| sha256 | `4f544bcdbf4d0cdc1c2184281a41918629d160a6c2043805afa6420789060537` |
| structure | outer protector layer + a **custom unpacking stub** + payload |
| visible result | running it starts the app and exits cleanly |

**The payload** inside it — a complete startup image:

| property | value |
|---|---|
| decompressed size | 2,641,920 bytes (pre-relocation image) |
| sha256 | `4a98c3b11acec87648b26fa2cb9936fc1b41caeddce9fd26a935b82e595ba9f0` |
| shape | 16 sections, 110 `EP_*` exports, 12 DLL / 533 imports |
| entry point | RVA `0x26CFA2` |

**The application** the payload launches (a child process):

| property | value |
|---|---|
| file size | 3,311,104 bytes |
| sha256 | `8eaa97b3ed8ea994e3909fe48c1f27daa6b5c85b3cb7e1445b867ba09617c226` |
| `ImageBase` | `0x400000` — **no ASLR** (`DllCharacteristics = 0`), so every absolute address is identical on every run and every machine |
| size of image | `0x792000` |
| protection | Themida/WinLicense-class framework (license file + HWID binding) **plus** the application's own startup password dialog |

The plan that followed from this:

- **for the loader:** don't fight the protector (that's a different, deeper job)
  — instead, reproduce the custom stub's work exactly: decrypt → decompress →
  fix pointers → relocate → resolve imports → hand over. If every stage is
  byte-exact, the payload can never tell the difference.
- **for the password:** the login logic lives in the application's own code,
  not in the framework — two conditional jumps to neutralize, in memory.

## 2 — How every address was found

This is the question all of the constants in the sources answer. Three
independent methods were used, and they cross-check each other:

### 2.1 Static mapping (`pefile` + `capstone`)

- PE header/section/import mapping: where the code regions are, what the entry
  point is, which sections are packed.
- Pattern hunting in the disassembly for the self-decrypting loops:
  `mov edx, imm32` followed by `xor [reg], dl` — that pattern revealed the XOR
  regions and their block lengths.
- Region lengths are *exact* (1491 / 678 / 505 bytes and the `0xDB508` blob),
  taken from the stub's own counters — and all three code regions end at the
  same RVA (`0x371857`), right before the protector watermark strings.

### 2.2 Reference execution in an isolated CPU emulator (`unicorn`)

The stub was **executed** — not on the host, but in a CPU emulator with the
image mapped, a fake TEB/PEB, a hooked import table and 533 API stubs. This is
the "absolute truth" layer: whatever the emulator produced, our
re-implementation had to produce too. One example of what it told us — the
registers at the very moment control entered the blob loop:

```
eax = 0xD0B59863   ← the dword XOR key
edx = 0x695D2F     ← the blob's virtual address (RVA 0x295D2F)
ecx = 0x36D42      ← dword count = 898,312 / 4
```

…i.e. the stub *itself* confirms: "dword by dword, with a full 32-bit key,
`len >> 2` dwords only". Emulation also produced the reference dumps:

| artifact | size | sha256 |
|---|---|---|
| post-unpack loader memory image | 3,620,864 | `8b67660418c3f2a0c8251d4ad932fc2dfd6ae2b77d6c8e506faef3fde5ed388e` |
| extracted payload image | 2,641,920 | `4a98c3b1…9f0` |
| string map of the payload | — | 11,687 ASCII/UTF-16 strings |

### 2.3 Runtime probes (`CreateProcess` suspended + `GetLastError`/window watching)

Small probe programs started candidate builds, watched them and reported the
first failure. This is how the **six environment requirements** of the payload
were discovered — each one appeared as a concrete, reproducible symptom first
(see section 6).

### 2.4 From RVA to file offset

Reading a region on disk needs the section table: the file offset is
`PointerToRawData + (RVA − VirtualAddress)` for the section that contains the
RVA. The Python port of the whole chain does exactly this,
and its output is the cross-check for everything else: payload
`4a98c3b1…`, and the post-relocation image hash.

### The result: the complete stage map

All addresses are RVAs in the container image (`ImageBase 0x400000`):

| stage | code RVA | operation | region | key / parameter |
|---|---|---|---|---|
| 1 | `0x371238` | base finder (`pop ebp` / `sub`) | `0x371284` + 1491 B | XOR byte `0x33` (immediate `0x08C1CD33`) |
| 2a | `0x371288` | pick destination | section[4] (`VA 0xC000`, VSize `0x285000`) | hard-coded index — header skip `4 × 0x28` |
| 2b | `0x3712C6` | decrypt packed blob in place | `0x295D2F` + `0xDB508` B | XOR dword `0xD0B59863` |
| 2c | `0x37132D` | decompress into destination | returns size in EAX | aPLib-style LZ77 |
| 2d | `0x371343` | pointer fix-ups | whole image | `E8/E9 -= pos`; `FF25 -= counter` (−4 step) |
| 3a | `0x371574` | decrypt PE-loader block | `0x3715B1` + 678 B | XOR byte `0x78` (immediate `0x854C2278`) |
| 3b | `0x3715B5` | HIGHLOW relocations | payload reloc dir (DD[5]) | delta = actual − declared `ImageBase` (`+0xC000`) |
| 4a | `0x37163B` | decrypt resolver block | `0x37165E` + 505 B | XOR byte `0xE1` (immediate `0xC059F0E1`) |
| 4b | `0x371662` | resolve imports | payload import dir (DD[1]) | via the loader's own thunks at `+0x294E7C/E80/E88` |
| 5 | `0x37173D` | seed frame, `jmp` to payload EP | `payload + e_lfanew + 0x28` | pushes `esp`, `[0]`, RVA `0x371858`, `ebp`, `esi` |

## 3 — Re-implementing the five stages

Each stage was first understood as *a machine* (inputs, outputs, edge cases),
then written as plain C/C++ with no runtime, then verified against the
reference (section 4). The details that mattered — the ones that make hashes
match or not match:

**Stage 1 — the first decrypt.** A byte-XOR over a 1491-byte region. The key
sits in the *low byte* of a full 32-bit immediate (`0x08C1CD33`, so the key is
`0x33`) — a deliberate obfuscation style that repeats for both other regions.
The whole tail of the code is layered this way: the stage-2 block under `0x33`,
the PE-loader block **additionally** under `0x78`, the resolver block
**additionally** under `0xE1`.

**Stage 2a — the destination.** The stub picks section 4 by a hard-coded index
(`skip = 4 × 0x28` bytes of section table), `VA = 0xC000`, so with base
`0x400000` the payload lands at `0x40C000`.

**Stage 2b — the blob.** `xor_dwords` XORs **whole dwords only**:

```c
uint32_t n = len >> 2;          /* trailing bytes (< 4) are left untouched */
while (n--) *p++ ^= key;
```

That `len >> 2` subtlety — plus the full 32-bit key (not just its low byte) —
is exactly the kind of detail that decides whether the final hash matches.

**Stage 2c — the decompressor.** An aPLib-style LZ77 variant, rebuilt 1:1
including its bit-reading queue (`add dl,dl` / `jne` / `mov dl,[esi]` /
`inc esi` / `adc dl,dl`) whose **sentinel bit in bit 0** keeps it from decaying
to zero before eight bits are consumed. The token set:

| bits | meaning |
|---|---|
| `0` | literal byte; resets the distance bias |
| `10` | long match/repeat: distance value (value+stop-bit loop), or "repeat last distance" when `v − bias == 0` |
| `110` | short copy: one byte `b` → distance `b >> 1`, length `2 + (b & 1)`; `b >> 1 == 0` = **end of stream** |
| `111xxxx` | 4-bit distance copy; an **all-zero distance emits a literal `0x00`**, not a copy |

The exact quirks reproduced on purpose:

- bias state `2` → `1` (`v -= state`) after the first match;
- the repeat form reuses the last *long* distance, which the encoder never
  emits before a match exists;
- length adjustments tied to distance bands: `+1` for `≥ 32000`, `+1` for
  `≥ 1280`, `+2` for `< 128`;
- the first output byte is a literal seed byte.

Output: **2,641,920 bytes** at `0x40C000` — the payload image.

**Stage 2d — the pointer fix-up pass.** A linear scan over the whole image
with a scan budget exactly as compiled (`size − 5`, with 4-unit extra charges
for `E8/E9` hits and 5-unit charges for `FF25` hits):

- `E8`/`E9` (call/jmp rel32): operand `-= position of the instruction`;
- `FF 25` (jmp [disp32]): operand `-= counter`, where the counter steps `−4`
  per hit (two's-complement: 0, −4, −8, …).

**Stage 3 — relocations.** Decrypt the PE-loader block (`0x78`), then walk the
payload's relocation directory: only **type 3 (HIGHLOW)** entries,
`dword += delta` at `payload + page_rva + (entry & 0xFFF)`, terminated by a
zero page RVA.

The delta is computed **from the payload's own header**:

```
delta = 0x40C000 − (payload's declared ImageBase)
```

That "its own header" cost us one real bug: the first implementation read the
*loader's* `e_lfanew` instead of the payload's (the original does
`mov esi,[eax+0x3c]` with `esi` = payload base). The verification build localized the
resulting difference to payload offset `0x1002` — one-line fix, then all
stages were byte-identical (section 5).

**Stage 4 — imports.** Decrypt the resolver block (`0xE1`), then walk the
payload's 20-byte import descriptors:

- DLL name at `desc + 0xC`, loaded via `GetModuleHandleA` → fallback
  `LoadLibraryA`;
- thunk source: `OriginalFirstThunk` (`+0x0`), or `FirstThunk` (`+0x10`) when
  the OFT is zero (this payload is FirstThunk-only — confirmed at run time);
- ordinal thunks (`bit 31`) resolved by ordinal; name thunks at `img + thunk + 2`
  (`+2` skips the hint WORD before the name string);
- results written into the `FirstThunk` slots.

The three APIs above are not imported by our code: they are read from **the
container's own IAT slots** (`0x294E7C` / `0x294E80` / `0x294E88`), which the OS
has already filled while mapping the image. Total: **12 DLLs / 533 functions**
— the same numbers the original produced.

**Stage 5 — the hand-off.** The payload expects an exact register and stack
state, so the jump is hand-written assembly:

```
esi = payload base      ebp = loader base       eax = payload entry
ebx = relocation delta  ecx = frame slot value (0)
push esp · push frame0 · push 0x00371858 · push ebp · push esi · jmp eax
```

Two discoveries here, both by experiment:

- the pushed literal `0x371858` is a **bare RVA**, a base-0 convention left
  over from the packer's build — reproduced as-is;
- the frame slot that the original filled from `dword ptr ds:[0]` must be
  **0** in this environment: a probe showed address 0 is `MEM_FREE`
  (`state=0x00010000`), so the read yields zero — and *only* zero keeps the
  payload's startup path on the exact original behaviour (substitutes —
  including the MZ dword — sent it down a different internal path after it had
  started the app).

### Quirks and decoys worth knowing about

A list that cost time to learn and that the code reproduces faithfully:

1. **Decoy byte splices** at block boundaries (`0x37125A`, `0x371284/86`,
   `0x3715B1–B4`, `0x37165E–61`, `0x371634–37`) — code-looking junk that is
   never executed.
2. **Decoy import table** (11 functions, including a VB6 `_CIcos` entry);
   everything real is resolved dynamically at run time.
3. **Keys hidden in `dl`** of full immediates (`0x08C1CD33` → key `0x33`,
   `0x854C2278` → `0x78`, `0xC059F0E1` → `0xE1`).
4. **A self-cancelling decoy** in the fix-up prologue: `xor edx,0x186a760a`
   applied twice.
5. **Hard-coded section index 4** for the destination.
6. **Fix-up budget quirk:** the last few bytes of the image are never scanned
   (reproduced exactly).

## 4 — Proving the decompressor (three-way + a token census)

The decompressor was the hardest part, so it was verified three independent
ways:

1. our C implementation, run on the on-disk blob;
2. a Python port of the same logic;
3. the **original machine code itself**, running in the isolated emulator.

All three produced identical output: 2,641,920 bytes, sha256 `4a98c3b1…`.

Then a **token census** over the whole stream proved that every branch —
including the rare ones — was actually exercised:

| token class | count |
|---|---|
| literal bytes | 370,477 |
| long/repeat headers (`10` tokens) | 185,543 |
| repeat-distance uses | 48,596 |
| matches with dist < 128 | 23,071 |
| matches with 128 ≤ dist < 1280 | 48,660 |
| matches with 1280 ≤ dist < 32000 | 54,343 |
| matches with dist ≥ 32000 | 10,873 |
| short copies (`110`) | 27,393 |
| 4-bit tokens (`111x`) | 47,161 (plus 4,128 zero-distance `0x00` emissions) |
| **end markers** | exactly **1** |

## 5 — The verification build, and the bug it caught

Correctness here cannot be eyeballed, so verification was built as a *program*,
before it was a product:

- a verification build maps the container the way Windows would, patches its IAT
  thunks to the real API functions, runs the reconstructed chain — and
  **refuses to transfer control to the payload** (verified builds physically
  stop before the jump; the dry switch also captures the three intermediate
  stage images with a heap stub that only exists in verification builds);
- a self-verifying executable prints the five checks, so the chain can be
  validated by a third party **without ever running the payload**:

```
CHECK 1  decompressed image == reference file .... IDENTICAL (2,641,920 bytes)
CHECK 2  sha256(after fix-ups) ................... [MATCH]
CHECK 3  imports to resolve ...................... 12 DLLs / 533 functions
CHECK 4  relocation entries applied .............. 36,169
CHECK 5  payload entry point (NOT executed) ...... RVA 0x26cfa2
OVERALL: ALL CHECKS PASSED
```

**The bug this caught:** the relocation delta was first computed from the
loader's header instead of the payload's. Byte-comparing the captured stage
image against the reference localized the single difference to payload offset
`0x1002`; after the one-line fix, every stage matched byte-for-byte. This is
exactly what a verification build is for.

**Fix-up accounting.** The pass was audited numerically: 48,080 `E8/E9` sites
and 1,382 `FF25` sites were detected; 177,590 operand bytes changed — and
**every changed byte fell inside a detected operand window (0 outside)**. The
pass is fully accounted for.

**Relocation accounting.** Against the emulator's post-unpack memory image:
20,358 aligned dwords show exactly the `+0xC000` delta. The remaining
differences — 2,219 bytes in localized bands — were each explained as capture
side-effects of that older dump (RTL data written when the payload's runtime
had briefly executed during capture, and stub addresses the emulator had put
into the IAT), never as reconstruction errors.

## 6 — Why the final exe *is* the container layout

The first versions tried to be a *host*: map the container image from a file
and run the chain on it. That works for verifying structure — but the payload
is sensitive to the exact environment, and a normal host cannot provide it.
The final architecture inverts the idea: **our exe carries the container's
headers and sections verbatim and appends our code to them** — so when Windows
loads our file, the process *is* the original layout.

The six requirements the payload actually checks (all discovered empirically —
each one first appeared as a symptom):

| requirement | why | symptom when wrong |
|---|---|---|
| load base `0x400000` | delta must be exactly `0xC000` | addresses drift; payload faults |
| destination `0x40C000` | section 4 of the original layout | chain output in the wrong place |
| code pages **RWX** | the original's sections are all RWX | `0xC0000005` right at the hand-off jump |
| **contiguous** section table | Windows rejects gaps in the section table | process creation fails with `ERROR_BAD_EXE_FORMAT` (193) |
| registers `esi/ebp/eax/ebx` at the jump | payload dereferences `[esi+…]`, `[ebp+…]`, `[ebx+…]` immediately | crash in the payload's first instructions |
| frame slot `[1] == 0` | the original's `dword ptr ds:[0]` read yields 0 here | payload starts the app, then takes a broken path |

The DEP story belongs here too: the first merged build crashed *at* the
hand-off with an access violation — the linker had set `NXCOMPAT`, so the
mapped image was plain `PAGE_READWRITE`. Probes confirmed: plain RW → access
violation; RWX → works; clearing the PE `NXCOMPAT` flag → works. The original
container has `DllCharacteristics 0x0000` and RWX sections everywhere — the
merged build now mirrors exactly that.

### `merger.py` — the build step that assembles the exe

Real numbers from one session (base build):

- inputs: container 1,146,880 B + our compiled code 10,240 B (`EP 0x1240`,
  6 sections);
- **shift** = `0x374000 − first section VA` → our sections are placed
  immediately after the container's image, contiguous (`VA 0x374000+`);
- our own `.reloc` table is parsed and every HIGHLOW target gets `+shift`
  (**163 dwords** in the base build, 306 in the no-password build) — our
  pointers stay valid after the move;
- section raw data is appended (aligned to `FileAlignment = 0x1000`), new
  40-byte section headers are written (a name like `/4` is rewritten to `.z4`),
  and the header fields are patched:

| field | before | after | why |
|---|---|---|---|
| `NumberOfSections` | 6 | 12 | 6 container + 6 ours |
| `AddressOfEntryPoint` | `0x371238` | `0x374240` | execution starts in **our** code |
| `SizeOfImage` | `0x374000` | `0x37B000` | image grew |
| `CheckSum` | `0xCBDD` | 0 | invalid after the merge; zeroed |
| the 6 original sections | — | **untouched, byte-for-byte** | the payload's environment must be identical |

The appended sections: `.text` @ `0x374000` (host + loader + no-password),
`.rdata` @ `0x376000`, `.buildid` @ `0x377000`, `.data` @ `0x378000`,
`.reloc` @ `0x379000`, `.z4` @ `0x37A000`. `merger.py` prints the summary:

```
loader-complete.exe: EP=0x374240 SizeOfImage=0x37b000 sections=12 reloc_fixed=163 size=1171456
```

**The result in one sentence:** when this exe runs, the process memory *is* the
container layout (same headers, same sections, same import table the OS
resolves), the entry point is our code, and the container's own stub — together
with everything the outer protector layer arranged for it — is **never
executed**.

## 7 — Freestanding rules: no CRT, no imports

Two hard constraints shaped the C++ sources:

1. **Our code must add no imports** — the merged image's import table must
   remain exactly the container's (that is what fills the IAT slots at
   `0x294E7C/E80/E88` the chain reads).
2. **No C/C++ runtime** — no CRT startup, no heap (except in verification
   builds), no exceptions/RTTI.

So everything is manual:

- **kernel32 is found through the PEB**: `fs:[0x30]` → `Ldr` → the
  `InMemoryOrderModuleList` walk → `DllBase +0x10`,
  `BaseDllName.Length +0x24`, `BaseDllName.Buffer +0x28` (those offsets
  relative to the list cursor cost a debugging round the first time — with
  wrong offsets the program produced nothing at all, not even its trace);
- **exports are resolved by name scan** of the export directory
  (`e_lfanew +0x78` → `+0x18/0x1C/0x20/0x24` fields);
- 9 kernel32 functions cover the whole product (`CreateFileA`, `WriteFile`,
  `CloseHandle`, `GetStdHandle`, `GetModuleFileNameA`, `SetUnhandledExceptionFilter`,
  `SetProcessDEPPolicy`, `ExitProcess`, `VirtualQuery`);
- `memcpy`/`memset` are local; logging and the crash filter are local.

The crash filter deserves a mention: it prints exception code, faulting
address, access type, bad address, all registers and the top of the stack —
and in practice it was the tool that turned "the payload crashes" into exact
one-line diagnoses.

Build flags, each with a reason:

| flag | why |
|---|---|
| `-target x86-windows-gnu` | 32-bit, same world as the original |
| `-nostdlib` | no CRT (the exe must stay import-light and self-contained) |
| `-fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-stack-protector` | no runtime infrastructure, smaller and cleaner code |
| `-DLJ_NO_LIBC` | use our own `memcpy`/`memset` |
| `-Wl,--entry,entry` | entry = our `entry()` in `host.cpp` |
| `-Wl,--image-base=0x400000` | same ImageBase as the container; link-time addresses line up |
| `-Wl,/Brepro` | **reproducible link**: same source + same path ⇒ same bytes (verified twice) |

Two builds come out of `build.bat`: the full one and a **dry** one
that stops before the payload jump (built with an extra compile-time switch) — the verification product.

## 8 — The no-password module: from "where is the password?" to PASS

This part starts as a *question*, not as code: the application shows a splash,
then a password prompt (`Password prompt`, window class `InputRequester`), and
on the wrong input it silently exits. The question was where the decision
lives.

### 8.1 The four layers involved

```
 layer 1   this exe (loader-nopass.exe)
             mapped at 0x400000, EP 0x374240 → host → the five stages → hand-off
 layer 2   the payload (runs in our process)
             shows its window, starts the app as a child, exits → our hook catches it
 layer 3   the app (child process) — protected by Themida/WinLicense
             license-file check (framework)  +  its own startup password dialog
 layer 4   the app's login code (decrypted lazily, page by page, at run time)
             dialog → compare → two conditional jumps → accept or leave
```

### 8.2 The failed hypothesis — and the pivot that made the project work

The first idea was the obvious one: find the password string in the child's
memory. A full memory scan (`VirtualQueryEx` walk) was run with several
needles:

- `InputRequester` → found (both UTF-16 and ANSI forms — module and heap
  copies);
- the **password itself → zero hits**, in any encoding.

Strategic conclusion: the password is never in plaintext; hunting it is a dead
end. The goal was redefined: **target the result of the comparison, not the
secret**. The final product never knows the password, never types it, never
reads it.

### 8.3 The nine-step discovery chain (exactly what was run, in order)

1. **Identify the app.** `ImageBase 0x400000`, `SizeOfImage 0x792000`, no ASLR
   (fixed absolute addresses — this is what makes fixed-VA patching possible),
   sha256 `8eaa97b3…`.
2. **Window recon.** Run the chain, find the child by ppid, enumerate every
   window and control. Output (real log): the password dialog class
   `InputRequester`, title `Password prompt`, an `Edit` control and a
   `Button` `OK` with control id **1000**; the license notice is a standard
   `#32770` dialog. These became the watcher's identification keys.
3. **Memory scan** — see 8.2: `InputRequester` found, password 0 hits.
   *Strategy fixed.*
4. **WndProc from outside, then dump the decrypted code.**
   `GetWindowLongPtr` from another process is denied — but
   `GetClassLongPtrW(hwnd, GCLP_WNDPROC = -24)` is allowed (class info is in
   shared space). Result: `WndProc = 0x408EB4`. Then `OpenProcess(0x410)` +
   `ReadProcessMemory` captured three **live** regions:
   `0x408EB4+0x1800` (the dialog WndProc), `0x402000+0x700` (the login
   region), `0x405100+0x60` (the string-compare routine).
   This was the second "unpack moment" of the project: the protection
   decrypts pages lazily, and by the time the dialog is on screen, the login
   code is plaintext in that process's memory. Before that moment, every
   disk-based attempt returned ciphertext only.
5. **Disassemble the WndProc.** The OK handler only reads the text from a
   global `Edit` handle (`0x418130`), copies it into the app's structure and
   destroys the dialog. *The decision is not in the dialog.* It must be in the
   caller, after the dialog returns.
6. **Hunt the call site.** Jump-target formula for `E8 rel32`:
   `target = addr(E8) + 5 + rel32`. Scanning the whole image for calls to the
   dialog routine: **exactly one caller** — at `0x40228C`. That call site is
   the login routine.
7. **Disassemble the login routine.** Two compares through the string-equality
   helper at `0x405120`, each followed by one conditional jump:

   | site | instruction | goes to | meaning |
   |---|---|---|---|
   | `0x4022A6` | `jne 0x40235C` | `push 0; call 0x401FBA` | **empty text → leave** |
   | `0x4022FF` | `jne 0x40235A` | `jmp 0x402366` | accepted continuation |
   | — | — | `0x402350: push 0; call 0x401FBA` | the reject path |

   The helper itself turned out to be a simple UTF-16 string compare with one
   useful quirk: a `NULL` pointer is replaced by the constant empty string at
   `0x417062` ("NULL == empty"), and it ends with `test eax,eax; ret` — the
   flags arrive at the caller, which is why a bare `jne` is the whole lock.

8. **Live patch test — before writing a single line of product code.**
   Against a running process: `OpenProcess(0x438)`; read both sites; write
   `0x4022A6: 0F 85 B0 00 00 00 → 90 90 90 90 90 90` and
   `0x4022FF: 75 59 → EB 59`; then click OK **with an empty text field**.
   Result: `child alive = True`. Hypothesis proven on hardware, not on paper.

9. **Integration.** The last question was timing: *when* should the tool do
   all this? The payload exits right after spawning the child — a perfectly
   deterministic moment. So the tool hooks `kernel32!ExitProcess` in its own
   process before the hand-off (section 8.5), and the watcher does steps 5–8
   automatically (8.6).

Final patch table, with why both sites are needed:

| address | original | patched | effect |
|---|---|---|---|
| `0x4022A6` | `0F 85 B0 00 00 00` | `90 90 90 90 90 90` | the empty-text early exit is neutralized — submitting nothing no longer aborts the login |
| `0x4022FF` | `75 59` | `EB 59` | the conditional jump becomes **unconditional**: the accepted continuation is taken whatever was entered |

- without patch 1: empty text → the app leaves immediately;
- without patch 2: wrong/empty input → the reject path;
- with both: the click on OK — which is all the watcher does — always lands the
  app on its accepted path.

### 8.4 Where every number of this module came from

| address / value | found by | tool |
|---|---|---|
| `base 0x400000`, `SizeOfImage 0x792000` | PE headers on disk | `pefile` |
| `0x408EB4` (WndProc) | `GetClassLongPtrW(hwnd, -24)` from another process | window recon script |
| `0x408F69` (dialog routine) | inside the WndProc dump; confirmed by "single caller" | dump + call-site scan |
| — the caller: `0x40228C` (login routine) | full-image scan of `E8 rel32` targets | call-site scanner |
| `0x4022A6`, `0x4022FF` | disassembly of the login region (two `jne` after two `call`s) | `capstone` |
| `0x405120` (string compare) | from the login call sites; targeted dump | dump + disasm |
| `0x417062` (constant empty string) | inside the compare routine's disassembly | disasm |
| `0x418130` (Edit handle) | inside the WndProc disassembly | disasm |
| `InputRequester`, `#32770`, dialog title | window recon | window enumerator |
| control id `1000` (OK) | WndProc disassembly (`sub eax,0x3E8`) | disasm |
| the app's image name | `szExeFile` in the process snapshot | recon |
| `0x438` (OpenProcess rights) | documented `VM_*` flag sum — confirmed by test | docs + test |
| `TH32CS_SNAPPROCESS = 2`, `BM_CLICK = 0xF5`, `GCLP_WNDPROC = -24` | official WinAPI reference | — |

### 8.5 The `ExitProcess` hook (17 API resolves + a 5-byte jump)

- Before the hand-off, the module resolves its full API set up front —
  kernel32 plus user32 (loaded on demand if it is not already mapped) — *while
  the environment is still clean*.
- It saves the first **5 bytes** of `kernel32!ExitProcess` and writes
  `E9 rel32` to its own handler, with `rel = target − (ExitProcess + 5)`;
  `VirtualProtect` toggles the page to execute-read-write for the write and
  restores the old protection; the instruction cache is flushed.
- The jump lands on a `__stdcall` function with one argument — and here is the
  neat part: **`jmp` does not touch the stack**, so when the payload calls
  `ExitProcess(code)` (`push` + `call`), the argument is already sitting in the
  right place. The exit code arrives as our function's argument, for free.
- The handler restores the original bytes *first* (so `ExitProcess` can still
  be called from anywhere inside the watcher), runs the watcher, and finally
  calls the real `ExitProcess` with the payload's intended code.

### 8.6 The watcher — five engineering decisions

**Finding the child:** a Toolhelp snapshot is polled (up to ~25 s) and matched
on `th32ParentProcessID == our pid` **and** the image name. Parent-pid
matching is not a detail: in the end-to-end test a pre-existing instance of the
same app (pid 4592) was running the whole time — and was never touched. Only
our own child is ever opened.

**Opening it:** `OpenProcess(0x438)` =
`PROCESS_VM_OPERATION | VM_READ | VM_WRITE | QUERY_INFORMATION` — the minimum
needed to read fingerprints and write patches; retried while the child is
still initializing.

**The patch loop — and why it *waits*:** the protection decrypts code lazily,
page by page. The login routine is ciphertext until it is about to run. So the
tool cannot patch "early": it polls both sites (up to ~40 s, every 100 ms),
reads 17/16 bytes, and checks:

1. the **11/14-byte fingerprint prefix** before each branch — a lone `75 59`
   can appear anywhere, but `mov edx,[esp+8]; xor ecx,ecx; call 0x405120`
   immediately before it is unique to this point;
2. whether the site is **already patched** (idempotent — re-runs never
   double-write);
3. whether the write fully succeeded (`WriteProcessMemory` reports the byte
   count; a partial write is treated as failure).

Fingerprints never match ⇒ **nothing is written at those bytes**; the app
simply keeps its normal behaviour. Safe by default, by construction.

And no instruction-cache flush is needed in the child: the patch happens
*before* that code line ever executes — the login routine is sitting behind
the dialog, waiting. (The hook in *our* process did need a flush, because that
page had run before.)

**Dismissing the dialogs:** every ~150 ms the watcher enumerates top-level
windows, filters by `GetWindowThreadProcessId` (child only), and:

- license notice box (class `#32770`, the app's title): first child `Button` →
  `PostMessageA(BM_CLICK = 0x00F5)` — exactly what a user's click sends, so the
  app's own handler runs and closes it normally;
- password prompt (class `InputRequester`): same treatment, with the text
  field left empty (patched branches make that pass).

One hard-won lesson is baked into the code: a click sent too early, while the
dialog is still initializing, is simply lost — so each dialog gets a ~3-second
retry policy. The loop ends when both patches are in and the password dialog
has been handled and windows stay quiet (~3 s), or after ~30 s with no dialogs
at all. Total budget: ~75 s — several times the real need (~7 s), because
patience is cheaper than a race.

### 8.7 What is and is not bypassed (kept precise on purpose)

| subject | status | detail |
|---|---|---|
| the framework's **license-file check** | **not bypassed** | without its license file the app refuses to run (internal exception and immediate exit); the tool does not touch this — it's checked before we get involved, and is required |
| the license **notice box** | auto-acknowledged | it is an informational message box; clicking OK is exactly what a user does |
| the app's **password gate** | **this is what is bypassed** | the app's own login code — two conditional jumps, neutralized in memory at run time |
| the protection **engine** (encryption, anti-debug) | untouched | we never fight it; we only read the decrypted code it necessarily produces, and change two conditions in the *application's* code |
| anything on **disk** | untouched | container, application, license file — all unmodified |

The one-sentence version: *the tool removes the app-level password gate in
memory and answers its dialogs; the framework's license-file gate remains as it
is.*

## 9 — The final numbers

**The shipped executable (this repository's product):**

| property | value |
|---|---|
| our compiled code (`_build/ours.exe`) | 14,848 bytes · EP `0x1240` · 6 sections · 306 type-3 relocations |
| final `loader-nopass.exe` | **1,175,552 bytes** |
| final EP | `0x374240` (= `0x1240 + 0x373000`) |
| final sections | **12** (6 container + 6 ours) |
| final `SizeOfImage` | `0x37C000` |
| sha256 | `8ada43f93fcc572080283b3a19ac4b8f3afcda0b423a1252a3a3ee3d4fa6be73` |

**End-to-end run on the test machine (real report):**

| time | event |
|---|---|
| t+0.4 s | child process born |
| t+1.3 s | license notice box appears → clicked |
| t+3.7 s | password prompt appears — fingerprint checks had already landed the patches |
| t+4.2 s | password prompt clicked (empty field) and gone |
| t+7.1 s | loader exits |
| t+12.0 s | `VERDICT: PASS — app running with no password prompt` |

**Hashes of the whole lineage:**

| artifact | sha256 |
|---|---|
| container (input) | `4f544bcdbf4d0cdc1c2184281a41918629d160a6c2043805afa6420789060537` |
| payload image (reference) | `4a98c3b11acec87648b26fa2cb9936fc1b41caeddce9fd26a935b82e595ba9f0` |
| base chain build (C++) | `fd2d83ed6deeff5c0626ce59fac9d4677862ef73fddc9d833bfedcd45dcffde6` |
| base chain, dry/verify build | `a5b94678a3e43fb9eb75bb9f983684c7860b8c17bc2165ad7ef178753f396144` |
| base chain build (C, reference) | `ed557ee6faf41280fad6db436d7f6d3e6d5ab5df478a48188317f9269eb7457e` |
| **no-password build (C++, this repo)** | `8ada43f93fcc572080283b3a19ac4b8f3afcda0b423a1252a3a3ee3d4fa6be73` |
| no-password build (C, reference) | `43f69de49caaa6448ad8e4f809a6bd67c565aefa3e0157159cf456a422e40351` |
| the application (fingerprint target) | `8eaa97b3ed8ea994e3909fe48c1f27daa6b5c85b3cb7e1445b867ba09617c226` |

**Reproducibility:** `build.bat` twice in the same directory produces the
**same bytes** (`/Brepro`); the no-password hash above was obtained by two
independent rebuilds. Anyone with the same sources and toolchain gets exactly
this file — reproducibility itself is part of the proof.

## 10 — The tool and script inventory

Everything that was used along the way, grouped by job:

| job | tool / script | what it produced |
|---|---|---|
| identify | `pefile` scripts | headers, sections, entropy, import/export maps |
| disassemble | `capstone` scripts (`s2_disasm`, `s2_find_xor`) | the XOR loops, region lengths, the login routine |
| decrypt for reading | `s3_xor33.py`, the Python port of the whole chain | plaintext stage-2 code; payload reference hash `4a98c3b1…` |
| reference execution | isolated CPU emulator (`emu2.py`) | post-unpack memory image, payload image, register-level evidence |
| deep static (payload) | Ghidra on the fixed payload image | 10,459 functions identified; export/import/strings maps |
| inspect | read-only payload inspector (C and C++17) | independent header/section/import/reloc report — **reads only; never maps or runs anything** |
| verify chain | self-verifying build | CHECKs 1–5, all green, payload never executed |
| verify comments | strip-and-compare script | proof that the annotation pass changed **zero code tokens** |
| verify builds | binary-range diff script | proved two builds differ only in 16 bytes of debug metadata (all code bytes identical) |
| environment probes | `CreateProcess` probes (`nxprobe.c`, `tlprobe.c`-style) | the six environment requirements; the DEP/RWX fix |
| watch | process/window monitors | frees the timing and dialog evidence |
| password work | recon / memory-scan / get-WndProc / dump / disassemble / call-site / live-patch-test scripts | the nine-step discovery chain of section 8.3 |
| end-to-end | the e2e test | the PASS verdict and the timeline table |
| build | `zig` (toolchain), Python, `merger.py`, `build.bat` | the deterministic exe |

## 11 — Limits, stated honestly

- **Bound to one build.** Every patch site and fingerprint is tied to the
  application build with hash `8eaa97b3…`. Any other build: no fingerprint
  match, no writes — by design.
- **Only our own child is touched.** Parent-pid matching means even other
  running instances of the same app are invisible to the tool.
- **Memory only.** No file on disk — not the container, not the app, not the
  license file — is modified; a fresh run does everything again from zero.
- **The password is never known or read.** It was never found in memory in the
  first place; the tool replaces the *decision*, not the *secret*.
- **The license-file gate stays.** This module removes the app-level password
  gate and answers dialogs; it is not a license-file bypass (8.7).
- **There is no generic "loader for everything".** All of the above is this
  container and this app build; a different target means walking the whole
  path of sections 2–3 and 8.3 again.

## The flow, in one pass

```
recon (hashes · PE · entropy)
  → find the stage boundaries and keys (static + emulator + probes)
    → re-implement the chain, freestanding (no CRT, no imports)
      → verify byte-exact (verification build + reference dumps + token census)
        → build the exe in the container's own layout (merger.py, 6 requirements)
          → discover the password gate (9-step chain) and prove the patch live
            → integrate: ExitProcess hook → watcher → fingerprints → two patches → dialog clicks
              → end-to-end test: PASS
                → deterministic rebuild, hashes recorded
```

---

*Companion document to [`README.md`](README.md) — the README is the
specification; this is the history.*
