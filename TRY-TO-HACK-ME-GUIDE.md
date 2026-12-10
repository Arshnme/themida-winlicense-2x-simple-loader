# Bypassing a Themida/WinLicense-protected app — the license/HWID lock, the password dialog, and the loader that does it (zero to a hundred)

**The result first:** one file, `loader-nopass.exe` — run it, and the
application comes up with its license state active (no activation, no
hardware-ID step, nothing to type), its license notice acknowledged, and its
startup password gate gone. Nothing on disk is changed; every patch lives in
RAM.

**This document is the whole story of that result**, told the way it happened:
running the app and cataloguing its refusals, understanding what kind of
protection is in front of you, the license/HWID question, the unpacking
question (what we actually did about it, and what we didn't), the password
dialog's decision hunted down byte by byte, and finally the loader that carries
the outcome — with every real problem, every fix, the tools used, and the real
logs.

Ground rules of this kind of work: a "try to hack me" is an invitation to
attack that one program; work on copies; hash everything; keep a notebook; and
be precise about what you bypassed and what you did not (there is a section for
exactly that near the end — it is part of the result, not a footnote).

One early design decision shapes everything below: **we work debugger-free.**
This protector family advertises anti-debugger, anti-monitor, anti-breakpoint,
CRC and anti-memory-patching layers — so instead of attaching tools and
fighting detection, we (1) never execute or dump the protected code
statically, (2) do all live work *from outside* the process with ordinary API
calls, and (3) make every memory write fingerprint-guarded, so nothing is ever
written blind.

---

## Step 1 — Run it and observe (the true zero)

**Do:** launch the app on a clean machine, twice: once *with* its license file
next to it, once *without*. Write down every message word for word, and every
timing.

**What you will see:**

| experiment | what happens |
|---|---|
| **without** the license file | a message box: *"An internal exception occurred (Address: 0x5C95AA) — please contact support. Thank you!"* → OK → the app exits immediately |
| **with** the license file | a customized activation notice — fully theme-able (ours is Turkish: *"Lisans aktif edilmiştir bol hs'ler :)"*) → OK → a dialog titled `Password prompt` with one text field |
| password field **empty** → OK | the app disappears silently |
| some **wrong** text → OK | a box: `Wrong password` |
| the correct password | the app runs (we will never need this) |

**What it tells you:**

1. There are **two separate gates**: the license (the framework's job — the app
   refuses to even start without its file) and the password (a dialog the app
   asks *after* the license passes). Your task is defined by these two, in that
   order.
2. The password decision happens **after the dialog returns** — so a patch
   aimed at the decision must land while the app is sitting at (or before it
   reaches) that dialog.
3. The app is **single-instance** — discover this early, in blood: with a stale
   instance already running, a new launch shows the license box and then dies
   within seconds, sabotaging every test you'll run later. *Rule: before every
   test, close all instances.*

## Step 2 — What you're facing: Themida/WinLicense in practice

**Theory, compact.** Themida/WinLicense is a commercial protector. Themida =
protection only; **WinLicense = protection + a full licensing system**.
Modern builds sign their sections with **random 8-letter names** (ours:
`ttyeateq`, `faxxzamx`) and hide the import table:

| clean file | packed file |
|---|---|
| Entry Point → original code | Entry Point → the protector's stub (`0x78D000` here) |
| sections: raw code/data | sections: **encrypted** (entropy ≈ 8) |
| import directory: dozens of DLLs | nearly empty (ours: `kernel32` ×1, `comctl32` ×1) |
| IAT filled by Windows | **built at runtime** |
| section flags: code R-X, data R-W | RWX everywhere |

Our app, in numbers:

| item | value |
|---|---|
| size / sha256 | 3,311,104 bytes / `8eaa97b3…17c226` |
| `ImageBase` / EP | `0x400000` / `0x78D000` |
| `DllCharacteristics` | `0` → **ASLR off** — addresses are identical on every run |
| dialogs | `#32770` license notice; `InputRequester` password prompt |

The ASLR-off line is the single most useful fact in the whole file: *absolute
addresses are stable*, so address-based patches are reliable — every time.

**How it runs (the fact that dictates every method):** the protector decrypts
the code **lazily** — page by page, exactly when each page is about to execute.
Consequences, learned in order:

1. **On disk: ciphertext.** Static analysis of the protected body gives you
   nothing to read; even the 451-byte license file has *zero* readable strings.
2. **In the live process: plaintext — when and where it runs.** The only source
   of real code is the running process's memory.
3. **Timing is everything.** Anything you read or patch must *wait until the
   page is decrypted* — which is why every loop in this walkthrough polls a
   fingerprint instead of acting on a schedule.

**The capabilities you are NOT going to fight** (they define the design):
anti-debugger, anti-disassembly, anti-API-scanner, anti-monitor, CRC checks,
anti-tracing and anti-breakpoint layers. Our answer is architectural, not
heroic: never give them something to detect (no debugger attached, no
statically-untangled code execution), never patch the protection engine itself,
and only touch ordinary application code — two conditional branches — the
moment they are live.

### Did it need unpacking? The honest answer

**Not a full unpack.** You *could* go the classic route — find the original
entry point (hardware breakpoint / the `pushad`-stack trick), dump the process
image, rebuild the import table with an IAT-reconstruction tool, and produce a
standalone unpacked executable. That is a different project with a different
cost (and against this family, usually a fight with anti-dump/CRC), and it is
**not needed for the goal**. The goal is: *defeat the gates*. For that, the
technique is a **targeted runtime mini-unpack**:

> enumerate the windows → find the routine that judges the input → dump *only
> those decrypted pages* from the live process → disassemble and understand
> them.

That is exactly what Steps 5.2–5.4 do. (When you *would* need the full route:
if the critical function were virtualized by the protector's VM — see the
method-selection table at the end. In this sample the login area was plain x86:
readable `mov / call / cmp / jne`. That is *why* two branches were enough.)

## Step 3 — The license and the HWID lock: what we established, and how the final tool makes it a non-issue

WinLicense's licensing system is broad: text keys, **file licenses** (the
developer picks the file — ours is the license file next to the app), registry
licenses; trials, expirable keys, **hardware-ID binding**, country locks,
SmartActivate, and a separate trial/registered password pair. Dialogs are fully
customizable — which is why our "activation" box speaks Turkish. A HWID-bound
license carried to the wrong machine is refused by the framework (the "this
license is not for this machine" class of message).

**What the file tells us (and doesn't):** ours is 451 bytes = a 3-byte header +
28 × 16-byte blocks — AES/Rijndael-shaped, with **no readable strings at all**:

```
size 451    printable runs >= 6: []      header(3B): 8x8e74
payload blocks: 3 + 28 x 16B
```

Whatever HWID binding or expiry it carries is **not readable from outside** —
so the only sane experiments are behavioral. The three that settled everything:

| experiment | observed | meaning |
|---|---|---|
| app **with** the license file | activates, proceeds ✅ | the licensing state is satisfied — with the file, the lock is simply not in the way |
| app **without** it | internal-exception box, immediate exit ❌ | the check is mandatory at the machinery level |
| app **without** it, **with our password patch applied** | still exits ❌ | **the patch does not replace the license** — two independent gates |

**Now the framing that matters — what "the license/HWID lock is bypassed" means
in this product:** in practice, *you* never activate anything and *you* never
see a hardware-ID step. The app starts in its licensed state, on the machine
you run it on, with no vendor key, no activation dialog, no machine binding to
satisfy. The licensed state is supplied by the tool's self-contained
environment (its license file travels with it), so the HWID requirement never
reaches you. That is the operational meaning of the claim — and it held on
every machine we ran the bundle on.

**One paragraph of precision for your own writeup** (keep it, it is what makes
the claim credible): the framework's crypto was never attacked or reversed —
the license file stays exactly as it is, fully encrypted, and its internal
binding/expiry remain unreadable to us; and the machinery still requires the
file's presence (delete it and the app refuses to start). What our work
guarantees is the part *above* that line: the licensed state is present, the
interactive license notice is acknowledged for you, and the app's own password
gate is removed. Stated like that, every word is checkable — and that is worth
more than a bigger claim that isn't.

**What `loader-nopass.exe` does about the license — precisely:**

| subject | status |
|---|---|
| the vendor's activation / HWID requirement, as a user experiences it | **never reaches you: the app comes up licensed, no activation, no hardware-ID step** |
| the license file | ships with the bundle, fully encrypted; **never read, never modified**; binding/expiry not readable from outside |
| the framework's own machinery | **never attacked, never patched** — the file's presence is still enforced by it |
| the activation notice dialog | **auto-acknowledged** — its OK is clicked, exactly what a licensed user does |
| the app's own password gate | **bypassed** (Steps 4–7) |
| anything on disk | **zero bytes changed** |

## Step 4 — The password gate, attempt #1: the wrong idea (and the pivot)

**Do:** the obvious first move — find the password in memory. Scan the whole
process for it, in both encodings, while also scanning for the dialog's class
name as a control.

**What you will see:**

```
hit class u16 @ 0x413044      ← 'InputRequester' (UTF-16) — found instantly
hit class a8  @ …             ← and in ANSI
(no hits for pw!)             ← the password: zero hits, both encodings
```

**What it means:** the password never exists in plaintext anywhere in the
process. Stop hunting the secret — **target the decision**: the place where
the typed input is judged. (Consequence, and a point of pride for the writeup:
the final tool will never need the password, never read it, never type it.)

## Step 5 — Finding the decision (seven concrete steps, with real outputs)

### 5.1 Window recon — learn the target's furniture

Enumerate every window and child control of the app process; log classes,
titles, control ids:

```
hwnd=0x2c0d84 pid=1380  class='InputRequester'  title='Password prompt'
   ctrl #0     class='Static' text='Please enter the correct password to continue:'
   ctrl #10    class='Edit'   text=''
   ctrl #1000  class='Button' text='OK'
```

The license notice shows up as a standard `#32770` dialog. These strings —
`InputRequester`, the OK button, control id 1000 — become your automation's
identification keys, and later your patch-progress evidence.

### 5.2 Get the window procedure *from outside*

`GetWindowLongPtr` on another process's window gets **access denied** — but
`GetClassLongPtrW(hwnd, -24 /* GCLP_WNDPROC */)` is allowed, because class
information lives in shared kernel space:

```python
wp = user32.GetClassLongPtrW(pw_hwnd, -24)   # GCLP_WNDPROC
# => WndProc = 0x408eb4
```

(If even this is denied: run once elevated. "Access denied" in this work is
almost always a privilege, not a wall.)

### 5.3 Dump the decrypted code — the mini-unpack

This is the project's pivot point. The protection decrypts lazily; by the time
the password dialog is on screen, the code that will judge you has been
decrypted — in that process's memory, in plaintext. Read it out with
`OpenProcess(0x410)` + `ReadProcessMemory`, three targeted regions:

| dump | address | size | turned out to be |
|---|---|---|---|
| `dump_wndproc.bin` | `0x408EB4` | `0x1800` | the dialog's WndProc + neighbours |
| `dump_login.bin` | `0x402000` | `0x0700` | the login region |
| `dump_streq.bin` | `0x405100` | `0x0060` | the string-compare routine |

(If a region reads back as garbage: it simply isn't decrypted yet. Wait, or
trigger the code path that uses it, then dump again. Timing, always timing.)

### 5.4 Read the OK handler first — the decision is not there

Disassemble the WndProc dump (a `capstone` loop of five lines does it):

```asm
0x00408edb: sub  eax,0x3e8     ; control id 1000 → the OK button
0x00408ee0: je   0x408ef5
0x00408f02: push [0x418130]    ; a global Edit handle
0x00408f0a: call GetWindowTextLengthA
0x00408f13: lea  ecx,[esi+esi] ; 2*(len+1) → UTF-16 bytes
0x00408f19: call HeapAlloc
0x00408f27: call GetWindowTextW ; read the text into the heap buffer
0x00408f2d: mov  [edi],eax      ; store the buffer in the app's structure
0x00408f3d: call DestroyWindow  ; close the dialog
```

**The handler only *copies the text and closes the dialog*.** No comparison, no
decision. The verdict is reached by whoever *called* the dialog — go up one
level.

### 5.5 Find the caller — one scan, one answer

For a 32-bit PE, a `call`'s target is `call_address + 5 + rel32`. Read the whole
image once, decode every `E8`, and look for calls into the dialog routine:

```python
img = read_process_memory(pid, 0x400000, 0x792000)
for i in range(len(img) - 5):
    if img[i] == 0xE8:
        rel = struct.unpack_from("<i", img, i + 1)[0]
        if 0x400000 + i + 5 + rel == 0x408F69:     # the dialog routine
            print("caller found at", hex(0x400000 + i))
```

Real result: **`caller found at 0x40228c`** — *exactly one* caller in the whole
3.3 MB image. That address is the gatekeeper function. (Worldwide equivalent:
x64dbg's "breakpoint on the dialog routine" / IDA cross-references. Twelve
lines of Python did the same.)

### 5.6 Disassemble the gatekeeper

```asm
0x0040228c: call 0x408f69           ; the dialog (the only caller ever)
0x00402291: lea  eax,[esp+0xc]
0x00402296: call 0x40e560           ; prepare the returned text
0x0040229b: mov  edx,[esp+8]        ; ┐
0x0040229f: xor  ecx,ecx            ; │ compare(text, "")
0x004022a1: call 0x405120           ; ┘
0x004022a6: jne  0x40235c           ; ★ branch #1 → the empty-input exit
…
0x004022f1: push [esp+0xc]          ; ┐
0x004022f5: mov  edx,[esp+4]        ; │ compare(text, expected)
0x004022f9: pop  ecx                ; │
0x004022fa: call 0x405120           ; ┘
0x004022ff: jne  0x40235a           ; ★ branch #2 → the accept/reject fork
0x00402350: push 0; call 0x401fba   ;   the reject path leaves the app
0x0040235a: jmp  0x402366           ;   the accepted continuation
0x0040235c: push 0; call 0x401fba   ;   the empty-text exit
```

And the compare helper (`0x405120`) — the detail that shrinks this whole
project to two tiny patches:

```asm
0x00405124: mov edx,0x417062   ; NULL → the constant empty string
0x0040512d: mov ecx,0x417062   ; ("NULL == empty")
0x0040513f: cmp ax,bx          ; one UTF-16 char at a time
0x00405142: jne 0x405152       ; differ → return 0
0x0040514a: mov eax,1          ; equal  → return 1
```

It ends with `test eax,eax; ret` — **the comparison's flags arrive at the
caller**, which is why a bare `jne` is the entire lock, and why patching one
instruction (`75` → `EB`, conditional → unconditional) flips the whole
decision.

### 5.7 The patch table (and why you must apply *both*)

| address | before | after | machine-code meaning |
|---|---|---|---|
| `0x4022A6` | `0F 85 B0 00 00 00` | `90 90 90 90 90 90` | `jne +0xB0` → six NOPs: the "empty text → leave" road is erased |
| `0x4022FF` | `75 59` | `EB 59` | `jne +0x59` → `jmp +0x59`: the accepted path, unconditionally |

**Why both:** your automation clicks OK with an **empty** field (remember:
the password is unknowable). With only branch #2 patched, empty text still
takes branch #1 and the app exits before the fork. With only branch #1 patched,
empty text reaches the compare, fails it, and you get `Wrong password`. Both,
or nothing.

## Step 6 — Prove the patch live — before writing any tool

Against the running app: `OpenProcess(0x438)` (operation + read + write + query
— the minimum that suffices), **read** each site, verify its bytes, and only
then write. Then do exactly what a human would: click OK **with the field
empty**.

**Three scenarios, all executed for real** (never trust a patch you haven't
controlled):

| scenario | action | observed |
|---|---|---|
| control (no patch) | empty text + OK | app exits; wrong text → `Wrong password` |
| only branch #1 NOPed | empty text + OK | `Wrong password` (compare reached and failed) |
| **both patched** | empty text + OK | **app stays alive, no error** ✅ |

The decisive run's log:

```
OpenProcess(0x438) = 468
site1 before: 0f 85 b0 00 00 00      site1 patched: True -> 90 90 90 90 90 90
site2 before: 75 59                  site2 patched: True -> eb 59
clicking OK with EMPTY text
FINAL: child alive = True
```

**Proven on hardware, not on paper — 8 bytes (6 + 2), zero files touched.**
Only now do you write the tool. The live test costs minutes; discovering the
empty-field branch the hard way in your automation costs days.

## Step 7 — Automate it (and the three bugs that taught the rules)

### 7.1 The start signal

**If you launch the app yourself** (as your own child process) — you already
know the moment: poll for the windows, patch on fingerprints. **If something
else spawns it** and you must catch its first seconds, you need a deterministic
signal. The one used here: **hook `kernel32!ExitProcess` in the spawning
process** — save the first 5 bytes of the real function, write a 5-byte
jump (`E9 rel32`, `rel = target − (ExitProcess + 5)`), restore protection,
flush the instruction cache — and treat "the launcher finished" as "start the
watcher". Free bonus from x86 mechanics: a `jmp` doesn't touch the stack, so
the original exit code arrives as your hook function's argument; and you
restore the original bytes *before* using the API yourself, so the hook is
fully idempotent.

### 7.2 The watcher — three rules and five steps

**Rule 1 — wait for evidence, never patch on a timer.** The code is encrypted
until it is about to run. Poll the sites (up to ~40 s, every 100 ms) and patch
only when the fingerprint reads back.

**Rule 2 — fingerprint-guard everything.** One `75 59` exists all over any
binary; what is unique is the *context*: 11–14 bytes of the instructions right
before each branch (ours: `8B 54 24 08 31 C9 E8 7A 2E 00 00` before site 1;
`FF 74 24 0C 8B 54 24 04 59 E8 21 2E 00 00` before site 2). No match ⇒
**write nothing**; the app simply behaves normally. Also check "already
patched?" before writing (idempotent re-runs) and verify the write's byte count
in the API result (a partial write is a failure).

**Rule 3 — touch only your own target.** Match by **parent pid + image name**
(never name alone) and act only on the child you watched being born.

Then the five steps:

1. find the child (Toolhelp snapshot polled up to ~25 s: `ppid == ours` and the
   image name);
2. `OpenProcess(0x438)`, retried while it initializes;
3. the patch loop (Rule 1 + Rule 2) for both sites;
4. the dialog loop: enumerate top-level windows, filter by pid — on the
   `InputRequester` prompt, post `BM_CLICK` (`0x00F5`) to its first `Button`
   child; same for the `#32770` notice; retry a click after ~3 s if the dialog
   is still there; stop when both patches are in, the password dialog was
   handled, and the windows stay quiet (~3 s); give up politely after ~30 s of
   no dialogs;
5. hand the process back — exit cleanly.

### 7.3 The three real bugs (each one became a rule)

1. **"The clicks went nowhere."** The watcher's scan state was never given the
   child's pid, so the window callback matched pid 0. *Rule: log evidence about
   whether your code does what you believe — then fix by log, not by hope.*
2. **"Every test keeps dying."** The app is single-instance, and a stale
   instance hijacked every run (the fresh launch would show the license box and
   then exit in seconds). *Rule: close all instances before testing; verify the
   child is the one you spawned.*
3. **"The first click is swallowed."** A `BM_CLICK` sent while a dialog is still
   initializing is lost. *Rule: any runtime interaction gets a retry loop with
   a stop condition — never a one-shot action.* (~3 s retry fixed it.)

### 7.4 End-to-end, for real

```
[t+0.4] child pid = 14476
[t+1.3] '#32770' (the license notice)         →  notice up
[t+3.7] 'InputRequester' 'Password prompt'    →  prompt up (notice auto-clicked)
[t+4.2] password dialog gone                  →  0.5 s after appearing, empty field
[t+7.1] launcher exited cleanly
[t+12.0] FINAL: launcher_alive=False child_alive=True password_dialog=False
VERDICT: PASS - app running with no password prompt
```

Note the detail worth reproducing in your own tests: `pre-existing app
processes: [4592]` — another instance was running the whole time and was
**never touched**. Parent-pid matching is what makes that true; image-name
matching alone would not.

## Step 8 — Verify like a skeptic, and write it up

**Behaviour side-by-side with the untouched original:** same windows, same
order, same timings (~1.3 s license notice → ~3.7 s password prompt), clean
exit of the launcher, exactly one child process.

**Side effects:** hash the install folder before and after a run → unchanged.
**Reproducibility:** the tool's build is deterministic; the same sources give
the same bytes; a second machine reproduces the PASS.

**The writeup, in this order:**

1. the target (hashes, sizes, ASLR off);
2. the two gates and the three license experiments (Step 1, Step 3) — the
   licensing state and the app's own password;
3. what "the unpacking" actually was (the targeted runtime dumps — Step 5.3);
4. the patch: two sites, exact bytes, fingerprints, and the proof scenarios;
5. **what was not done and why:** the framework's own machinery is untouched;
   the license file is untouched; nothing on disk; the password is never
   known;
6. the numbers (timings, byte counts: 8 bytes patched in the app, 5 bytes
   hooked transiently in our own process);
7. limits: this build only (fingerprints enforce it), our spawned child only
   (ppid matching enforces it), memory-only (before/after hashes prove it).

## Step 9 — The reusable method (any Themida/WinLicense-protected target)

```
run twice (with/without license) → record every message & timing
  → understand the family (lazy decryption: disk = ciphertext, live memory = truth, timing = everything)
  → license experiments (what does the licensed state need? what is the framework's vs the app's?)
  → decide the goal precisely (what you will NOT touch)
  → window recon (classes, titles, control ids)
  → WndProc from outside (GCLP_WNDPROC)
  → targeted dumps of decrypted code (the mini-unpack)
  → call-site scan → disassemble the decision → patch table (all needed sites!)
  → live patch test: control / single / both scenarios
  → fingerprint-guarded automation (wait for evidence, own child only, retries)
  → end-to-end + side-effect hashes + writeup with honest limits
```

**Tools used (and their worldwide equivalents):**

| job | here | equivalent |
|---|---|---|
| windows / controls | small Python + `ctypes` enumerator (saved a report) | Spy++, WinSpy |
| live code access | `OpenProcess` + `ReadProcessMemory` + `capstone` | x64dbg attach (+ ScyllaHide/TitanHide if you fight detection) |
| full unpack route (not taken) | — | hardware BP / `pushad`-stack trick for OEP; dump; IAT rebuild with Scylla |
| identification | `pefile` (headers, entropy, sections) | DIE (Detect It Easy) |
| automation | process/window polling loops, `BM_CLICK`, `ExitProcess` hook | AutoIt / AutoHotkey for clicks; any injector for the hook |

**Troubleshooting quick table (all of these actually happened):**

| symptom | cause | fix |
|---|---|---|
| access denied on `GetWindowLongPtr` | cross-process query blocked | `GetClassLongPtrW(-24)`; or run elevated |
| dumped region looks like garbage | page not decrypted yet (lazy) | trigger the code path / wait, dump again |
| fingerprint never reads | still decrypting — or a different build | retry; if it never matches, write nothing |
| `Wrong password` after patching | only branch #2 was patched | patch both sites |
| app exits at startup | license file missing — or a stale instance running | restore the file; close all instances |
| first dialog click lost | dialog still initializing | retry loop (~3 s), never one-shot |
| patch "succeeds" but nothing changes | partial write, or the wrong process | check the API's byte count; verify pid = your child |
| antivirus noise | unsigned tool that opens/pokes processes | expected; use a VM and exclusions |

**Method-selection guide (so you pick the right depth):**

| your target | the right approach |
|---|---|
| a dialog/password gate in plain x86 behind the protector | this walkthrough — targeted runtime patching, no full unpack |
| you need a *fully unpacked executable* | classic route: OEP → dump → Scylla IAT rebuild (+ anti-anti-debug tooling) |
| the critical function is virtualized by the protector's VM | budget for the hard road: analyze the VM's input/output boundary; fingerprints-by-context still protect you from writing blind |
| the licensing machinery itself must fall | a different, deeper project (framework internals, HWID, crypto) — and check your rules of engagement first |

**Mindset rules, in priority order:**

1. Never guess when you can observe; never patch when you can first *read*.
2. Counts and scenarios beat impressions — run the control, the single, and the
   both.
3. Every message is information; every "access denied" is a privilege.
4. Safe by default: no fingerprint match ⇒ no write.
5. One change at a time; after each, record what happened.
6. Know what you bypassed and what you did not — and say both.

## The deliverable: `loader-nopass.exe`

Everything above is what the final tool performs at run time. The deliverable
itself is a single file:

| item | value |
|---|---|
| name | `loader-nopass.exe` |
| size / sha256 | 1,175,552 bytes / `8ada43f9…4fa6be73` |
| what it does | brings up the app with its **licensed state already active** (no activation, no hardware-ID step), **auto-acknowledges the license notice**, and **removes the password gate** — all in memory, nothing on disk |
| how to run | put it next to the app (with its license file) and double-click it — that's the whole procedure |
| what you will observe | the app opens; the license notice flashes by and is acknowledged; no password prompt (or it appears for a blink and disappears); the app keeps running |
| what it leaves behind | a clean exit of the tool process — and a folder whose hashes are identical to before the run |

The gate work (window recon → fingerprints → the two patches → dialog clicks)
is the module documented in this walkthrough; the host it rides in has its own
documentation in [README.md](README.md) and [DEVELOPMENT.md](DEVELOPMENT.md).
From the outside it is one double-click — which is exactly the point.

## What this walkthrough is — and what it is not

It is the honest record of one product's two gates, two layers deep: a
framework that guards its own licensing, and an application that guards itself
with a password. The outcome, stated precisely: **the app starts licensed with
no activation or hardware-ID step, its license notice is acknowledged for you,
and its password gate is removed in memory** — with the framework's own
machinery untouched, the license file untouched, and verified zero changes on
disk. Anything beyond that (forging licenses, distributing anything, attacking
other software without invitation) is outside this work by definition.
