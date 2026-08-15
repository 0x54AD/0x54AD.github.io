---
layout: post
title: "How Adhesive Virtualizes FiveM Natives"
date: 2026-08-14 12:00:00 -0300
tags: [reversing, fivem, gta, obfuscation, cff]
---

Adhesive, FiveM's native layer, as it appears in a live process. The point is the architecture, not the first `jmp` IDA shows you.

---

## 1. The problem Adhesive solves

A GTA native, unprotected, is a C++ function with a simple contract:

```text
rcx  = scrNativeCallContext*
       +0x00  pointer to the return value
       +0x10  pointer to the argument array
```

The FiveM script VM resolves the native hash (`joaat` / current-build hash) and jumps to the handler. Without Adhesive, that handler *is* the body (`GET_CLOCK_HOURS` reads a global and writes the return). With Adhesive, the handler the VM sees is almost never that body.

Adhesive wants three things at once:

1. The live native table is not obvious: hashes and pointers are encrypted per entry.
2. The first byte of the handler is not the GTA prologue. It is a 5-byte `E9` hook or a CFF trampoline.
3. The path to the body is not a static `jmp`. It is a dispatcher with per-native keys, TLS, and flattened control flow.

A dump of the EXE on disk, or an IDB taken *before* `RegisterNative`, shows an empty table, `0xFF`, or a sea of `jmp`s that land nowhere mapped.

---

## 2. Process map

A process already in-game looks like this:

```text
┌─────────────────────────────────────────────────────────────┐
│                                                             │
│   .text / CODE sections                                     │
│     • real native bodies (leftover)                         │
│     • 5-byte E9 over the original prologue                  │
│     • CFF gadgets  (lea rbp / xchg / ret)                   │
│                                                             │
│   islands just below the image                              │
│     FF 25 00 00 00 00                                       │
│     <qword → stub on the heap>                              │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  adhesive.dll                                               │
│                                                             │
│   dispatchers                                               │
│   CFF / “VM”   (key mix, TLS, jmp rbx)                      │
└──────────────────────────┬──────────────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  Heap                                                       │
│   one stub per native:                                      │
│     mov rax, <dispatcher>                                   │
│     mov rdx, <key1>                                         │
│     mov r8,  <key2>                                         │
│     jmp rax                                                 │
└─────────────────────────────────────────────────────────────┘
```

GTA still has the original code. Adhesive does not erase the implementation; it steals the entry.

---

## 3. The native table (KTable)

Natives are not a linear `{hash, pointer}` list. They live in an obfuscated hashtable, usually called KTable / `NativeRegistration`.

Observed layout (`#pragma pack(1)`, `xor_0x54` variant):

| Offset | Field | Notes |
|--------|--------|--------|
| `+0x00` | `next` | XOR pointer to the next bucket |
| `+0x10` | `handlers[7]` | up to 7 handlers per node |
| `+0x48` | `count` | XOR |
| `+0x54` | hashes | 16 XOR bytes **per entry** |

256 buckets on the heap. Two details that break naive dumps:

- There is no global XOR for the table. Each entry encrypts its own 16 hash bytes. Applying one immediate to everything returns garbage, or ~700 names instead of ~6,500.
- The live hash is the current build, not the classic nativedb hash. `WAIT` keeps the same hash on every build, a useful smoke test.

To name a live hash you need FiveM's [`CrossMapping`](https://raw.githubusercontent.com/citizenfx/fivem/refs/heads/master/code/components/rage-scripting-five/include/CrossMapping_Universal.h) (build-N hash → original) plus Alloc8or's `natives.json`. Without the map, only `SYSTEM` natives (unchanging hashes) get a name.

The table fills only after `RegisterNative` runs, once the game is starting and Adhesive is loaded.

### How GTA still stamps the handler in the EXE

The GTA binary still has the classic registration pattern:

```asm
lea  r8, [handler]      ; pointer to the body (or what is left of it)
mov  rdx, <hash>
mov  rcx, rbx           ; registration object
call RegisterNative
```

The `lea r8` before `mov rdx, hash` is the honest site: it points at the handler the *game* wanted to register, not Adhesive's dispatcher. A pass over these `lea`s ("stamp") recovers thousands of real RVAs without touching Adhesive.

Practical stamp rules:

- Only count a `lea` *before* the hash. The `lea` *after* the `call` already belongs to the next native.
- Prefer `r8`. `lea rbx` is the registration object.
- Drop targets shared by dozens of hashes (helpers like `GetScriptGuid`).

---

## 4. What the script VM actually calls

After Adhesive applies the hook, the KTable pointer lands in one of three places.

### 4.1 Five-byte hook (`E9`)

```asm
handler:     E9 xx xx xx xx          ; jmp rel32
```

Five bytes, which fit exactly over a typical x64 prologue (`48 89 5C 24 ??` or `48 8B C4 …`). The `E9` target is not the rest of the function; it is an island outside (or just below) the image.

### 4.2 `FF 25` island

```asm
FF 25 00 00 00 00        ; jmp qword ptr [rip+0]
<8 bytes>                ; pointer to a heap stub
```

Sometimes the `FF 25` `rel32` is not zero. The pointer lives at `island + 6 + rel32`, not always at `+6`.

### 4.3 Heap stub

```asm
mov  rax, <adhesive dispatcher>     ; 48 B8 …
mov  rdx, <key1>                    ; 48 BA …   (key family; high 24 bits vary)
mov  r8,  <key2>                    ; 49 B8 …   (unique per native)
jmp  rax                            ; FF E0
```

By now the VM has jumped into code Adhesive owns, carrying two keys that only make sense inside the dispatcher.

The same build hosts two dispatchers: an easy one for most natives, and a tighter one for a stubborn handful.

---

## 5. Virtualization: what it is, and what it is not

People say Adhesive "virtualizes" natives, and that word is only half right.

### 5.1 CFF is not a VM. A VM is not CFF.

| | Control-flow flattening (CFF) | A real VM (VMProtect-style) |
|---|---|---|
| What you execute | Still **x64** | A **custom bytecode** stream |
| "Opcode" | A gadget (`mov rax, IMM; ret`, `lea/xchg/ret`, `cli; add rdx, rsi; jmp rdx`) | A byte or word looked up in a handler table |
| State | CPU registers + a few TLS slots + two keys | Virtual registers, virtual stack, VM context |
| Transfer | `jmp rsi` / `jmp rbx` / `ret` to a rewritten address | Fetch → decode → dispatch → next VIP |
| What Hex-Rays sees | `JUMPOUT`, `_InterlockedExchange64` | A giant interpreter loop |
| Can you dump an ISA? | No: there is no ISA | Yes: opcode → handler |

Adhesive is the left column with VM *cosmetics* on top: per-native keys, a TLS hashmap, a caller cookie, an idle loop. The GTA function is still x64 in a CODE section. What got virtualized is the path to it, not the function itself.

If you single-step from the KTable you never see:

```asm
mov  eax, [CClock+hours]
mov  [rdx], eax
ret
```

You see hundreds of instructions that mix two immediates only this native carries, read thread-local state, bounce through `call` gadgets that return a constant, sit in an idle cycle until a flag flips, then `jmp rbx` back into GTA. From the script VM's point of view the handler is virtualized: the bytes at the registered address do not implement `GET_CLOCK_HOURS`. They implement "solve the keys, then go to the leftover."

### 5.2 There is no opcode table

There is no Adhesive bytecode, no VIP (virtual instruction pointer) walking a nibble stream, no `handlers[opcode]` array. The closest thing to an "instruction set" is a fixed menu of x64 gadgets reused by every native:

| Gadget | Bytes (typical) | Role |
|--------|-----------------|------|
| Constant load | `48 B8 <imm64>; C3` | `mov rax, IMM; ret` fetches a 64-bit constant into `rax` |
| Call-pop constant | `E8 00 00 00 00; 58; C3` | `call $+5; pop rax; ret`; the constant sits at `[rax+2]` after the `ret` |
| CFF trampoline | `55 48 8D 2D rel32; 48 87 2C 24; C3` | rewrite the return address, `ret` into the flattened graph |
| Transfer | `FA 48 01 F2 FF E2` | `cli; add rdx, rsi; jmp rdx` |
| Indirect land | `FF E3` / `FF E6` | `jmp rbx` / `jmp rsi` leaves the dispatcher |

Those are the "handlers." They are not decoded from a stream. The dispatcher calls them, mixes the result with `key1` / `key2` / TLS, and jumps again. If you are looking for a table like `0x01 ADD_VREG`, `0x14 NAND`, `0x2A VM_EXIT`, it does not exist here.

### 5.3 The virtual state

A native entering the dispatcher carries, and then grows, a small context. Two keys travel with it from the heap stub: `key1` (a family key shared across many natives) and `key2` (unique per native, its identity). The dispatcher also touches a few thread-local slots (a path flag and a hashmap), a caller cookie mixed from the script-VM return address and `KUSER_SHARED_DATA`, and a land register (`rbx`) that ends up holding the address to jump back to. Think of the two keys as the virtual registers, TLS as the process-wide VM context, and `rbx` as `VM_EXIT`.

### 5.4 What the dispatcher computes

Not a bytecode decode: a keyed address mix. The dispatcher calls its gadgets to pull constants, mixes them with `key1`, `key2`, and thread-local state, then either sits in an idle loop or computes a land address and jumps back into GTA.

A flag picks the branch. When it is 0, the dispatcher spins in a three-site idle cycle; when it is not, it mixes two more constants and ends in `jmp rbx`, the exit back to GTA. `rbx` holds the land; if it comes out zero, the land disappears.

### 5.5 How a native is "virtualized" at registration

Adhesive does not walk the native, lift each x64 instruction, and emit a new program.

What happens, in order:

1. GTA still does `lea r8, [body]; mov rdx, hash; call RegisterNative`.
2. Adhesive's hook on registration (or a later pass over the filled KTable) replaces the handler pointer.
3. The first 5 bytes of the original prologue become `E9` to an island (or, for a subset, to a CFF trampoline in `.text`).
4. A heap stub is allocated with `{dispatcher, key1, key2}` for that native.
5. The leftover after those 5 bytes is whatever did not fit in the hook: sometimes a `call impl`, sometimes the tail of the original prologue, sometimes another CFF gadget.

The native body is diverted, not rewritten. `GET_CLOCK_HOURS` after a successful land is still:

```asm
mov  eax, [CClock+hours]
mov  [rdx], eax
```

When people say "this native is virtualized," they mean "the KTable no longer points at that `mov`." They do not mean "that `mov` was compiled to VM bytecode."

Runtime-generated handlers (some CFX natives built with ASMJit) are the exception: they never had a static body. They share a generic handler and the real callable arrives in a struct in `rdx`. Those are generated, not virtualized.

### 5.6 How Adhesive chooses what to protect

It is not "every native equally virtualized." On a live dump the population splits into tiers. The choice is visible in the stub, not in a public config file.

| Tier | What you see | Who gets it | Body still in the EXE? |
|------|----------------|-------------|-------------------------|
| 0: no handler | KTable has no stamp, dump prints `-` | `DRAW_DEBUG_*`, `FACEBOOK_*`, some FiveM replacements (~118) | Never existed here / FiveM swapped them |
| 1: leftover is enough | `E9` + island + stub, byte after the hook is `E8 rel32` | Hundreds of wrappers (`GET_PLAYER_PED` chain) | Yes. Follow 1-4 `call`s to a real prologue. No dispatcher needed. |
| 2: easy dispatcher | Heap stub `rax = easy dispatcher` | The bulk: `WAIT`, getters, most PED/VEHICLE/ENTITY | Yes. Land is leftover, leftover+1, or a CODE section that is not the first `.text`. |
| 3: hard dispatcher | Heap stub `rax = hard dispatcher` | A short list (10 named on this dump) | Often yes, but next to a sibling, not at the KTable name. `REQUEST_CONTROL` sits next to `HAS_CONTROL`. |
| 4: CFF at the hook | `E9` lands on `push rbp; lea rbp; xchg; ret` (or leftover is `90 55 48 8D 2D…`) | Overlap with tier 3 (`SET_ENTITY_COORDS`, `SET_PED_SHOOTS_AT_COORD`) | Body is further away. The named IDA function is 9-15 bytes of gadget. |

The hard list is short: a handful of natives whose heap stub points at the second dispatcher. The rest of the ~7,000 are cheaper to leave on the easy path, with the same hook shape, same leftover, and a lower TLS bar.

Practical rule: read the stub, not the name.

```asm
48 B8 <disp>
48 BA <key1>
49 B8 <key2>
FF E0
```

`disp` tells you the tier. `key2` tells you which native. The body is almost never at `disp`.

### 5.7 What "solving" virtualization actually means

You do not decompile a VM. You do one of these, in this order:

1. Ignore the dispatcher. Stamp `RegisterNative` → plaintext RVA in the EXE.
2. Ignore the dispatcher. If leftover[0] is `E8`, follow the `call` chain to a prologue.
3. Ignore the dispatcher. Unique AOB in IDA (1 hit) for the ones leftover/emu spoil.
4. Emulate the dispatcher as a last resort, and even then the land may be another wrapper.

Once a land resolves, stop there. Walking `call`s inside it trades `SET_PED_INTO_VEHICLE` for a seat helper and loses the native.

---

## 6. The CFF trampoline IDA treats as a function

Another pattern, this time *inside* GTA `.text`:

```asm
push rbp
lea  rbp, [rip + X]      ; 48 8D 2D rel32
xchg rbp, [rsp]          ; 48 87 2C 24
ret
```

This is not a native prologue. It is a control-flow flattening gadget: it swaps the return address for the target and "returns" there. Hex-Rays decompiles it as:

```c
_InterlockedExchange64(&retaddr, (int64)somewhere);
```

or as `JUMPOUT(...)`. Following the `lea rbp` in a static dump often lands in the middle of data, because the target is only valid in the live process (a page Adhesive mapped, or an island below the image that the IDB does not have).

Adhesive also uses this gadget as the `E9` destination, so the leftover after the hook is `90 55 48 8D 2D …` (a `nop` plus the same trampoline), not the native body. Rule: if the "function" is 9-15 bytes and only does `lea` / `xchg` / `ret`, you are not at the implementation. A sibling gadget is `52 E9 rel32` (`push rdx; jmp`); dumpers call both "virtualized prologue" because they are flattened entries, not GTA code.

---

## 7. The leftover: the body is still there

The hook is 5 bytes. The original function rarely fit in 5 bytes. What sits after the `E9` is the leftover.

Three common leftover shapes:

```asm
A)  E8 rel32                 call  impl
    90                       nop
    E9 rel32                 jmp   epilogue / dispatcher

B)  the original prologue, except the first byte was eaten
    (sometimes the live land is leftover+1)

C)  garbage / mid-instruction / another CFF gadget
```

Case A is gold. `GET_PLAYER_PED`, for example, is a short `E8` chain to a real prologue (`41 56 41 50 …`) in another executable section.

Case B explains a *snap* trick: if the emu lands 1 byte *into* the leftover (`WAIT+6`), walk back to the `E9` that points out of `.text` and stay on the leftover. Walking back onto `CC` (`int3`) creates a loop.

Case C is what Hex-Rays shows as `JUMPOUT`, and what a naive AOB signs.

The GTA PE has several executable sections. Treating only the first `.text` as "valid code" rejects real lands (`GET_PLAYER_PED` has already lived "outside .text" for this reason).

---

## 8. Three layers of "function"

When you open `SET_PED_TO_RAGDOLL` in an IDA dump with Adhesive already applied, you may be looking at:

| Layer | Looks like | Is it the body? |
|--------|------------|-----------------|
| VM stub | 12 bytes, `lea rbp` / `xchg` / `ret` | No |
| Native wrapper | reads `*(ctx+0x10)`, unpacks args, `PointerFromGUID` | Almost: it is the script → C++ glue |
| Implementation | `CPed*`, offsets, `SwitchToRagdoll`, etc. | Yes |

The wrapper is useful (calling convention, handle vs pointer). It is not where ragdoll happens. The body is often not even referenced by name in the IDB: the island `E9` is unmapped, and the leftover was never promoted to a function.

The flow that works in practice is §5.7: stamp, leftover `E8`, unique AOB, emulate last.

---

## 9. One native end to end

`NETWORK_HAS_CONTROL_OF_ENTITY` is a good example because all three layers are visible.

1. Name in the KTable → E9 handler / island / stub (dispatcher).
2. Leftover wrapper (what IDA names, ~0x32 bytes): unpacks the handle and calls the body.
3. Body (right next to `REQUEST_CONTROL`):

```c
ent = PointerFromGUID(handle)
if (!ent) return false

net = *(ent + 0xD0)          // CNetObj*
if (!net) return true        // local entity, no netobj

if (*(u8*)(net + 0x4B) != 0)       return false   // pending
if (*(u8*)(net + 0x4A) != 0xFF)    return false   // remote owner
return true
```

The "official" table dump can still point at the E9. The body is a few bytes away, in the leftover / stamp. Following only the name in IDA without looking at the sibling is reading the facade.

Simple getters (`GET_CLOCK_HOURS`, `GET_FRAME_TIME`) are even shorter: the wrapper writes a `dword`/`float` from a global into `ctx->m_pReturn`. When Adhesive virtualizes them, the *land* after the dispatcher is exactly that `mov eax, [global]; mov [rdx], eax`.

`NETWORK_REQUEST_CONTROL_OF_ENTITY` is the cautionary sibling: same file, same `ent+0xD0`, body immediately after `HAS_CONTROL`, but its heap stub uses the hard dispatcher, so the dump still prints the E9.

---

## Conclusion

Four takeaways:

1. Adhesive does not delete natives. It swaps the entry (KTable + `E9`/`FF 25` + heap stub) for a dispatcher with keys and TLS.
2. "Virtualization" here is CFF plus gadgets and keyed state, not a bytecode VM. The native body is still x64. What got virtualized is the path, not the function.
3. IDA lies by omission: the site with the name is a 12-byte trampoline; the body is in the leftover, the `RegisterNative` stamp, or a CODE section that is not the first `.text`.
4. Protection is tiered. Most natives are cheap hooks plus an easy dispatcher; a short high-value list uses a second dispatcher; leftover `E8` still gives you the body without winning either.

The diagram in §2, the CFF-vs-VM table in §5.1, and the three-layer table in §8 are the parts most people have never seen, and the parts that stop you from treating `xchg rbp, [rsp]; ret` as `SET_PED_TO_RAGDOLL`.
