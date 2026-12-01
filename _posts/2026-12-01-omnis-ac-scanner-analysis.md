---
layout: post
title: "Omnis Scanner Analysis"
date: 2026-12-01 12:00:00 -0300
tags: [reversing, anti-cheat, networking, lua, yara]
---

`omnis-ac` is an echo.ac-style anti-cheat client: ImGui/D3D11 UI, a `core::Core` singleton reached through `shared_ptr`/`dynamic_pointer_cast` (`GlobalsData`, `Translation`, `Theme`), and a scan pipeline underneath that collects system state, runs server-driven detections, and ships the result off to a sealed API. None of the UI or app scaffolding is hardened; the scan pipeline and the crypto around it are the point.

The function map below is the backbone the rest of this post refers back to:

```text
0x14015DE70              send orchestration: mutex/future, variant asserts, POST
0x14015C590              stage worker
0x14015D200              score/coverage/histogram computation
0x140160530              report builder (core::Core)
0x140161530..D30         builders: files / changes / custom_detection_logs /
                          logon_history / pca_client
0x140162080              hwid_info builder
0x1401622C0, 0x140162550 processes / integrity builders
0x1401627D0              verdict builder (3-float object)
0x1401632F0..820         builders: detections / accounts /
                          recording_softwares / telemetry
0x140163E10              custom_detection_log record builder
0x140075880, 0x140075DC0 customdetections request + decrypt
0x14016EAF0              __omnis_unwrap (base64 + XOR)
0x140075F40              AES-GCM wrapper (resolves by export hash)
0x140072DF0              session constructor (base URL, UA, key)
0x140073180, 0x140072870 request executor / low-level POST
0x140077EA0              response handler (JSON parse)
```

---

## 1. What the scan actually does

```text
startup → UI thread, D3D11 swapchain
scan:  Core+0xD1 == 2 → 0x14015DE70 (mutex/future, enters stage 3)
   →   0x14015D200  per-label counting, coverage %, weight vector sorted desc
   →   0x140160530  serializes Core+0x110 into a compact nlohmann::json
   →   POST https://ipa.omnis.ac/api/scans/send   (30s timeout)
```

A stage enum at `Core+0xD4` walks `Init → System → Analyzing → Files → CustomDetections → Final`. The client treats the whole scan as a single attempt: no retry, and a single malformed response — missing `success`, missing `status`, or a non-2xx — drops straight to the terminal `Final` stage with whatever partial report it had. There's no distinction in the client between "the server rejected this scan" and "the network blipped."

Along the way it collects, roughly in report order: username/IP/hostname, a 4-item hardware fingerprint, per-component HWID (disk/motherboard/GPU/monitor serial, MAC, Nvidia UUID via `nvml.dll`), a walk of 7 named services (`explorer`, `dps`, `diagtrack`, `pcasvc`, `sysmain`, the boot driver, the event log service) through `OpenSCManagerW`/`QueryServiceStatusEx`, a process and module snapshot via the Toolhelp32 API, five integrity checks (Secure Boot, TPM, HVCI, Driver Signature Enforcement, VBS — the last one mislabeled `iommu` in the JSON), forensic artifacts (Prefetch, Amcache, UserAssist, ShimCache, the USN journal, EVTX), Steam and Discord presence, and a scan of a short hardcoded game list (FiveM, RedM, Free Fire, a couple of Android emulators) used to profile which titles are running.

None of that is obfuscated. It's the same straightforward WinAPI/WMI code you'd expect from any system-info tool. What happens to the result afterward is the interesting part.

The report itself (built at `0x140160530`, serialized out of `Core+0x110`) is a single JSON object, written in this exact order:

```text
token, scan_time, pc_username, system, ip, hardware_fingerprint{4 items},
hwid_info{disk_serial, motherboard_serial, gpu_serial, monitor_serial, mac_addr, nvidia_uuid},
detections[], accounts[], files[], changes[], custom_detection_logs[], processes[],
integrity{secure_boot, tpm, hvci, dse, iommu}, recording_softwares[], logon_history[], pca_client[],
verdict{clean, suspicious, cheating}, risk_score, coverage, conclusion, telemetry
```

---

## 2. The crypto envelope

Everything the client sends goes through the same pipeline before it touches a socket:

1. The report struct is serialized to compact JSON.
2. It's sealed: a fresh 32-byte libsodium key per request, boxed against a fixed Curve25519 public key baked into the binary, then wrapped again in AES-256-GCM.
3. The per-request key is zeroed right after, so it can't just be read back out of process memory later.

Good primitives: a fresh key per request, a well-known AEAD cipher, and the key wiped right after use.

The rest of the network layer is plain static libcurl over schannel, with TLS certificate validation on (`SSL_VERIFYPEER`/`SSL_VERIFYHOST` both set) but no certificate pinning, so any CA the OS trusts is good enough to sit in the middle. A request to the main endpoint looks like this on the wire, before the body gets encrypted:

```text
POST /api/scans/send HTTP/1.1
Host: ipa.omnis.ac
User-Agent: omnisClient
Content-Type: application/octet-stream
Accept: application/octet-stream
Content-Length: <n>

<sealed report bytes>
```

No `Authorization` header, no API key, no cookie. The only thing that says "this request came from the real client" is that constant `User-Agent: omnisClient` string, which costs nothing to copy.

### Endpoints

```text
POST /api/client/status                  {requestId: 16B hex, from a PEB walk}     no token
POST /api/client/scan/pin                 {pin}                                     no token
POST /api/client/scan/userstrings         {token}                                   token
POST /api/adm/strings                     {token}                                   token
POST /api/client/scan/customdetections    {token, format: "omnis1"}                 token
POST /api/client/scan/customy             {token}                                   token
POST /api/client/a-c                      {message, source, severity}               no token
POST /api/scans/send                      full report + token                       token
```

`send`'s own success condition is loose: a 2xx status code, plus `success` and `status` both literally equal to the string `"success"`, plus a non-empty `conclusion` field. Nothing about the response is signed, so a forged reply that just repeats those three fields back passes.

---

## 3. Hardcoded detections

Before getting to the server-driven part, the client ships a fixed menu of eighteen checks, each feeding a specific field in the report:

```text
 #  Check              API / source                                     Field                    VA
 1  Secure Boot        RegOpenKeyExW / RegQueryValueExW                integrity.secure_boot    0x140116EF0
 2  TPM                LoadLibrary/GetProcAddress, Tbsip_Submit_Command integrity.tpm            0x140118470
 3  HVCI               RegQueryValueExW                                 integrity.hvci           0x140117AA0
 4  DSE / test-signing ntdll export walk + NtQuerySystemInformation      integrity.dse            0x1401164C0
 5  VBS (as "iommu")   RegQueryValueExW                                 integrity.iommu          0x140116890
 6  Driver blocklist   RegQueryValueExW                                 (extra)                  0x140118B90
 7  7 services         OpenSCManagerW / OpenServiceW / QSSE             processes.<svc>          0x140136E20, 0x1401622C0
 8  HWID               nvml.dll, GetAdaptersAddresses, SMART IOCTL      hwid_info.*              0x140162080
 9  Spoofer            fingerprint mismatch (VMProtect-wrapped)          detection                0x14011E14B
10  OS caption         WMI: SELECT Caption FROM Win32_OperatingSystem   system                   0x14011B83A
11  Command line       WMI: SELECT CommandLine FROM Win32_Process       command_line             0x14013594A
12  Process enum       CreateToolhelp32Snapshot / Process32*W           processes/detections     0x140135EFA
13  Module enum        CreateToolhelp32Snapshot / Module32*W            modules                  0x1401369ED
14  PE/signature       WinVerifyTrust + manual parse                    per-file                 0x140133C1C
15  Game profiling     FreeFire/HD-Player/FiveM/RedM/gcWindow            detections               0x1400FC4B0
16  Registry dump      RegEnumKeyExW / RegEnumValueW                    custom_detection_logs    0x140130xxx
17  Artifacts          USN journal + wevtapi                            changes/files/telemetry  0x1400CB6C3, 0x14015xxx
18  YARA               libyara                                          yara_files               0x140139A46
```

Check 1 reads the Secure Boot registry flag and cross-checks it against the live UEFI variable; either one missing or zero counts as "insecure." Check 4 (DSE) does the same kind of double-check for test-signing mode, comparing a registry-style flag against what `NtQuerySystemInformation` itself reports.

Thirteen of these checks hang off one shared dispatch table, each entry a `{handler, cleanup}` pair; the DSE and VBS checks are wired in directly instead. There's no static VMware/VirtualBox/QEMU/Cheat Engine name blocklist anywhere in the binary, so anti-VM detection here is behavioral rather than a lookup against a list of known tool names. Steam and Discord presence (login files, local databases) are also collected alongside the rest.

The spoofer check (item 9) is the one place in that menu actually wrapped in a VM, rather than just reading a registry key. It gathers six hardware serials, hands them to a small VMProtect-protected routine, and reads a single pass/fail bit back out when it returns. The routine unscrambles its inputs with a rotating-key decrypt: rotate, byte-swap, rotate again, then XOR into a running key.

---

## 4. The trusted-signer allowlist

Check 14 (PE/signature) and the file-trust logic behind the registry/prefetch/execution scanners all bottom out in one function. It walks a certificate chain, pulls the signer's display name, lowercases it, hashes it, and compares that hash against a hardcoded table of 76 values.

The interesting part is that none of the Windows APIs it calls to do this (`WinVerifyTrust`, `CertGetNameStringA`, `CreateFileW`, and three `WTHelper*` chain-walking functions) show up anywhere in the import table. The function resolves every one of them itself, by walking the process's own loaded-module list, scanning each module's export table, and hashing export names until one matches a hardcoded target. From a static import scan, the function looks like it can't verify a signature at all.

That's the same shape as [omni](https://github.com/annihilatorq/omni), a small header-only C++ library built exactly for this: walking the PEB's loaded-module list, scanning export tables, and resolving a function by a hash of its name instead of a string, so the import never appears in the PE's import table. The library's own hash is a stock, case-insensitive FNV-1a; Omnis instead uses a different, case-sensitive base per call site, so either this was hand-rolled to the same recipe, or built on a library like it with the hashing swapped out.

62 of the 76 signer hashes were cracked by hashing candidate publisher names and matching the result. The allowlist is a mix of OS/driver publishers, game studios, and the kind of software you'd actually expect on a gamer's PC:

```text
microsoft corporation           microsoft windows               microsoft windows publisher
microsoft windows hcp           nvidia corporation               roblox corporation
discord inc.                    valve / valve corp.              riot games, inc.
rockstar games, inc.            electronic arts, inc.            epic games inc.
battleye innovations e.k.       winsider seminars & solutions    brave software, inc.
obs project, llc                videolan                        notepad++
github, inc.                    google llc                       adobe inc. / systems inc.
python software foundation      the qt company oy                openjs foundation
...and 49 more
```

Any binary signed by one of these 62 publishers is treated as trusted rather than flagged, no matter what the binary actually is.

---

## 5. Server-driven detection: YARA and Lua

The hardcoded checks above are a small, fixed menu. The part designed to grow after shipping is a sandboxed Lua 5.4 runtime plus an embedded libyara, both fed by the server at scan time rather than baked into the binary.

### YARA

`libyara` is compiled in with the `pe`, `elf`, `dotnet`, `hash`, and `authenticode` modules, enough for real binary triage, not just string matching. The rules themselves never ship inside the EXE. They arrive over `customy`/`adm/strings` and are unwrapped with the same scheme the binary uses for its own obfuscated strings:

```text
pt[i] = b64decode(rule)[i] ^ OBK_KEY[i % 32] ^ KS[i % 36]
```

with a fixed key string and keystream baked into `.text`. Results land per-file inside each `custom_detection_log` record (`{sha256, path, time_stamp, error, duration_ms, succeeded}`).

### Lua

The runtime is statically linked and only ever loads bytecode, never source text, with a 1000-instruction hook plus a wall-clock deadline to stop a runaway script. The sandbox only pulls in `_G`, `table`, `string`, `math`, and `utf8`. There's no `io`, `os`, `package`, `debug`, `coroutine`, `require`, or `dofile`, so a script can't open files or spawn processes directly.

What it gets instead is a curated native API that does the filesystem and registry work on the script's behalf:

```text
add_path_processes_list  0x1400CB640    processIDs     0x1401780C0
__omnis_unwrap           0x14016EAF0    yara           0x140178B00
bootTime                 0x14016F000    yaraObf        0x14016E110
prefetch                 0x1401739E0    events         0x1401790C0
journal                  0x14016DA80    lastWrite      0x1401793E0
userAssist               0x140173FC0    createdAt      0x140179900
shimcache                0x140174A90    dps            0x140179E20
amcache                  0x140175870    regKey         0x14017A140
pcaClient                0x140175E80    regSubkeys     0x14017A680
drives                   0x140176490    regValues      0x14017ABC0
walk                     0x1401767B0    regLastWrite   0x14017B640
fileSize                 0x140177160    serviceIDs     0x14017BB80
subDirs                  0x140177680    firstBytes     0x14017C5C0
uninstallDir             0x140177BA0    log (global)   0x140183020
                                        dump (global)  0x140182B80
```

Script source comes from the server as `{id, name, code}`, where `code` is the compiled Lua, base64'd and XOR'd the same way as everything else. A small JSON bridge marshals strings, numbers, and booleans between Lua and C++ in both directions, which is how a native's return value turns into a field in the final report.

So the sandbox genuinely restricts process access: no raw syscalls, no shelling out. But it hands the script a forensic toolkit broad enough to read almost anything on disk or in the registry that the natives expose, gated only by whatever logic the script itself contains. There's no capability check on which paths or registry keys a script is allowed to touch.

---

## 6. Scoring

`verdict` is three percentages, `clean`/`suspicious`/`cheating`, the share of checks that landed in each of three internal labels, summing to 100. `coverage` is simply how many checks produced a result out of the total. An empty detection list defaults to `clean = 100.0`, which is reasonable on its own, but combined with the single-attempt scan from earlier, it also means a scan that silently failed most of its checks reports as clean instead of inconclusive.

`risk_score` is the one number that's actually protected: it comes from a weight vector, sorted by severity, computed inside the same VM-protected code as the spoofer check. Out of everything in this client, that's the one piece worth hiding, since the alternative is telling every scanned player exactly how much each signal counts against them.

---

## Takeaways

The crypto library choice is solid; the protocol wrapped around it isn't. Half the endpoints skip the token, responses aren't authenticated, and a single bad response from the server silently turns the whole scan into "clean, nothing found." That's the signature of code assembled from an AI assistant rather than written by someone who has shipped a hostile-network client before.
