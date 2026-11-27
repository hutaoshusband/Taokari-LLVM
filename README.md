# Taokari LLVM - Built to survive the post-D810 era

![Taokari](docs/Taokari_Banner.png)

<p align="center">
  <a href="https://discord.com/invite/dUCNKkS2Ve"><img src="docs/card-discord.svg" alt="Discord Community" width="340" /></a>
  &nbsp;&nbsp;
  <a href="https://fireflyprotector.xyz"><img src="docs/card-firefly.svg" alt="FireflyProtector" width="340" /></a>
</p>

![LLVM](https://img.shields.io/badge/LLVM-22.1.2-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20AArch64%20IR-informational)
![Pass Manager](https://img.shields.io/badge/pipeline-new--PM%20bridge%20%2B%20MIR%20codegen-orange)
![License](https://img.shields.io/badge/license-Apache--2.0%20%2B%20LLVM%20exceptions-green)

Taokari is a fork of [Arkari](https://github.com/komimoe/Arkari) (in the Goron / Hikari / OLLVM lineage), built around one question:

> **What makes an obfuscator survive a serious analyst on IDA Pro 9.2 + D810?**

Not more naive IR passes: D810 folds those, and the Hex-Rays microcode lifter sees clean IR patterns right through them. Taokari pushes the fight where IR simplifiers cannot follow: below register allocation in Machine IR, into a per-function bytecode VM, through unfoldable runtime-mixed IR transforms, and behind native integrity and anti-tamper guards.

---

## Why Taokari and not Arkari?

Taokari keeps the solid foundation from Arkari (flattening, indirect calls, indirect branches, indirect globals, constant and string encryption, MSVC RTTI hiding, and Windows SEH / funclet safety) and adds what Arkari lacks:

- **Post-RA Machine-IR (MIR) backend obfuscation** below the LLVM IR optimizer.
- **Optimizer-resistant IR transforms** (`x*(x+1)` unfoldable predicates, volatile runtime-nonce mixing, L3/L4 constant and string fortress modes, opaque constants, and switch-free L4 flattening).
- **Selected-function code virtualization (VMP)** with encrypted bytecode, per-function interpreters, PC/stack encryption, opmap self-verification, handler hardening, and safety budgets.
- **Function outlining, dynamic anti-debug checks, native integrity, Itanium + MSVC RTTI erasure, and cross-format metadata hygiene**.

---

## Technical Breakdown

### 1. Machine-IR (Backend) Obfuscation

Implemented as a `MachineFunctionPass` scheduled at the start of `X86PassConfig::addPreEmitPass()`, after register allocation and instruction scheduling. Because these sequences are emitted below LLVM IR, `opt`, LTO IR passes, and IR-level deobfuscators never see them in clean form.

| Sub-pass | What it emits (x86-64, net-neutral, side-effecting) | Defeats |
| --- | --- | --- |
| `dirtybytes` | Runtime stack-dependent parity guards (`rsp*(rsp+1)`, `rsp*(rsp-1)`, `rsp<<1` variants; no fixed `cmp rsp, rsp`) skipping dead `ud2`/`int3`/`lock` trap bytes | Linear-sweep disassemblers (skipped trap bytes desync decoding) and static guard pattern matching |
| `junk` | `pushfq; push rax; xor byte ptr [rsp], imm8; xor byte ptr [rsp], imm8; pop rax; popfq` | Naive dataflow analysis that assumes memory stores are semantically live |
| `sub` | Rotating substitution family: `lea rax, [rax+0x13]; sub rax, 0x13`, double-`neg`, and flag-free double-`not` | Microcode lifters that must model address arithmetic and flag-preserving identities |
| `unmodelled` *(Fortress)* | Runtime stack guard skipping a `vmcall` + VEX-coded SIMD byte sequence | Microcode lifters with incomplete privileged/VEX modeling |
| `sse` *(Fortress)* | Body-walking anti-microcode-lift guards (`-taokari-mir-sse-prob`) interleaved across function bodies | CFG-directed lifters that skip entry-only blobs and cleanly lift body SSE ops |
| `fakebounds` / `fakeprologue` *(Fortress)* | Guarded fake frame sequences (`push rbp; mov rbp, rsp; sub rsp, 0x20; leave; ret; ...`) | Disassembler function-boundary heuristics |
| `split` *(Fortress)* | Post-RA entry-block split into a `pushfq; popfq; jmp` trampoline and a separated machine body block | Static function-entry and prologue recovery |

```text
upstream/taokari/llvm/lib/CodeGen/TaokariMachineObf/TaokariMachineObf.cpp
upstream/taokari/llvm/include/llvm/CodeGen/TaokariMachineObf.h
upstream/taokari/llvm/lib/Target/X86/X86TargetMachine.cpp   :: addPreEmitPass()
upstream/taokari/llvm/lib/Target/AArch64/AArch64TargetMachine.cpp
```

Key engineering details (see [`docs/MACHINE_IR_OBFUSCATION.md`](docs/MACHINE_IR_OBFUSCATION.md)):

- **Safety gate (`assessMirSafety`)**: refuses non-x86-64 targets, EH/funclet/personality functions for structure-sensitive sub-passes (`split`, `fakeprologue`, `sse`, `unmodelled`), EH-pad entry blocks for `split`, and ELF functions whose post-PEI frame keeps live data below `RSP` (SysV red-zone protection).
- **Release verifier and reproducer minimizer**: `-taokari-mir-release-verify` (default on) runs `MachineFunction::verify()` after transforms; `-taokari-mir-strict` makes failures fatal, and `-taokari-mir-reproducer-dir=<dir>` dumps reduced `.mir` + `.repro.json` files with absolute paths stripped.
- **Deterministic per-sub-pass probabilities**: `-taokari-mir-<pass>-prob=0..100` uses `stablePercentHit` hashing `<function>:<subpass>`, plus per-function annotation tokens (`+mir`, `-mir`, `+mir:<subpass>`, `-mir:<subpass>`). Note that `MetadataHygiene` snapshots MIR tokens onto function attributes before stripping `llvm.global.annotations`, so `+mir` annotations still work under `-taokari-max`.
- **Target status**: complete on Windows x64 (COFF), best-effort on Linux x64 (ELF red-zone-gated), and registered as a gated no-op on AArch64 while native AArch64 emission is planned ([`docs/MACHINE_IR_AARCH64_PARITY.md`](docs/MACHINE_IR_AARCH64_PARITY.md)).
- **Dual-PM classes**: includes both `TaokariMachineObfLegacy` (the active `addPreEmitPass` codegen path) and `TaokariMachineObfPass` (`isRequired() = true`) for future `X86CodeGenPassBuilder` wiring.

---

### 2. Optimizer-Resistant IR Pipeline

All IR passes live under `upstream/taokari/llvm/lib/Transforms/Obfuscation/` and run inside `ObfuscationPassManager`, hooked into LLVM's New Pass Manager via `ObfuscationPassManagerPass` (`PassBuilderPipelines.cpp`), with `MetadataHygieneNewPMPass` and `OpaqueConstantNewPMPass` also available as standalone New-PM twins.

Flags are exposed in two namespaces: `-irobf-*` (Arkari-compatible) and `-taokari-*` (aliases). Levels range from `0` to `4`.

| Pass | Flag | Levels | What Taokari implements |
| --- | --- | --- | --- |
| **Control-flow flattening (`fla`)** | `-taokari-fla` | 0-4 | Rolling-XOR dispatch state, per-function state key, random per-BB case IDs, opaque-gated fake cases, Fortress polymorphic dispatchers (L3), and jump-table-free / `-taokari-fla-indirectbr-dispatch` dispatchers (L4) that defeat IDA switch recovery. Skips EH-heavy functions. |
| **Bogus control flow (`bcf`)** | `-taokari-bcf` | 0-4 | Unfoldable `x*(x+1)` opaque guards (seeded from algebraic, pointer, stack, global, environment, or runtime-nonce contexts), L2 fake-body mutation, L3 fake switch/error structures, configurable `-taokari-bcf-before-fla` / `-taokari-bcf-after-fla`, `-taokari-bcf-loops`, and `maxInsts`/`maxBlocks` budgets. |
| **Mixed Boolean Arithmetic (`mba`)** | `-taokari-mba` | 0-4 | `add`/`sub`/`xor`/`and`/`or` identities built with `IRBuilder<NoFolder>`, `-taokari-mba-prob`, `-taokari-mba-max-substitutions` cap, multi-round L2+ with runtime-nonce mixing, and MBA-hardened flattening state updates. |
| **Opaque constants (`ocnst`)** | `-taokari-ocnst` | on/off | Rewrites plain integer constants (`>= -taokari-ocnst-min-bits`, default 16) into XOR expressions of per-function runtime-seeded values. Lighter than `cie`, composable with `cie`, and safe inside EH personality functions. |
| **Constant encryption (`cie` / `cfe`)** | `-taokari-cie`, `-taokari-cfe` | 0-4 | Integer and FP constant encryption with volatile runtime seed mixing (`-taokari-const-volatile-seed`), optional `-taokari-const-decryptor-mba`, L3 per-function encrypted `.cie.pool` + `.cie.pool.ref` + outlined `.cie.shard.<n>` helpers, and L4 page-table pool lookup (`pageTablePoolRef`) plus `-taokari-cie-no-dedup`. |
| **String encryption (`cse`)** | `-taokari-cse` | 0-3 | Non-equal encrypted status sentinels, per-build nonce, random key schedule (8-32 bytes), UTF-16 support, anchored string table images, stack/heap/re-encrypt placement, deferred scrubbing of safe local aliases across returns, and L3 Fortress tier (auto-enabled at `level >= 3`: MBA/flattened/indirect-call decryptor, sharded pools, fake decoy pools, page-table pool lookup, delayed decrypt, and fortified helpers). |
| **Indirect calls / branches / globals** | `-taokari-icall`, `-taokari-indbr`, `-taokari-indgv` | 0-4 | Two-tier page tables, `maskCipher` 16-transform cipher, AArch64 PAC paths (`+pauth`), L3 call-shard thunks (`icall`), critical-edge splitting (`indbr`), TLS/DLL-import/EH exclusions and `-taokari-indgv-no-dedup` (`indgv`). |
| **Function outlining (`outline`)** | `-taokari-outline` | 0-3 | Splits single-successor basic-block tails into internal shard helpers (L1), opaque shard names + XOR arg/return scrambling + decoy shards + max-insts guardrail (L2), and L3 Fortress multi-layer split + token-switched dispatcher + integrity guard + fake call graph, plus opt-in `-taokari-outline-cross-pool`. |
| **Dynamic anti-debug (`dyn`)** | `-taokari-dyn` | 0-3 | Opt-in runtime debugger/timing probes (Win32 `IsDebuggerPresent` / `CheckRemoteDebuggerPresent` / `QueryPerformanceCounter`; Linux x64 `getppid` / `ptrace` / `clock_gettime` / `/proc/self/status`) with decoy checks, opaque result mixing, shared `__taokari_dyn_tamper` flag, delayed placement, indirect probes, and anti-patch sentinel. Off by default and excluded from `-taokari-max`. |
| **Native integrity (`nativeint`)** | internal / `-taokari-max` | on/off | Per-function entry hash check over a private byte pool with tamper exit path, plus post-link `.text` hash patching (`testing/scripts/taokari_postlink_hash.py`) for PE and ELF. |
| **RTTI eraser (`rtti`)** | `-taokari-rtti` | on/off | BLAKE3-keyed type-name rewriting (requires `randomSeed`). Dispatches by target ABI: `MsRttiEraser` on COFF/MSVC, `ItaniumRttiEraser` (`_ZTS` strings) on ELF. |
| **Metadata hygiene (`meta`)** | `-taokari-meta` | 0-4 | Strips `llvm.ident`, `llvm.commandline`, IR debug metadata, and source paths; renames internal helpers; supports `exportAllowlist`; and randomizes helper section names for PE, ELF, and Mach-O at L3+. |
| **Code virtualization (`vmp`)** | `-taokari-vmp` | 0-3 | Selected-function bytecode VM (details below). Runs early in the IR pipeline so generated interpreter functions are hardened by downstream MBA, flattening, indirect calls, and MIR passes. |

### 3. Selected-Function Code Virtualization (VMP)

Functions marked with `__attribute__((noinline, annotate("+vmp")))` (or globally selected with `-taokari-vmp`) are lowered to encrypted bytecode executed by a per-function cloned interpreter:

- **Bytecode and ISA hardening**: per-build ISA/opcode permutation tables, separated immediate streams, runtime-derived decryption keys, PC encryption, stack/locals encryption between handlers, integrity tags, opmap self-verification, fake handlers, and anti-frequency padding (`-taokari-vmp-padding=N`).
- **Interpreter hardening**: indirect handler dispatch, handler-body MBA/BCF/flattening/MIR noise, varied tamper responses, cross-function VM state, and optional dynamic anti-debug/anti-emulation hooks inside the interpreter loop.
- **IR coverage and safety guards**: `void` functions, raw `switch` lowering, `memcpy`/`memset`/`memmove` intrinsics, multi-index and struct-field GEPs, pointer args/returns in direct calls, indirect function-pointer calls with split-around fallback, function splitting around unsupported IR, `INT_MIN / -1` signed div/rem overflow guards, and compatibility reporting (`-taokari-vmp-compat-report=<path>`).
- **Runaway-compile safety budgets** (enabled by default):
  - `-taokari-vmp-max-back-edges=64` (rejects hot loops)
  - `-taokari-vmp-max-bytecode-expansion=32` (caps bytecode-to-IR ratio)
  - `-taokari-vmp-max-bytecode-words=2048` (overridable per function via `vmp-budget=N` annotation)

### 4. Codegen Budgeting, Diagnostics, and Profiles

- **Basic register allocation (`-taokari-ra-basic`)**: enabled by default whenever Taokari obfuscation is active (uses the priority-based basic RA instead of greedy during optimized codegen to avoid compile-time blowups on large obfuscated CFGs; plain builds still use greedy).
- **Post-obfuscation cleanup budget (`-taokari-cleanup-max-insts=4096`)**: bounds the final `InstCombine` pass on heavily expanded functions while keeping `SimplifyCFG`, `ADCE`, and `GlobalDCE` active.
- **Telemetry**: `-taokari-report` prints merged pass configuration and per-pass coverage counters (`scanned`, `eligible`, `skipped_*`, `rewritten`); `-taokari-coverage-report=<path>` writes the same counters as TSV.
- **Profiles and config wizard**: JSON configs support recursive `"extends"` inheritance. Ready-made profiles live in `testing/configs/profile-*.json` (`dev`, `balanced`, `strong`, `fortress`, `mobile`, `debuggable-strong`, `vmp-spear`), or can be generated with `scripts/taokari-config-wizard.py`.

---

## Usage

### Per-function annotations

```c
// Enable and force level 4 flattening on one function
__attribute__((annotate("+fla ^fla=4")))

// Opt out of MBA on one function
__attribute__((annotate("-mba")))

// Virtualize a sensitive function with a custom bytecode ceiling
__attribute__((noinline, annotate("+vmp vmp-budget=8192")))

// Machine-IR layer grammar (+mir / -mir / +mir:<subpass> / -mir:<subpass>)
__attribute__((annotate("+mir:unmodelled")))
```

### Tiered recipes (Windows)

For most projects, start with the **Strong blanket** (`build_strong.bat`): every cheap IR pass + MIR fortress + NativeIntegrity without global VMP, keeping compile times bounded and binaries noisy in IDA without interpreter overhead on hot paths.

```bat
build_strong.bat                 :: builds built-in demo target
build_strong.bat my_app.c        :: builds your source
```

Grow toward targeted VMP by annotating sensitive functions with `+vmp` and running `build_max_protection.bat`:

```bat
build_max_protection.bat
build_max_protection.bat my_app.c
```

Both scripts also honor `TAOKARI_SKIP_CLANG_REFRESH=1` (reuse existing local `clang.exe`) and `TAOKARI_FAST_CODEGEN=1` (faster local iteration with larger binaries).

### Manual CLI invocation

Full preset (all IR passes + MIR + VMP within default safety budgets):

```bat
clang -O2 -mllvm -taokari-max main.c -o main_max.exe
```

Use `-mllvm -taokari-max-no-vmp` to keep every other max-strength pass enabled while restricting VMP to `+vmp`-annotated functions. Selective `-taokari-max-no-<pass>` (`fla`, `mba`, `const`, `indirects`, `bcf-before`, `bcf-after`, `mir`) flags are also available.

Explicit per-pass pipeline:

```bat
clang -O2 -mllvm -taokari ^
    -mllvm -taokari-fla -mllvm -taokari-level-fla=4 ^
    -mllvm -taokari-bcf -mllvm -taokari-level-bcf=2 ^
    -mllvm -taokari-bcf-before-fla -mllvm -taokari-bcf-after-fla ^
    -mllvm -taokari-mba -mllvm -taokari-mba-prob=40 ^
    -mllvm -taokari-cie -mllvm -taokari-level-cie=2 ^
    -mllvm -taokari-cfe -mllvm -taokari-level-cfe=2 ^
    -mllvm -taokari-cse -mllvm -taokari-icall -mllvm -taokari-indbr ^
    -mllvm -taokari-indgv -mllvm -taokari-rtti ^
    -mllvm -taokari-meta -mllvm -taokari-level-meta=3 ^
    -mllvm -taokari-mir=dirtybytes,junk,sub,split,fakeprologue ^
    -mllvm -taokari-cfg=testing\configs\profile-strong.json ^
    main.c -o main_obf.exe
```

For MSVC ABI builds, replace `clang` with `clang-cl` and pass `/std:` / `/EHsc` as usual.

---

## Build

Taokari builds with CMake + Ninja from `upstream/taokari/llvm` into `build/taokari-local/` (Windows) or `build/taokari-linux/` (Linux). Build trees are git-ignored.

**Windows prerequisites:** Visual Studio with the C++ workload, Ninja, CMake 3.20+, Python 3.10+, and `VCPKG_ROOT` pointing at a `vcpkg` checkout with `libxml2` (`x64-windows-static`).

| Script | Purpose |
| --- | --- |
| `scripts\configure-release.ps1` | First-time CMake + Ninja configure (`clang;clang-tools-extra;lld;lldb`, targets `X86;AArch64`, runtimes `compiler-rt;openmp`, static CRT). |
| `scripts\build-cached.ps1` | Incremental build using the existing `build\taokari-local` cache. |
| `scripts\build-clang.cmd` | One-shot `ninja clang opt llvm-config` after sourcing `VsDevCmd.bat`. |
| `scripts\build-external.cmd [JOBS]` | Spawns a background build in a separate console window. |
| `scripts\build-status.cmd` | Prints the latest `build-logs\taokari-build-*.log`. |
| `scripts\build-stop.cmd` | Stops running `ninja`/`cl`/`cmake` processes. |
| `scripts\build-linux.sh` | Linux x86-64 smoke build and test script (see [`docs/BUILD_LINUX.md`](docs/BUILD_LINUX.md)). |

```bat
:: 1. Configure (once), with VCPKG_ROOT set:
powershell -ExecutionPolicy Bypass -File scripts\configure-release.ps1

:: 2. Incremental build:
scripts\build-clang.cmd
```

See [`docs/BUILD.md`](docs/BUILD.md), [`docs/BUILD_LINUX.md`](docs/BUILD_LINUX.md), and [`docs/BUILD_INTEGRATION.md`](docs/BUILD_INTEGRATION.md) for CMake/Ninja/Visual Studio integration details.

---

## Testing & Verification

The test harness compiles every fixture plain and obfuscated using the locally built Taokari compiler and checks stdout and exit codes against expected outputs:

```powershell
python testing\run_obfuscation_tests.py --keep-going
```

**Matrix options:**

- `--mode {default|o2|lto|clangcl}`: verifies IR survival and MSVC-ABI compatibility across optimization and LTO pipelines.
- `--level {0..4}`: sets `-taokari-level-<pass>=N` (default `4`).
- `--rtti` / `--no-rtti`: toggles RTTI erasure via `testing\configs\rtti.json`.
- `--diff --variants N --runs N`: compiles N fresh randomized variants per cell and executes each N times against a fresh plain baseline.
- `--gates-only`: runs the standalone release-gate suite without running the full case matrix.
- `--benchmark-out report.csv`: records compile-time, runtime, and binary-size overhead.

**Coverage:**

- **58 test cases** in `testing/cases/` covering C, C++, templates, polymorphism and virtual dispatch, exceptions and RAII, Windows SEH and funclets, SSE string routines, strings, constants, MBA, arithmetic/bitwise logic, control flow, dynamic memory, file I/O, multithreading, STL containers, inline asm, FLA stress fixtures, and an **ImGui** whole-obfuscator stress test.
- **207 verifier scripts** (`testing/scripts/verify_*.py`) gating individual passes and invariants: `-O2` opaque predicate survival, MIR byte signatures and `MachineVerifier` liveness, Fortress MIR budget and dirty-guard checks, string heap alignment / pointer lifetime / `catchswitch` PHI safety, VMP capability and DLL/manual-map interop, performance baselines (`testing/performance/run_perf_gate.py`), and headless IDA Pro / Ghidra structural and switch-recovery checks.

See [`testing/README.md`](testing/README.md) for the full test and gate guide.

---

## Platform Matrix & Caveats

See [`docs/PLATFORM_MATRIX.md`](docs/PLATFORM_MATRIX.md) for the full per-target support table. Current boundaries:

- **MIR emission is x86-64 only**: complete on Windows COFF, best-effort (red-zone-gated) on Linux ELF, and a gated no-op on AArch64.
- **Dynamic anti-debug (`dyn`)**: currently emits Win32 and Linux x64 probes (no AArch64 probes yet) and stays off by default, even under `-taokari-max`.
- **Constant encryption at levels 0-1** can be re-folded by later optimizers; level 2+ runtime mixing and L3/L4 pools/shards are what survive `-O2` and LTO ([`docs/CONSTANT_FOLDING_AUDIT.md`](docs/CONSTANT_FOLDING_AUDIT.md)).
- **VMP is selected-function protection**: loader glue, CRT startup, EH-heavy functions, tight hot loops, and unsupported IR stay native or are split around, with exact per-function reasons logged to `-taokari-vmp-compat-report=<path>`.
- **Flattening refuses EH-heavy functions** (`hasPersonalityFn`, invoke/cleanup/catch pads) and oversized/alloca-heavy functions, guarded by `c_seh` and `cpp_funclet`.
- **PDB hygiene**: `-taokari-meta` cleans IR/symbol metadata before object emission, not post-link PDB files. Link with `-Wl,/DEBUG:NONE` for release builds ([`docs/PDB_HYGIENE.md`](docs/PDB_HYGIENE.md)).

---

## Documentation Index

- [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md): complete flags, annotations, JSON schema, and compile-time cost reference
- [`docs/MACHINE_IR_OBFUSCATION.md`](docs/MACHINE_IR_OBFUSCATION.md): Machine-IR backend architecture, safety gate, and sub-passes
- [`docs/PLATFORM_MATRIX.md`](docs/PLATFORM_MATRIX.md): Windows x64, Linux x64, and AArch64 feature matrix
- [`docs/BUILD_INTEGRATION.md`](docs/BUILD_INTEGRATION.md): CMake, Ninja, Visual Studio, and `+vmp` integration guide
- [`docs/BUILD.md`](docs/BUILD.md) / [`docs/BUILD_LINUX.md`](docs/BUILD_LINUX.md): Windows and Linux build guides
- [`docs/OBFUSCATION_INVENTORY.md`](docs/OBFUSCATION_INVENTORY.md): pass inventory across IR and CodeGen
- [`docs/NEW_PM_MIGRATION.md`](docs/NEW_PM_MIGRATION.md): New Pass Manager bridge and migration status
- [`docs/PDB_HYGIENE.md`](docs/PDB_HYGIENE.md): release symbol and PDB stripping notes

---

## License & Credits

Apache License 2.0 **with LLVM Exceptions**. See [`LICENSE.TXT`](LICENSE.TXT).

Taokari is a fork of [Arkari](https://github.com/komimoe/Arkari), itself based on [Goron](https://github.com/amimo/goron), [Hikari](https://github.com/HikariObfuscator/Hikari), and [OLLVM](https://github.com/obfuscator-llvm/obfuscator). Upstream LLVM and obfuscator sources keep their original licenses. See [`NOTICE.md`](NOTICE.md).
