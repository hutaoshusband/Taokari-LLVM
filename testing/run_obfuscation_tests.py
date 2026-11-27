from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TESTING = ROOT / "testing"
IS_WINDOWS = os.name == "nt"
EXE = ".exe" if IS_WINDOWS else ""
OBJ = ".obj" if IS_WINDOWS else ".o"
DEFAULT_BUILD_DIR = "taokari-local" if IS_WINDOWS else "taokari-linux"
DEFAULT_CLANG = ROOT / "build" / DEFAULT_BUILD_DIR / "bin" / f"clang{EXE}"
DEFAULT_CLANG_CL = ROOT / "build" / "taokari-local" / "bin" / f"clang-cl{EXE}"
VSDEVCMD = Path(r"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat")

# Base obfuscation flags: every IR pass enabled at once. RTTI is added by the
# harness because it needs a randomSeed from a config file.
OBF_FLAGS = [
    "-O2",
    "-mllvm", "-taokari",
    "-mllvm", "-taokari-indbr",
    "-mllvm", "-taokari-icall",
    "-mllvm", "-taokari-indgv",
    "-mllvm", "-taokari-fla",
    "-mllvm", "-taokari-bcf",
    "-mllvm", "-taokari-mba",
    "-mllvm", "-taokari-cse",
    "-mllvm", "-taokari-cie",
    "-mllvm", "-taokari-cfe",
]
# `-taokari-max` fortress preset. VMP stays annotation-only (`-no-vmp`) so the
# corpus cannot hang; dedicated VMP gates cover virtualization separately.
MAX_FLAGS = [
    "-O2",
    "-mllvm", "-taokari-max",
    "-mllvm", "-taokari-max-no-vmp",
]
# Passes that accept a 0-4 level. Default tests use the strongest level.
LEVEL_PASSES = ["indbr", "icall", "indgv", "fla", "bcf", "mba", "cie", "cfe"]
DEFAULT_LEVEL = 4
RTTI_CONFIG = TESTING / "configs" / "rtti.json"

COLOR = {
    "reset": "\033[0m",
    "blue": "\033[36m",
    "green": "\033[32m",
    "red": "\033[31m",
    "yellow": "\033[33m",
}

# Build modes. Each adds extra compile/link flags; clang-cl swaps the driver.
# -O2 survival, LTO and clang-cl prove the obfuscated IR still folds correctly
# (or stays encrypted) under whole-program and MSVC-ABI pipelines.
MODE_FLAGS: dict[str, list[str]] = {
    "default": [],
    "o2": [],
    "lto": ["-flto", "-fuse-ld=lld"],
    "clangcl": [],
}
MODE_DRIVER: dict[str, Path] = {
    "default": DEFAULT_CLANG,
    "o2": DEFAULT_CLANG,
    "lto": DEFAULT_CLANG,
    "clangcl": DEFAULT_CLANG_CL,
}


@dataclass(frozen=True)
class Case:
    name: str
    sources: tuple[Path, ...]
    expected_stdout: str | None = None
    expected_exit: int = 0
    includes: tuple[Path, ...] = ()
    link_flags: tuple[str, ...] = ()
    obfuscate_sources: set[Path] = field(default_factory=set)
    # Modes this case runs in. None = all modes. Heavy fixtures (imgui) are
    # default-only: they stress the whole obfuscator, not constant folding.
    modes: tuple[str, ...] | None = None
    # RTTI eraser rewrites MSVC type descriptors; cases with none (pure C) or
    # cases it must not touch opt out here so --rtti skips them cleanly.
    no_rtti: bool = False


@dataclass(frozen=True)
class ReleaseGate:
    name: str
    script: Path
    skippable: bool = False
    # Gates that are Windows-only by construction (MSVC ABI, PE, LoadLibrary,
    # clang-cl). Skipped on non-Windows instead of failing.
    windows_only: bool = False


def case_path(name: str) -> Path:
    return TESTING / "cases" / name


RELEASE_GATES = [
    ReleaseGate("indirect_call_level3", TESTING / "scripts" / "verify_indirect_call_level3.py", windows_only=True),
    ReleaseGate("vmp_release_smoke", TESTING / "scripts" / "verify_vmp_level1.py"),
    ReleaseGate("vmp_overhead_budget", TESTING / "scripts" / "verify_vmp_benchmark.py"),
    ReleaseGate("vmp_polymorphic_builds", TESTING / "scripts" / "verify_vmp_polymorphic_builds.py"),
    ReleaseGate("vmp_isa_randomization", TESTING / "scripts" / "verify_vmp_isa_randomization.py"),
    ReleaseGate("vmp_basic_block_bytecode", TESTING / "scripts" / "verify_vmp_basic_block_bytecode.py"),
    ReleaseGate("vmp_handler_mba", TESTING / "scripts" / "verify_vmp_handler_mba.py"),
    ReleaseGate("vmp_handler_bcf", TESTING / "scripts" / "verify_vmp_handler_bcf.py"),
    ReleaseGate("vmp_handler_mir_noise", TESTING / "scripts" / "verify_vmp_handler_mir_noise.py",
                windows_only=True, skippable=True),
    ReleaseGate("vmp_handler_table_seed", TESTING / "scripts" / "verify_vmp_handler_table_seed.py"),
    ReleaseGate("vmp_cross_bytecode_integrity", TESTING / "scripts" / "verify_vmp_cross_bytecode_integrity.py"),
    ReleaseGate("vmp_cross_function_state", TESTING / "scripts" / "verify_vmp_cross_function_state.py"),
    ReleaseGate("vmp_isolated_state_mode", TESTING / "scripts" / "verify_vmp_isolated_state_mode.py"),
    ReleaseGate("vmp_devirtualization_samples", TESTING / "scripts" / "verify_vmp_devirtualization_samples.py"),
    ReleaseGate("vmp_dynamic_loop", TESTING / "scripts" / "verify_vmp_dynamic_loop.py"),
    ReleaseGate("vmp_anti_trace_config", TESTING / "scripts" / "verify_vmp_anti_trace_config.py"),
    ReleaseGate("vmp_emulation_guard", TESTING / "scripts" / "verify_vmp_emulation_guard.py"),
    ReleaseGate("vmp_dll_load_and_manual_map", TESTING / "scripts" / "verify_vmp_dll_load.py", windows_only=True),
    ReleaseGate("semantic_memory_stress", TESTING / "scripts" / "verify_semantic_memory_stress.py"),
    ReleaseGate("cie_eh_semantics", TESTING / "scripts" / "verify_cie_eh_semantics.py"),
    ReleaseGate("bcf_fla_dispatcher", TESTING / "scripts" / "verify_bcf_fla_dispatcher.py"),
    ReleaseGate("ui_animation_semantics", TESTING / "scripts" / "verify_ui_animation_semantics.py"),
    # Section 22 Phase 1/7: prove -taokari-max + VMP no longer hangs.
    # The budget caps refuse runaway functions; -taokari-max-no-vmp is the
    # escape hatch when VMP is off entirely.
    ReleaseGate("max_build_no_vmp_hang", TESTING / "scripts" / "verify_max_build_no_vmp_hang.py"),
    ReleaseGate("max_build_vmp_budgeted", TESTING / "scripts" / "verify_max_build_vmp_budgeted.py"),
    ReleaseGate("setjmp_eh_unwind_safety", TESTING / "scripts" / "verify_setjmp_unwind_safety.py"),
    ReleaseGate("eh_o0_cfg_safety", TESTING / "scripts" / "verify_eh_o0_cfg_safety.py"),
    ReleaseGate("cie_page_table_ref", TESTING / "scripts" / "verify_cie_page_table_ref.py"),
    ReleaseGate("indbr_fake_recovery", TESTING / "scripts" / "verify_indbr_fake_recovery.py"),
    ReleaseGate("indgv_two_share", TESTING / "scripts" / "verify_indgv_two_share.py"),
    ReleaseGate("indgv_derived_constant", TESTING / "scripts" / "verify_indgv_derived_constant.py"),
    ReleaseGate("nativeint_annotation_order", TESTING / "scripts" / "verify_nativeint_annotation_order.py"),
    # Section 10/12: the new opt-in passes and their full-stack compose.
    ReleaseGate("function_outlining", TESTING / "scripts" / "verify_function_outlining.py"),
    ReleaseGate("dynamic_protection", TESTING / "scripts" / "verify_dynamic_protection.py"),
    ReleaseGate("outline_dyn_fortress_compose", TESTING / "scripts" / "verify_outline_dyn_fortress_compose.py"),
    ReleaseGate("opaque_constant_context", TESTING / "scripts" / "verify_opaque_constant_context.py"),
    ReleaseGate("opaque_constant", TESTING / "scripts" / "verify_opaque_constant.py"),
    ReleaseGate("metadata_hygiene_cxx_link", TESTING / "scripts" / "verify_metadata_hygiene_cxx_link.py"),
    ReleaseGate("string_leak_bar", TESTING / "scripts" / "verify_string_leak_bar.py"),
    ReleaseGate("fake_case_density_bar", TESTING / "scripts" / "verify_fake_case_density_bar.py"),
    ReleaseGate("call_graph_breakage_bar", TESTING / "scripts" / "verify_call_graph_breakage.py"),
    ReleaseGate("symbol_leak_bar", TESTING / "scripts" / "verify_symbol_leak_bar.py"),
    ReleaseGate("indirect_rewrite_count_bar", TESTING / "scripts" / "verify_indirect_rewrite_count_bar.py"),
    ReleaseGate("vmp_signature_divergence_bar", TESTING / "scripts" / "verify_vmp_handler_signature.py"),
    ReleaseGate("mir_survival_bar", TESTING / "scripts" / "verify_machine_obf_l3_boundary_metric.py"),
    ReleaseGate("decompiler_snapshot", TESTING / "scripts" / "verify_vmp_decompiler_snapshot.py",
                skippable=True),
    ReleaseGate("new_pm_metadata_hygiene", TESTING / "scripts" / "verify_new_pm_metadata_hygiene.py"),
    ReleaseGate("new_pm_pipeline", TESTING / "scripts" / "verify_new_pm_pipeline.py"),
    ReleaseGate("profile_validation", TESTING / "scripts" / "verify_profile_validation.py"),
    ReleaseGate("mobile_profile", TESTING / "scripts" / "verify_mobile_profile.py"),
    ReleaseGate("vmp_spear_profile", TESTING / "scripts" / "verify_vmp_spear_profile.py"),
    ReleaseGate("debuggable_strong_profile", TESTING / "scripts" / "verify_debuggable_strong_profile.py"),
    ReleaseGate("new_pm_opaque_constant", TESTING / "scripts" / "verify_new_pm_opaque_constant.py"),
    ReleaseGate("exported_c_api", TESTING / "scripts" / "verify_exported_c_api.py", windows_only=True),
    ReleaseGate("cpp_class_export", TESTING / "scripts" / "verify_cpp_class_export.py", windows_only=True),
    ReleaseGate("plugin_dll", TESTING / "scripts" / "verify_plugin_dll.py", windows_only=True),
    ReleaseGate("static_library", TESTING / "scripts" / "verify_static_library.py", windows_only=True),
    ReleaseGate("budget_warning", TESTING / "scripts" / "verify_budget_warning.py"),
    ReleaseGate("budget_hard_fail", TESTING / "scripts" / "verify_budget_hard_fail.py"),
    ReleaseGate("cfg_callgraph_dump", TESTING / "scripts" / "verify_cfg_callgraph_dump.py"),
    ReleaseGate("linux_build_doc", TESTING / "scripts" / "verify_linux_build_doc.py"),
    ReleaseGate("platform_matrix", TESTING / "scripts" / "verify_platform_matrix.py"),
    ReleaseGate("runtime_overhead_target", TESTING / "scripts" / "verify_runtime_overhead_target.py"),
    ReleaseGate("build_integration_doc", TESTING / "scripts" / "verify_build_integration_doc.py"),
    ReleaseGate("config_inheritance", TESTING / "scripts" / "verify_config_inheritance.py"),
    ReleaseGate("definition_of_done", TESTING / "scripts" / "verify_dod.py", skippable=True),
    ReleaseGate("linux_smoke_script", TESTING / "scripts" / "verify_linux_smoke_script.py"),
    ReleaseGate("aarch64_smoke_script", TESTING / "scripts" / "verify_aarch64_smoke_script.py"),
    ReleaseGate("linux_dynamic_protection", TESTING / "scripts" / "verify_dynamic_protection_linux.py", skippable=True),
    ReleaseGate("itanium_rtti_eraser", TESTING / "scripts" / "verify_itanium_rtti_eraser.py", skippable=True),
    ReleaseGate("linux_metadata_hygiene", TESTING / "scripts" / "verify_metadata_hygiene_linux.py", skippable=True),
    ReleaseGate("exceptions_xboundary", TESTING / "scripts" / "verify_exceptions_xboundary.py"),
    ReleaseGate("cie_wide_int_os", TESTING / "scripts" / "verify_cie_wide_int_os.py"),
    ReleaseGate("dlopen_dlsym", TESTING / "scripts" / "verify_dlopen_dlsym.py", skippable=True),
    ReleaseGate("elf_integrity", TESTING / "scripts" / "verify_elf_integrity.py", skippable=True),
    ReleaseGate("setjmp_flatten_safety", TESTING / "scripts" / "verify_setjmp_flatten_safety.py"),
    ReleaseGate("aarch64_indirect_ir", TESTING / "scripts" / "verify_aarch64_indirect_ir.py", skippable=True),
    ReleaseGate("max_preset_semantics", TESTING / "scripts" / "verify_max_preset_semantics.py"),
    ReleaseGate("perf_baseline", TESTING / "scripts" / "verify_perf_baseline.py", skippable=True),
    ReleaseGate("machine_obf_aarch64_noop", TESTING / "scripts" / "verify_machine_obf_aarch64_noop.py", skippable=True),
    ReleaseGate("mir_redzone_safety", TESTING / "scripts" / "verify_mir_redzone_safety.py", skippable=True),
    ReleaseGate("max_no_mir", TESTING / "scripts" / "verify_max_no_mir.py"),
    ReleaseGate("ocnst_wide_constant", TESTING / "scripts" / "verify_ocnst_wide_constant.py"),
    ReleaseGate("fla_limit_pin_determinism", TESTING / "scripts" / "verify_fla_limit_pin_determinism.py"),
    ReleaseGate("tls_section_randomization", TESTING / "scripts" / "verify_tls_section_randomization.py"),
    ReleaseGate("meta_section_preservation", TESTING / "scripts" / "verify_meta_section_preservation.py"),
    ReleaseGate("cie_bitint_odd_width", TESTING / "scripts" / "verify_cie_bitint_odd_width.py"),
    ReleaseGate("mir_redzone_recovery", TESTING / "scripts" / "verify_mir_redzone_recovery.py"),
    ReleaseGate("fla_bcf_noise_exemption", TESTING / "scripts" / "verify_fla_bcf_noise_exemption.py"),
    ReleaseGate("bcf_junk_dominance", TESTING / "scripts" / "verify_bcf_junk_dominance.py"),
    ReleaseGate("ra_basic_flag", TESTING / "scripts" / "verify_ra_basic_flag.py"),
    ReleaseGate("cse_helper_fortification", TESTING / "scripts" / "verify_cse_helper_fortification.py"),
    ReleaseGate("cse_control_flow", TESTING / "scripts" / "verify_cse_control_flow.py"),
    ReleaseGate("cse_pointer_lifetime", TESTING / "scripts" / "verify_cse_pointer_lifetime.py"),
    ReleaseGate("cse_catchswitch_phi", TESTING / "scripts" / "verify_cse_catchswitch_phi.py", windows_only=True),
    ReleaseGate("fast_codegen", TESTING / "scripts" / "verify_fast_codegen.py", windows_only=True),
    ReleaseGate("cleanup_budget", TESTING / "scripts" / "verify_cleanup_budget.py"),
    ReleaseGate("cse_heap_alignment", TESTING / "scripts" / "verify_cse_heap_alignment.py"),
]

IMGUI = TESTING / "vendor" / "imgui"
CASES = [
    Case("c_console", (case_path("c_console") / "src" / "main.c",), "c-console:104\n"),
    # Arithmetic & logic operator fixture: + - * / %, unary, pre/post
    # inc/dec, all relational operators, short-circuit &&/||/!, ternary on
    # int and FP. Exercises ConstantInt/FP encryption and MBA on add/sub.
    Case("arith_logic", (case_path("arith_logic") / "src" / "main.c",), "arith:6160:5775:42:110:142:301.142857\n"),
    # Bitwise & shift operator fixture: AND/OR/XOR/complement on int and
    # unsigned, << >>, every compound bit-assignment form, set/clear/toggle
    # bit-mask idioms, and a byte-order probe. Validates ConstantIntEncryption
    # and MBA on AND/OR/XOR under -O2/LTO.
    Case("bit_ops", (case_path("bit_ops") / "src" / "main.c",), "bitops:4043304975:253011243:896:31:2\n"),
    # Atomics fixture: atomic fetch_add/load, compare_exchange_weak CAS loop,
    # and acquire/release fences (lock-free counter + ticket pattern). Stresses
    # the obfuscator on atomic memory operations and ordering barriers.
    Case("atomics", (case_path("atomics") / "src" / "main.c",), "atomics:1:2:0:7:2:120\n"),
    # Callback / function-pointer fixture: a function-pointer table, indirect
    # dispatch through a pointer parameter, a higher-order map, and a fold that
    # selects a different callee per iteration. Stresses IndirectCall and the
    # indirect-branch handling around computed dispatch.
    Case("callback", (case_path("callback") / "src" / "main.c",), "callback:13:20:3:30\n"),
    # Large switch fixture: a 32-arm switch with a jump-table shape, a
    # fallthrough chain, and a default arm. Stresses Flattening, LowerSwitch
    # and switch-recovery resistance.
    Case("large_switch", (case_path("large_switch") / "src" / "main.c",), "switch:807:837:-1:15:15170\n"),
    # Virtual dispatch fixture: abstract base + three derived shapes, vtable
    # lookups through base pointers, and a polymorphic fold. Stresses
    # IndirectCall/IndirectBranch around vtable loads and the RTTI eraser.
    Case("virtual_dispatch", (case_path("virtual_dispatch") / "src" / "main.cpp",),
         "vdispatch:32:45:15:174\n"),
    # Static-local initialization fixture: function-local statics with
    # thread-safe init guards, global object constructors, and lazy cached
    # init. Stresses the __cxa_guard_atomic and global-init lowering under
    # all IR passes.
    Case("static_init", (case_path("static_init") / "src" / "main.cpp",),
         "staticinit:102:103:100:101:20:20\n"),
    # Thread-local storage fixture: thread_local scalar / array / pointer
    # variables touched from worker threads, each getting its own instance.
    # Stresses the _tls_index / __tls_array access pattern and per-thread
    # initialization under all IR passes.
    Case("thread_local_storage", (case_path("thread_local_storage") / "src" / "main.cpp",),
         "tls:10:88:9990904:29973024\n"),
    # Pointer-heavy C fixture: strided pointer sums, GEP matrix trace,
    # pointer-to-pointer walk, a malloc/free linked list, and byte-cast
    # aliasing. Stresses GEP lowering, aliasing assumptions and the
    # indirect-global handling of pointer-shaped state.
    Case("pointer_heavy", (case_path("pointer_heavy") / "src" / "main.c",),
         "ptrs:22:18:60:13539:10\n"),
    # Math-heavy fixture: Horner polynomial evaluation, integer square root,
    # a 64x64->128 high-multiply, a trigonometric accumulation, and modular
    # exponentiation. Stresses ConstantFPEncryption / ConstantIntEncryption
    # and MBA on FP and wide-integer math, and FP precision preservation.
    Case("math_heavy", (case_path("math_heavy") / "src" / "main.c",),
         "math:57.5000:1024:1305938385386173474:4.0709:407\n",
         link_flags=("-lm",)),
    # Parser / state-machine fixture: a recursive-descent arithmetic parser
    # (mutual recursion + many branches) and a DFA-style number validator with
    # 7 states. Stresses Flattening, BCF and IndirectBranch on dense branching
    # and recursive control flow.
    Case("parser_state_machine", (case_path("parser_state_machine") / "src" / "main.c",),
         "parser:22:1:1:-1:-1\n"),
    # Hashing fixture: FNV-1a 64, djb2, table-driven CRC32, and an 8-bit
    # Pearson hash. Stresses ConstantIntEncryption on lookup tables and MBA
    # on the bitwise mixing loops.
    Case("hashing", (case_path("hashing") / "src" / "main.c",),
         "hash:17972933699863945481:490021557:3042874451:193\n"),
    # Allocator-heavy fixture: a free-list pool allocator with alloc/free
    # counts, linked chains, and a churn loop that reuses freed blocks.
    # Stresses dynamic memory + pointer-shaped state under all IR passes.
    Case("allocator_heavy", (case_path("allocator_heavy") / "src" / "main.c",),
         "alloc:70:20:448:32:8\n"),
    # Tiny AES fixture: a compact AES-128 ECB (S-box, key expansion, GF(2^8)
    # Multiply, ShiftRows/MixColumns) on the FIPS-197 canonical vector with an
    # encrypt->decrypt roundtrip check. Stresses ConstantIntEncryption on the
    # S-box/rsbox tables and MBA on the bitwise MixColumns math.
    Case("tiny_aes", (case_path("tiny_aes") / "src" / "main.c",),
         "aes:308379226:1470713721:1\n"),
    # Compression fixture: run-length encoding and a sliding-window LZ77-style
    # matcher, each with a compress->decompress roundtrip check. Stresses
    # offset/pointer arithmetic and back-reference handling under all IR passes.
    Case("compression", (case_path("compression") / "src" / "main.c",),
         "compress:34:1:26:1:31:60\n"),
    # JSON parser fixture: a self-contained recursive-descent JSON parser
    # extracting object/array/string/number/bool/null counts and a number
    # checksum. Stresses recursive control flow + string scanning under all
    # IR passes.
    Case("json_parser", (case_path("json_parser") / "src" / "main.c",),
         "json:2:2:9:8:3:1:60\n"),
    # Mixed C/C++ build fixture: a C core (extern "C" functions) linked with a
    # C++ main using classes + templates. Proves the cross-language ABI and
    # mixed TU compile survive obfuscation.
    Case("mixed_c_cpp", (case_path("mixed_c_cpp") / "core.c",
                         case_path("mixed_c_cpp") / "src" / "main.cpp",),
         "mixedcc:185:1641:1000\n"),
    # Control-flow & loop fixture: nested if/switch/for/while/do-while,
    # break/continue/goto/return, comma operator, recursive factorial and a
    # recursive BST built with malloc. Stresses Flattening, IndirectBranch,
    # LegacyLowerSwitch and BCF opaque predicates.
    Case("control_flow", (case_path("control_flow") / "src" / "main.cpp",), "ctrlflow:3628800:1:702:2208152:460\n"),
    # Indirect branch fixture: computed goto dispatch (5-way table) and a
    # goto-loop. Stresses IndirectBranch page-table routing of BlockAddress
    # targets, including the no-op fallback for out-of-range indices.
    Case("indirect_branch", (case_path("indirect_branch") / "src" / "main.cpp",), "indbr:17:17:20:255:99:45\n"),
    # Indirect branch + C++ EH compatibility fixture: a throw inside a
    # goto-dispatched block must propagate to the caller's catch, and
    # the goto targets must still resolve after IndirectBranch page-table
    # rewrite. Stresses funclet/EH IR coexisting with indirectbr.
    Case("indirect_branch_eh", (case_path("indirect_branch_eh") / "src" / "main.cpp",), "indbr-eh:42:42:-1:99:1\n"),
    # Indirect globals — extended fixture: large struct, const struct,
    # runtime-indexed array, C++ static local. Stresses
    # IndirectGlobalVariable on a wider range of global shapes than the
    # basic c_globals case.
    Case("indirect_globals_struct", (case_path("indirect_globals_struct") / "src" / "main.cpp",), "indgv-struct:10:-6066930265826625388:101:102:103:0\n"),
    # Cross-pass fixture: IndirectGlobalVariable + StringEncryption +
    # ConstantIntegerEncryption in one function. Stresses all three
    # passes composing correctly.
    Case("indgv_x_strenc_x_constenc", (case_path("indgv_x_strenc_x_constenc") / "src" / "main.cpp",), "xpass:taokari-xpass-secret:-6066930261531658089:107\nxpass:taokari-xpass-secret:-6066930261531658085:118\nxpass-done:-6066930261531658089:-6066930261531658085\n"),
    # Functions & parameter passing fixture: value/reference/pointer params,
    # varying return types (int/double/struct), inline, function pointers,
    # std::function, capturing lambdas, and C varargs. Stresses IndirectCall
    # on every call site, struct return ABI, and varargs ABI.
    Case("functions", (case_path("functions") / "src" / "main.cpp",), "functions:15:14:23:23:36:111:25:105:15:7:16\n"),
    # Inheritance & polymorphism fixture: abstract base, multiple inheritance,
    # a virtual-inheritance diamond, virtual destructor, polymorphic delete
    # via unique_ptr, and catch-by-base (RTTI). Stresses IndirectCall on every
    # virtual call, this-adjustment thunks, and MicrosoftRTTIEraser.
    Case("cpp_inheritance", (case_path("cpp_inheritance") / "src" / "main.cpp",), "inherit:272:140:7\n"),
    # Advanced templates fixture: full + partial specialisations, non-type
    # parameter, variadic template, CRTP base, generic Matrix<T> with operator
    # overloads, and a generic bubble_sort. Each instantiation is its own IR
    # function exercised by ConstantIntEncryption/MBA/IndirectCall.
    Case("cpp_templates_adv", (case_path("cpp_templates_adv") / "src" / "main.cpp",), "templates-adv:3:42:15:6:70:165029893\n"),
    # Exceptions & RAII fixture: standard + custom exceptions, multiple catch
    # clauses (order matters), std::throw_with_nested + rethrow_if_nested,
    # RAII destructor order during unwind, noexcept, and exception_ptr capture
    # /rethrow. C++ exceptions lower to funclets on x64; the unwind tables and
    # the exception_ptr ABI are fragile under Flattening + BCF.
    Case("exceptions_raii", (case_path("exceptions_raii") / "src" / "main.cpp",), "exc:2100:3100:1142:4100:100:105:200:15:-3:50\n"),
    # Exception-heavy fixture: destructor-order fingerprint across noinline
    # frames, virtual exception hierarchies, rethrow, exception_ptr across
    # helpers, throw from a virtual override, try/catch in a loop,
    # function-try-block constructors, partial member construction unwind,
    # and catching a heap-allocated exception pointer.
    Case("exceptions_heavy", (case_path("exceptions_heavy") / "src" / "main.cpp",),
         "exc-heavy:123876:30:807:9:8:-103:37:6:-54:12399:43:104:234996\n"),
    # Dynamic memory fixture: scalar new/delete, array new[]/delete[],
    # malloc/free, placement new, unique_ptr with custom deleter, shared_ptr
    # refcount, and weak_ptr expiry. Smart-pointer control blocks are
    # IndirectGlobalVariable targets; refcount arithmetic must stay
    # MBA/ConstantInt-stable; destructor count must stay leak-free.
    Case("dynamic_memory", (case_path("dynamic_memory") / "src" / "main.cpp",), "dynmem:11:15:30:42:77:3119:1101:14\n"),
    # STL containers & algorithms fixture: vector/list/deque/map/unordered_map/
    # set, forward + reverse iterators, std::sort/accumulate/transform/find/
    # count_if, capturing lambdas, range-for, auto. Allocator-backed growth is
    # an IndirectGlobalVariable surface; inlined comparison functors fold under
    # -O2/LTO.
    Case("stl_containers", (case_path("stl_containers") / "src" / "main.cpp",), "stl:45359:6663465:10017:5120:317450\n"),
    # Multithreading & synchronisation fixture: std::thread pool join,
    # std::mutex + lock_guard contention, producer/consumer on
    # condition_variable, std::async + std::future, std::atomic fetch_add.
    # Thread entry points are indirect calls; mutex/atomic ordering must stay
    # race-free after obfuscation.
    Case("multithreading", (case_path("multithreading") / "src" / "main.cpp",), "thread:1480266:4000:10000:59718:12000\n"),
    # File & stream I/O fixture: ofstream/ifstream/fstream in text + binary,
    # ios::out/app/binary, seekg/seekp, hex/oct formatting, and file lifecycle.
    # Exercises the vtable-backed iostream path (IndirectCall) and the hex/oct
    # manipulator constants (ConstantIntEncryption).
    Case("file_io", (case_path("file_io") / "src" / "main.cpp",), "io:168:150:4399400:0xff 0100 00042\n"),
    # Inline assembler & compiler-specifics fixture: GNU inline asm with
    # input/output/clobber constraints, __attribute__((packed)) and
    # __attribute__((aligned(32))) struct layouts, and a packed/asm mix.
    # Inline asm must pass through unchanged; packed GEP offsets must stay
    # byte-exact after ConstantIntEncryption.
    Case("inline_asm", (case_path("inline_asm") / "src" / "main.cpp",), "asm:6912:260:130:305468953:1111:8710\n"),
    # Preprocessor & macros fixture: token paste (##) with two-level
    # indirection, stringize (#), variadic compound-literal arg counting,
    # multi-line do/while(0) clamp macro, conditional #if selection,
    # __LINE__, and static_assert. Macro expansion feeds the int/string
    # constants that ConstantInt/ConstantString encryption must preserve.
    Case("preprocessor", (case_path("preprocessor") / "src" / "main.c",), "preproc:1170:-564375010:4:100:TAO23\n", no_rtti=True),
    # Security & sanitizer-compat fixture: unsigned wrap-around, signed/unsigned
    # division+modulo rounding, signed/unsigned comparison promotion, strict-
    # aliasing-safe memcpy punning, length-bounded string ops, bounds-clamped
    # stack indexing, and INT_MIN/-1 guard. All well-defined; obfuscation must
    # not introduce UB by reassociating signed overflow.
    Case("security_edge", (case_path("security_edge") / "src" / "main.c",), "sec:4294967295:699:701:10:1065353216:827111744:81:0\n", no_rtti=True),
    Case("cpp_console", (case_path("cpp_console") / "src" / "main.cpp",), "cpp-console:144\n"),
    Case("cpp_classes", (case_path("cpp_classes") / "src" / "main.cpp",), "classes:124:taokari\n"),
    Case("cpp_templates", (case_path("cpp_templates") / "src" / "main.cpp",), "templates:55:29\n"),
    Case("cpp_indirect_calls", (case_path("cpp_indirect_calls") / "src" / "main.cpp",), "indirect-calls:73\n"),
    Case("cpp_mixed", (case_path("cpp_mixed") / "src" / "main.cpp",), "mixed:3628800:1.4142:301\n"),
    Case(
        "realworld_c",
        (case_path("realworld_c") / "src" / "main.cpp",),
        # Ported from FireflyProtector/test64/realworld_c. Output is deterministic.
        "FireflyRealWorldFixture:bf3bec2ca306c59b:d0029f74\n",
    ),
    Case(
        "flattening_stress",
        (case_path("flattening_stress") / "src" / "main.cpp",),
        "flattening-stress:2287845297:2439064602\n",
    ),
    Case("c_seh", (case_path("c_seh") / "src" / "main.c",), "seh:12:16\n"),
    Case("cpp_funclet", (case_path("cpp_funclet") / "src" / "main.cpp",), "funclet:14:24\n"),
    # Constant encryption folding-risk fixture: int/FP constants across widths,
    # switch dispatch and phi feeds. Must stay identical under -O2/LTO/clang-cl.
    Case("const_enc", (case_path("const_enc") / "src" / "main.c",), "const:338181490:4.3442:3\n"),
    # MBA substitution fixture: add/sub/xor/and/or across i32/i64 plus a
    # chained addition block. Output must stay identical under -O2/LTO/clang-cl.
    Case("mba_basic", (case_path("mba_basic") / "src" / "main.c",), "mba-basic:3894:-4:189\n"),
    # Dedicated per-pass stress fixtures. Each targets one obfuscation surface
    # so a regression localises quickly, but all passes still run together.
    # Virtual dispatch -> IndirectCall vtable path.
    Case("cpp_virtual", (case_path("cpp_virtual") / "src" / "main.cpp",), "virtual:61\n"),
    # Mutable + const + function-pointer globals -> IndirectGlobalVariable.
    Case("c_globals", (case_path("c_globals") / "src" / "main.c",), "globals:11:51:18\n"),
    # Literal, format and runtime-built strings -> ConstantStringEncryption.
    Case("c_strings", (case_path("c_strings") / "src" / "main.c",), "strings:FX:108469760:1973234167\n"),
    # Max-preset string lifetime: local pointers, reused literals, tables, and
    # returned string constants. The default IR stack does not enable delayed
    # decrypt; this case is the corpus hook for `--max` / `-taokari-max`.
    Case("max_string_lifetime", (case_path("max_string_lifetime") / "src" / "main.c",),
         "maxstr:1580956865:-83021084:-945816254:101053698:fmt-ok\n", no_rtti=True),
    # Compile-time VM prototype: annotation-selected integer toy function.
    Case("vmp_basic", (case_path("vmp_basic") / "src" / "main.c",), "vmp-basic:40:25\n", no_rtti=True),
    # SSE string-op fixture: a CRT-style vectorised byte search whose plain
    # binary lowers to the exact weakness pattern the obfuscator must defeat --
    # pcmpeqb + pmovmskb + a jump-table dispatch with `psrldq $N` arms (the
    # "case N: shift by N" pattern Hex-Rays models cleanly). Regression target
    # for verify_sse_string_protection.py and the +mir:sse Fortress pass.
    # Pure C (no RTTI to erase), runs in every mode.
    Case("sse_string", (case_path("sse_string") / "src" / "main.c",), "sse-string:1:0:a\n", no_rtti=True),
    Case(
        "imgui_headless",
        (
            case_path("imgui_headless") / "src" / "main.cpp",
            IMGUI / "imgui.cpp",
            IMGUI / "imgui_draw.cpp",
            IMGUI / "imgui_tables.cpp",
            IMGUI / "imgui_widgets.cpp",
        ),
        "imgui:1:1.92.9 WIP\n",
        includes=(IMGUI,),
        obfuscate_sources={case_path("imgui_headless") / "src" / "main.cpp"},
        modes=("default",),
    ),
]


def log(tag: str, message: str, color: str = "reset") -> None:
    print(f"{COLOR[color]}[{tag}]{COLOR['reset']} {message}", flush=True)


def run(command: list[str], *, cwd: Path = ROOT, use_vs_env: bool = False) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(TESTING / "scripts") + os.pathsep + env.get("PYTHONPATH", "")
    if use_vs_env and VSDEVCMD.exists():
        with tempfile.NamedTemporaryFile("w", suffix=".cmd", delete=False, encoding="utf-8") as handle:
            batch = Path(handle.name)
            handle.write(
                "@echo off\n"
                f'call "{VSDEVCMD}" -arch=x64 -host_arch=x64 >nul\n'
                f"{subprocess.list2cmdline(command)}\n"
                "exit /b %ERRORLEVEL%\n"
            )
        try:
            return subprocess.run(["cmd.exe", "/d", "/c", str(batch)], cwd=cwd, text=True, capture_output=True, env=env)
        finally:
            batch.unlink(missing_ok=True)
    return subprocess.run(command, cwd=cwd, text=True, capture_output=True, env=env)


def object_name(source: Path) -> str:
    return "_".join(source.with_suffix("").parts[-4:]) + OBJ


def compile_case(
    clang: Path,
    case: Case,
    mode: str = "default",
    *,
    obfuscate: bool = True,
    level: int | None = None,
    rtti: bool = False,
    extra_flags: tuple[str, ...] = (),
    max_preset: bool = False,
    artifact_suffix: str = "",
) -> Path:
    output_root = os.environ.get("TAOKARI_TEST_OUTPUT_ROOT")
    case_root = Path(output_root) / case.name if output_root else case_path(case.name)
    # Per-invocation dirs: concurrent harness runs (e.g. the perf gate) share
    # case roots, and a sibling rmtree deleting obj/ mid-compile turns clang's
    # obj.tmp rename into ENOENT.
    build = case_root / f"build_{os.getpid()}{artifact_suffix}"
    obj = case_root / f"obj_{os.getpid()}{artifact_suffix}"
    shutil.rmtree(build, ignore_errors=True)
    shutil.rmtree(obj, ignore_errors=True)
    build.mkdir(parents=True, exist_ok=True)
    obj.mkdir(parents=True, exist_ok=True)

    extra = list(MODE_FLAGS[mode]) + list(extra_flags)
    suffix = "" if mode == "default" else f"_{mode}"
    objects: list[Path] = []
    for source in case.sources:
        out = obj / (f"{os.getpid()}_" + object_name(source).removesuffix(OBJ) + suffix + OBJ)
        log("COMPILE", f"{mode}/{case.name}: {source.relative_to(ROOT)}", "blue")
        is_cpp = source.suffix.lower() in {".cpp", ".cc", ".cxx"}
        is_cl = mode == "clangcl"
        if is_cl:
            std_flag = "/std:c++17" if is_cpp else "/std:c11"
        else:
            std_flag = "-std=c++17" if is_cpp else "-std=c17"
        cmd = [str(clang), "-c", str(source), std_flag]
        if not is_cl and not IS_WINDOWS:
            cmd.append("-fdeclspec")
            cmd.append("-D_GNU_SOURCE")
        if is_cl:
            # clang-cl defaults to /EHs-c- (exceptions off); C++ tests need them.
            cmd.append("/EHsc")
        cmd += [f"-I{include}" for include in case.includes]
        if obfuscate and (not case.obfuscate_sources or source in case.obfuscate_sources):
            if max_preset:
                cmd += MAX_FLAGS
            else:
                cmd += OBF_FLAGS
                if level is not None:
                    # Apply the requested 0-3 level to every level-aware pass.
                    for pass_name in LEVEL_PASSES:
                        cmd += ["-mllvm", f"-taokari-level-{pass_name}={level}"]
            if rtti and not case.no_rtti:
                # RTTI eraser rewrites MSVC ??_R0 type descriptors; it needs a
                # randomSeed from a config file.
                cmd += ["-mllvm", "-taokari-rtti",
                        "-mllvm", f"-taokari-cfg={RTTI_CONFIG}"]
        cmd += extra
        cmd += ["-o", str(out)]
        result = run(cmd, use_vs_env=True)
        if result.returncode and "unable to rename temporary" in result.stderr:
            # Defender/indexing transiently holds the fresh directory; one
            # retry covers it without masking genuine errors.
            time.sleep(0.2)
            result = run(cmd, use_vs_env=True)
        if result.returncode:
            raise RuntimeError(f"compile {source} (exit {result.returncode})\n"
                               f"{result.stdout}{result.stderr}")
        if not out.exists():
            result = run(cmd, use_vs_env=True)
            if result.returncode or not out.exists():
                raise RuntimeError(f"compile {source} did not create {out}\n{result.stdout}{result.stderr}")
        objects.append(out)

    exe = build / f"{case.name}_{os.getpid()}{suffix}{EXE}"
    log("LINK", f"{mode}/{case.name}: {exe}", "blue")
    linker = clang
    if not IS_WINDOWS and mode != "clangcl":
        has_cpp = any(s.suffix.lower() in {".cpp", ".cc", ".cxx"} for s in case.sources)
        if has_cpp:
            cpp_driver = clang.with_name(clang.name.removesuffix(EXE) + "++" + EXE)
            if cpp_driver.exists():
                linker = cpp_driver
    link_flags = [f for f in case.link_flags if not (IS_WINDOWS and f == "-lm")] #no libm in Windows CRT, LNK1181
    result = run([str(linker), *map(str, objects), *link_flags, *extra, "-o", str(exe)], use_vs_env=True)
    if result.returncode:
        try:
            exe.unlink(missing_ok=True)
        except OSError:
            pass
        time.sleep(0.2)
        result = run([str(linker), *map(str, objects), *link_flags, *extra, "-o", str(exe)], use_vs_env=True)
        if result.returncode:
            raise RuntimeError(f"link {case.name}\n{result.stdout}{result.stderr}")
    if not exe.exists():
        result = run([str(linker), *map(str, objects), *link_flags, *extra, "-o", str(exe)], use_vs_env=True)
        if result.returncode or not exe.exists():
            raise RuntimeError(f"link {case.name} did not create {exe}\n{result.stdout}{result.stderr}")
    return exe


def measure_runtime(exe: Path, rounds: int = 3) -> tuple[float, subprocess.CompletedProcess[str]]:
    best = float("inf")
    last = None
    for _ in range(rounds):
        start = time.perf_counter()
        last = run([str(exe)])
        best = min(best, time.perf_counter() - start)
        if last.returncode:
            break
    assert last is not None
    return best, last


def run_release_gates(*, keep_going: bool) -> int:
    failures = passed = skip_pre = skip_win = 0
    for gate in RELEASE_GATES:
        if gate.windows_only and not IS_WINDOWS:
            skip_win += 1
            log("SKIP", f"{gate.name} (Windows-only gate)", "blue")
            continue
        log("GATE", gate.name, "yellow")
        result = run([sys.executable, str(gate.script)])
        if gate.skippable and result.returncode == 2:
            skip_pre += 1
            if result.stdout:
                sys.stdout.write(result.stdout)
            log("SKIP", f"{gate.name} (precondition)", "blue")
            continue
        if result.returncode:
            failures += 1
            if result.stdout:
                sys.stdout.write(result.stdout)
            if result.stderr:
                sys.stderr.write(result.stderr)
            log("FAIL", gate.name, "red")
            if not keep_going:
                break
            continue
        passed += 1
        if result.stdout:
            sys.stdout.write(result.stdout)
        log("PASS", gate.name, "green")
    log("GATES", f"pass={passed} fail={failures} skip-precondition={skip_pre} "
                 f"skip-windows-only={skip_win}",
        "green" if not failures else "red")
    return failures


def normalize_output(text: str) -> str:
    # Scrub known-nondeterministic fields so a true semantic diff is compared.
    # Addresses/pointers printed by a test are not part of its contract.
    import re
    text = re.sub(r"0x[0-9a-fA-F]{6,}", "0xADDR", text)
    if "ERROR: LeakSanitizer" in text:
        # Leak reports embed frame lists that legitimately differ between
        # differently-outlined binaries; the counts are the contract.
        text = re.sub(r"(?s)(Direct leak[^\n]*\n)((?:    #[^\n]*\n?)+)", r"\1    #[frames]\n", text)
        text = re.sub(r"==\d+==", "==PID==", text)
        text = re.sub(r"\(BuildId: [0-9a-fA-F]+\)", "(BuildId)", text)
    return text


def run_case_differential(
    driver: Path,
    case: Case,
    mode: str,
    *,
    level: int | None,
    rtti: bool,
    extra_flags: tuple[str, ...],
    max_preset: bool = False,
    variants: int = 1,
    runs: int = 1,
) -> None:
    tag = f"{mode}/{case.name}"
    baseline = compile_case(driver, case, mode, obfuscate=False,
                            extra_flags=extra_flags)
    base_run = run([str(baseline)])
    base_out = normalize_output(base_run.stdout)
    base_err = normalize_output(base_run.stderr)
    for v in range(variants):
        obf = compile_case(driver, case, mode, level=level, rtti=rtti,
                           extra_flags=extra_flags, max_preset=max_preset) #fresh compile = fresh RNG keys
        for r in range(runs):
            obf_run = run([str(obf)])
            obf_out = normalize_output(obf_run.stdout)
            obf_err = normalize_output(obf_run.stderr)
            if obf_run.returncode != base_run.returncode or obf_out != base_out or obf_err != base_err:
                detail = [f"run {tag} DIFFERENTIAL MISMATCH (variant {v + 1}/{variants}, exec {r + 1}/{runs})"]
                if obf_run.returncode != base_run.returncode:
                    detail.append(f"exit: obf={obf_run.returncode} baseline={base_run.returncode}")
                if obf_out != base_out:
                    detail.append(f"stdout obf={obf_run.stdout!r}\n       base={base_run.stdout!r}")
                if obf_err != base_err:
                    detail.append(f"stderr obf={obf_run.stderr!r}\n        base={base_run.stderr!r}")
                raise RuntimeError("\n".join(detail))
    note = "" if variants == runs == 1 else f" variants={variants} runs={runs}"
    log("PASS", f"{tag} (diff{note})", "green")


def run_diff_matrix(
    *,
    modes: list[str],
    cases: list[Case],
    level: int,
    rtti: bool,
    opt_levels: list[str] | None,
    pie: bool,
    no_pie: bool,
    shared: bool,
    sanitize: list[str] | None,
    keep_going: bool,
    max_preset: bool = False,
    variants: int = 1,
    runs: int = 1,
) -> int:
    import itertools

    # The differential matrix: for every (mode, case, opt-level, link-style,
    # sanitizer) combination, compile a fresh unobfuscated baseline and an
    # obfuscated variant from the SAME source and compare stdout/stderr/exit.
    # opt-level and sanitizer both override OBF_FLAGS' default -O2, so when a
    # matrix axis is set it is injected into BOTH builds (the comparison is
    # only valid if baseline and obfuscated share the same -O and sanitizer).
    opt_axis = opt_levels or ["O2"]
    link_axis: list[tuple[str, ...]] = []
    if shared:
        link_axis.append(("-fPIC", "-shared"))
    else:
        if pie:
            link_axis.append(("-fPIE", "-pie", "-fPIC"))
        if no_pie:
            link_axis.append(("-fno-pie", "-no-pie"))
        if not pie and not no_pie:
            link_axis.append(())  # default linking
    san_axis = sanitize or [None]
    drivers_seen: set[str] = set()
    failures = 0
    total = 0
    for mode in modes:
        driver = MODE_DRIVER[mode]
        if not driver.exists():
            print(f"missing driver for mode {mode}: {driver}", file=sys.stderr)
            return 2
        if str(driver) not in drivers_seen:
            log("DRIVER", f"{driver.name}", "yellow")
            drivers_seen.add(str(driver))
        for case in cases:
            if case.modes is not None and mode not in case.modes:
                continue
            for opt in opt_axis:
                for link_flags in link_axis:
                    for san in san_axis:
                        extra: list[str] = [f"-{opt}"]
                        extra += list(link_flags)
                        if san:
                            extra += [f"-fsanitize={san}"]
                        style = ("shared" if shared
                                 else ("pie" if ("-pie" in link_flags or "-fPIE" in link_flags)
                                       else ("nopie" if "-no-pie" in link_flags else "default")))
                        tag = f"{mode}/{case.name}/{opt}/{style}{('/'+san) if san else ''}"
                        total += 1
                        try:
                            if shared:
                                _diff_link_only(driver, case, mode, level, rtti,
                                                tuple(extra), max_preset=max_preset,
                                                variants=variants)
                            else:
                                run_case_differential(driver, case, mode,
                                                      level=level, rtti=rtti,
                                                      extra_flags=tuple(extra),
                                                      max_preset=max_preset,
                                                      variants=variants, runs=runs)
                        except Exception as exc:
                            failures += 1
                            log("FAIL", f"{tag}: {exc}", "red")
                            if not keep_going:
                                return 1
    log("DIFF", f"{total - failures}/{total} differential variants matched", "green" if not failures else "yellow")
    return 1 if failures else 0


def _diff_link_only(driver: Path, case: Case, mode: str, level: int,
                    rtti: bool, extra_flags: tuple[str, ...],
                    max_preset: bool = False, variants: int = 1) -> None:
    # Compile-only differential for shared-object targets: verify the
    # obfuscated object links without error relative to the baseline object.
    tag = f"{mode}/{case.name}/shared"
    baseline = compile_case(driver, case, mode, obfuscate=False,
                            extra_flags=extra_flags)
    if not baseline.exists():
        raise RuntimeError(f"link-only {tag} did not produce objects")
    for _ in range(variants):
        obf = compile_case(driver, case, mode, level=level, rtti=rtti,
                           extra_flags=extra_flags, max_preset=max_preset)
        if not obf.exists():
            raise RuntimeError(f"link-only {tag} did not produce objects")


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile and run Taokari obfuscation tests.")
    parser.add_argument("--clang", type=Path, default=DEFAULT_CLANG,
                        help="path to a Taokari-capable clang; non-default paths are "
                             "probed with a -mllvm -taokari-max-no-vmp compile and the "
                             "default/o2/lto modes are re-pointed at it")
    parser.add_argument("--mode", action="append", choices=list(MODE_FLAGS),
                        help="build mode(s); repeatable. default: all")
    parser.add_argument("--case", action="append",
                        help="case name(s) to run; repeatable. default: all")
    parser.add_argument("--keep-going", action="store_true")
    parser.add_argument("--level", type=int, choices=range(0, 5),
                        default=DEFAULT_LEVEL,
                        help="append -taokari-level-<pass>=N for all 6 level-aware "
                             f"passes (indbr/icall/indgv/fla/cie/cfe); default: {DEFAULT_LEVEL}")
    parser.add_argument("--rtti", action="store_true", default=True,
                        help="enable the RTTI eraser (default; needs configs/rtti.json); "
                             "cases flagged no_rtti are skipped")
    parser.add_argument("--no-rtti", action="store_false", dest="rtti",
                        help="disable the RTTI eraser")
    parser.add_argument("--benchmark-out", type=Path,
                        help="write plain-vs-obfuscated compile/runtime/size CSV")
    parser.add_argument("--benchmark-json", type=Path,
                        help="write the same plain-vs-obfuscated measurements "
                             "as JSON (one record per mode/case)")
    parser.add_argument("--diff", action="store_true",
                        help="differential mode: compile a fresh unobfuscated "
                             "baseline per case and compare obfuscated output "
                             "(stdout/stderr/exit) against it, instead of the "
                             "hardcoded expected_stdout/expected_exit")
    parser.add_argument("--variants", type=int, default=1,
                        help="with --diff: obfuscated compile count per matrix "
                             "cell; each is a fresh compile with fresh RNG keys "
                             "(default: 1)")
    parser.add_argument("--runs", type=int, default=1,
                        help="with --diff: executions per obfuscated variant; "
                             "every run must match the baseline (default: 1)")
    parser.add_argument("--max", action="store_true",
                        help="use -taokari-max -taokari-max-no-vmp instead of "
                             "the default per-pass IR stack")
    parser.add_argument("--opt-level", action="append", default=None,
                        choices=["O0", "O1", "O2", "O3", "Os", "Oz"],
                        help="extra optimization -O level(s) to inject into both "
                             "baseline and obfuscated builds; repeatable. Only "
                             "used with --diff")
    parser.add_argument("--pie", action="store_true",
                        help="with --diff: add -fPIE -pie (PIE executable)")
    parser.add_argument("--no-pie", action="store_true",
                        help="with --diff: add -fno-pie -no-pie (non-PIE executable)")
    parser.add_argument("--shared", action="store_true",
                        help="with --diff: build a shared object (-fPIC -shared) "
                             "and skip execution (link-only differential)")
    parser.add_argument("--sanitize", action="append", default=None,
                        choices=["address", "undefined", "thread", "leak"],
                        help="with --diff: link with -fsanitize=<mode>; repeatable. "
                             "applied to both baseline and obfuscated builds")
    parser.add_argument("--gates-only", action="store_true",
                        help="run only the release-gate suite and exit")
    args = parser.parse_args()
    if args.variants < 1 or args.runs < 1:
        print("--variants/--runs must be >= 1", file=sys.stderr)
        return 2
    if args.gates_only:
        return 1 if run_release_gates(keep_going=args.keep_going) else 0

    clang = args.clang.resolve()
    if not clang.exists():
        print(f"missing clang: {clang}", file=sys.stderr)
        return 2
    if clang not in (DEFAULT_CLANG.resolve(), DEFAULT_CLANG_CL.resolve()):
        # The probe mimics a harness compile (a .c file + -std=c17 + a Taokari
        # -mllvm flag) and demands an object file: a rejected -mllvm flag
        # aborts at LLVM option parsing ("Unknown command line argument" on
        # stderr), a C++-only driver rejects -std=c17 on .c inputs, and a
        # non-compiler either errors or produces no object.
        fd, src_name = tempfile.mkstemp(suffix=".c")
        os.close(fd)
        probe_src = Path(src_name)
        probe_src.write_text("int f(int a){return a+7;}\n", encoding="utf-8")
        probe_obj = probe_src.with_suffix(".obj")
        ok = False
        try:
            probe = subprocess.run(
                [str(clang), "-std=c17", str(probe_src), "-c", "-o",
                 str(probe_obj), "-mllvm", "-taokari-max-no-vmp"],
                input="", text=True, capture_output=True, cwd=ROOT, timeout=120)
            ok = probe.returncode == 0 and probe_obj.exists() \
                and "Unknown command line argument" not in probe.stderr
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"refusing non-Taokari compiler: {clang}", file=sys.stderr)
            print(f"probe failed to launch: {exc}", file=sys.stderr)
            return 2
        finally:
            probe_src.unlink(missing_ok=True)
            probe_obj.unlink(missing_ok=True)
        if not ok:
            print(f"refusing non-Taokari compiler: {clang}", file=sys.stderr)
            print(f"probe rc={probe.returncode}", file=sys.stderr)
            for line in probe.stderr.splitlines()[:5]:
                print(f"  {line}", file=sys.stderr)
            return 2
        MODE_DRIVER["default"] = clang
        MODE_DRIVER["o2"] = clang
        MODE_DRIVER["lto"] = clang
        clangcl = clang.with_name(clang.name.replace("clang", "clang-cl", 1))
        if clangcl.exists():
            MODE_DRIVER["clangcl"] = clangcl
        log("CLANG", f"custom Taokari compiler accepted: {clang}", "yellow")

    modes = args.mode or list(MODE_FLAGS)
    if not IS_WINDOWS and "clangcl" in modes:
        modes = [m for m in modes if m != "clangcl"]
        log("MODE", "skipping clangcl (MSVC-ABI driver, Windows-only)", "yellow")
    if "clangcl" in modes and not MODE_DRIVER["clangcl"].exists():
        modes = [m for m in modes if m != "clangcl"]
        log("MODE", "skipping clangcl (no clang-cl next to --clang)", "yellow")

    if args.diff:
        return run_diff_matrix(
            modes=modes,
            cases=[c for c in CASES if not args.case or c.name in args.case],
            level=args.level,
            rtti=args.rtti,
            opt_levels=args.opt_level,
            pie=args.pie,
            no_pie=args.no_pie,
            shared=args.shared,
            sanitize=args.sanitize,
            keep_going=args.keep_going,
            max_preset=args.max,
            variants=args.variants,
            runs=args.runs,
        )

    benchmark_rows: list[dict[str, str | int | float]] = []
    failures = 0
    for mode in modes:
        driver = MODE_DRIVER[mode]
        if not driver.exists():
            print(f"missing driver for mode {mode}: {driver}", file=sys.stderr)
            return 2
        log("MODE", f"{mode} via {driver.name}", "yellow")
        for case in CASES:
            if case.modes is not None and mode not in case.modes:
                continue
            if args.case and case.name not in args.case:
                continue
            tag = f"{mode}/{case.name}"
            log("RUN", tag, "yellow")
            try:
                if args.benchmark_out or args.benchmark_json:
                    start = time.perf_counter()
                    plain_exe = compile_case(driver, case, mode, obfuscate=False)
                    plain_compile = time.perf_counter() - start
                    plain_runtime, plain_run = measure_runtime(plain_exe)
                    plain_size = plain_exe.stat().st_size
                    if plain_run.returncode != case.expected_exit or (
                        case.expected_stdout is not None and plain_run.stdout != case.expected_stdout
                    ):
                        raise RuntimeError(f"plain benchmark run {tag} failed\n{plain_run.stdout}{plain_run.stderr}")

                    start = time.perf_counter()
                    exe = compile_case(driver, case, mode, level=args.level, rtti=args.rtti,
                                       max_preset=args.max)
                    obf_compile = time.perf_counter() - start
                    obf_runtime, ran = measure_runtime(exe)
                    benchmark_rows.append({
                        "mode": mode,
                        "case": case.name,
                        "plain_compile_s": f"{plain_compile:.6f}",
                        "obf_compile_s": f"{obf_compile:.6f}",
                        "compile_overhead": f"{(obf_compile / plain_compile if plain_compile else 0):.6f}",
                        "plain_runtime_s": f"{plain_runtime:.6f}",
                        "obf_runtime_s": f"{obf_runtime:.6f}",
                        "runtime_overhead": f"{(obf_runtime / plain_runtime if plain_runtime else 0):.6f}",
                        "plain_size": plain_size,
                        "obf_size": exe.stat().st_size,
                        "size_overhead": f"{(exe.stat().st_size / plain_size if plain_size else 0):.6f}",
                    })
                else:
                    exe = compile_case(driver, case, mode, level=args.level, rtti=args.rtti,
                                       max_preset=args.max)
                    log("EXEC", f"{tag}: {exe}", "blue")
                    ran = run([str(exe)])
                if ran.returncode != case.expected_exit or (case.expected_stdout is not None and ran.stdout != case.expected_stdout):
                    raise RuntimeError(
                        f"run {tag}\n"
                        f"exit {ran.returncode} expected {case.expected_exit}\n"
                        f"stdout {ran.stdout!r} expected {case.expected_stdout!r}\n"
                        f"{ran.stderr}"
                    )
                log("PASS", tag, "green")
            except Exception as exc:
                failures += 1
                log("FAIL", f"{tag}: {exc}", "red")
                if not args.keep_going:
                    return 1
    if args.benchmark_out and benchmark_rows:
        args.benchmark_out.parent.mkdir(parents=True, exist_ok=True)
        with args.benchmark_out.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(benchmark_rows[0]))
            writer.writeheader()
            writer.writerows(benchmark_rows)
        log("BENCH", str(args.benchmark_out), "green")
    if args.benchmark_json and benchmark_rows:
        args.benchmark_json.parent.mkdir(parents=True, exist_ok=True)
        with args.benchmark_json.open("w", encoding="utf-8") as handle:
            json.dump(benchmark_rows, handle, indent=2)
        log("BENCH", str(args.benchmark_json), "green")
    if not args.case and not args.benchmark_out and not args.benchmark_json:
        failures += run_release_gates(keep_going=args.keep_going)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
