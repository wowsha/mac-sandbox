//! Verify that every instruction family needed to back the advertised
//! `hw.optional.arm.FEAT_*` extensions is either executed by the Dynarmic JIT
//! or reaches the runtime fallback (`crates/runtime/src/pac.rs`).
//!
//! `JIT_SUPPORTED` contains one representative encoding per JIT-backed
//! extension: CRC32, AES, PMULL, SHA1, SHA256, SHA512, SHA3, SM3, SM4,
//! DotProd, FCMA (single/double), FlagM (CFINV/RMIF), FlagM2, DPB (DC CVAP),
//! and the baseline acquire/release stores/loads. `RUNTIME_FALLBACK` contains
//! representative encodings for features that Dynarmic leaves undecoded and
//! the runtime emulates (LSE, PAuth, LRCPC, LRCPC2, FlagM SETF8/SETF16, SB,
//! DPB2) plus encodings of extensions that are deliberately reported as 0
//! (FP16, RDM, FHM, JSCVT, FRINTTS, BF16, I8MM).
use macsandbox_arch::{Executor, GuestState, Halt};
use macsandbox_kernel::GuestMemory;

const JIT_SUPPORTED: &[(&str, u32)] = &[
    // FEAT_CRC32
    ("crc32b", 0x1ac2_4020),
    ("crc32cx", 0x9ac2_5c20),
    // FEAT_AES
    ("aese", 0x4e28_4820),
    ("aesd", 0x4e28_5820),
    ("aesmc", 0x4e28_6820),
    ("aesimc", 0x4e28_7820),
    // FEAT_PMULL (64x64->128 form)
    ("pmull2", 0x4ee2_e020),
    // FEAT_SHA1
    ("sha1c", 0x5e02_0020),
    ("sha1h", 0x5e28_0820),
    ("sha1su0", 0x5e02_3020),
    // FEAT_SHA256
    ("sha256h", 0x5e02_4020),
    ("sha256su0", 0x5e28_2820),
    // FEAT_SHA512
    ("sha512h", 0xce62_8020),
    ("sha512su1", 0xce62_8820),
    ("sha512su0", 0xcec0_8020),
    // FEAT_SHA3
    ("rax1", 0xce62_8c20),
    ("xar", 0xce82_0440),
    ("eor3", 0xce02_0c20),
    ("bcax", 0xce22_0c20),
    // FEAT_SM3 / FEAT_SM4
    ("sm3ss1", 0xce42_0c20),
    ("sm3tt1a", 0xce42_9020),
    ("sm3partw1", 0xce62_c020),
    ("sm4e", 0xcec0_8420),
    ("sm4ekey", 0xce62_c820),
    // FEAT_DotProd
    ("sdot_vec", 0x4e82_9420),
    ("udot_vec", 0x6e82_9420),
    ("sdot_elt", 0x4f82_e020),
    ("udot_elt", 0x6f82_e020),
    // FEAT_FCMA (single/double; half needs FEAT_FP16 which is 0)
    ("fcmla_v_s", 0x6e82_c420),
    ("fcmla_v_d", 0x6ec2_c420),
    ("fcadd_s", 0x6e82_e420),
    ("fcadd_d", 0x6ec2_e420),
    ("fcmla_elt_s", 0x6f82_1020),
    // FEAT_FlagM (CFINV/RMIF; SETF8/SETF16 are runtime fallback)
    ("cfinv", 0xd500_401f),
    ("rmif", 0xba00_8421),
    // FEAT_FlagM2
    ("xaflag", 0xd500_403f),
    ("axflag", 0xd500_405f),
    // FEAT_DPB (Dynarmic sys_dc; hook_data_cache_operations is off -> NOP)
    ("dc_cvap", 0xd50b_7c20),
    // Baseline acquired/release memory ops
    ("stlr", 0xc89f_fd00),
    ("ldar", 0xc8df_fd00),
    // Hint-space PAC/BTI encodings are matched by Dynarmic's generic HINT
    // decoder and execute as NOPs. Under the opaque-signature model pointers
    // are never signed, so these are equivalent to the runtime fallback.
    ("pacia1716", 0xd503_211f),
    ("paciasp", 0xd503_233f),
    ("pacibsp", 0xd503_237f),
    ("autiasp", 0xd503_23bf),
    ("autibsp", 0xd503_23ff),
    ("xpaclri", 0xd503_20ff),
    ("bti_j", 0xd503_249f),
];

const RUNTIME_FALLBACK: &[(&str, u32)] = &[
    // LSE atomics (emulated in pac.rs)
    ("cas", 0x88a1_7d49),
    ("casp", 0x4824_7d00),
    ("ldadd", 0xf829_0108),
    ("ldaddal", 0xf8f4_0108),
    ("swpal", 0xf8f4_8275),
    ("ldset", 0xb829_3108),
    // LRCPC (emulated in pac.rs)
    ("ldapr", 0xf8bf_c115),
    ("ldaprb", 0x38bf_c108),
    // LRCPC2 (emulated in pac.rs)
    ("ldapur", 0x9940_00a2),
    ("stlur", 0xd900_00a2),
    // PAuth/BTI register, load/store and branch forms (emulated in pac.rs)
    ("pacia", 0xdac1_0110),
    ("pacda", 0xdac1_0a30),
    ("autda", 0xdac1_1a30),
    ("xpaci", 0xdac1_43e5),
    ("retab", 0xd65f_0fff),
    ("blraa", 0xd73f_0a11),
    ("braaz", 0xd61f_083f),
    // FlagM SETF8/SETF16, SB, DPB2 (emulated in pac.rs)
    ("setf8", 0x3a00_082d),
    ("setf16", 0x3a00_482d),
    ("sb", 0xd503_30ff),
    ("dc_cvadp", 0xd50b_7d20),
    // Deliberately unsupported extensions (reported as 0)
    ("fp16_fadd_v", 0x4e42_1420),
    ("fp16_fcmla_v", 0x6e42_c420),
    ("fmlal", 0x0e22_ec20),
    ("sqrdmlah", 0x7e02_8420),
    ("fjcvtzs", 0x1e7e_0020),
    ("frint32x", 0x1e28_c020),
    ("bfdot", 0x6e42_fc20),
    ("bfmmla", 0x6e42_ec20),
    ("smmla", 0x4e82_a420),
    ("usmmla", 0x4e82_ac20),
    ("usdot", 0x4e82_9c20),
];

fn run_one(executor: &mut Executor, memory: &mut GuestMemory, code_addr: u64, word: u32) -> Halt {
    assert!(memory.write_u32(code_addr, word));
    assert!(memory.write_u32(code_addr + 4, 0xd400_0001)); // svc #0
    executor.clear_cache();
    let mut state = GuestState {
        pc: code_addr,
        ..Default::default()
    };
    // Keep memory-touching probes (stlr/ldar) inside the mapped page for
    // whichever base register the instruction encoding uses.
    state.x.fill(code_addr + 0x1000);
    executor.run(&mut state)
}

#[test]
fn dynarmic_executes_declared_jit_features_and_falls_back_for_emulated_ones() {
    let mut memory = GuestMemory::new();
    let base = 0x3_1100_0000u64;
    memory.map_fixed(base, 0x4000, &[], true).expect("map");
    // Code fetch and probe data accesses all live in this mapping.
    memory.protect(base, 0x4000, 1 | 2 | 4).expect("map RWX");
    let code_addr = base + 0x1000;
    let mut executor = Executor::new().expect("create JIT");
    unsafe {
        executor.set_memory_validator(
            &memory as *const GuestMemory as *mut std::ffi::c_void,
            Some(macsandbox_kernel::validate_guest_memory as macsandbox_arch::MemoryValidator),
        );
    }

    let mut failures = Vec::new();
    for &(name, word) in JIT_SUPPORTED {
        match run_one(&mut executor, &mut memory, code_addr, word) {
            Halt::Svc { imm: 0 } => {}
            other => failures.push(format!(
                "{name} ({word:#010x}) should execute: JIT halted with {other:?}"
            )),
        }
    }
    for &(name, word) in RUNTIME_FALLBACK {
        match run_one(&mut executor, &mut memory, code_addr, word) {
            Halt::Fallback { pc } if pc == code_addr => {}
            other => failures.push(format!(
                "{name} ({word:#010x}) should reach runtime fallback: JIT halted with {other:?}"
            )),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
