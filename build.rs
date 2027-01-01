// Builds tevador's RandomX v1.2.1 (BSD-3-Clause, vendor/RandomX-1.2.1, the same release the JavaScript node's addon uses)
// with the `cc` crate, the way its CMakeLists.txt does, so no cmake is needed. Only the pieces a verifier needs; the JIT
// for this machine's processor (ARM64 or x86-64), the portable interpreter otherwise.
fn main() {
    let src = std::path::Path::new("vendor/RandomX-1.2.1/src");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let c_files = ["argon2_ref.c", "virtual_memory.c", "argon2_core.c", "reciprocal.c", "blake2/blake2b.c"];
    let mut cpp_files = vec![
        "aes_hash.cpp", "bytecode_machine.cpp", "cpu.cpp", "dataset.cpp", "soft_aes.cpp", "vm_interpreted.cpp", "allocator.cpp",
        "assembly_generator_x86.cpp", "instruction.cpp", "randomx.cpp", "superscalar.cpp", "vm_compiled.cpp",
        "vm_interpreted_light.cpp", "blake2_generator.cpp", "instructions_portable.cpp", "virtual_machine.cpp", "vm_compiled_light.cpp",
    ];
    let mut asm = None;
    match arch.as_str() {
        "aarch64" => {
            cpp_files.push("jit_compiler_a64.cpp");
            asm = Some("jit_compiler_a64_static.S");
        }
        "x86_64" => {
            cpp_files.push("jit_compiler_x86.cpp");
            asm = Some("jit_compiler_x86_static.S");
        }
        _ => {}
    }
    let flag = |b: &mut cc::Build| {
        b.opt_level(3).define("NDEBUG", None).warnings(false);
        if arch == "aarch64" {
            b.flag_if_supported("-march=armv8-a+crypto");
        } else if arch == "x86_64" {
            b.flag_if_supported("-maes");
        }
    };
    let mut c = cc::Build::new();
    flag(&mut c);
    for f in c_files {
        c.file(src.join(f));
    }
    // argon2_ssse3.c and argon2_avx2.c: each with its own instruction set (only used if the processor has it, chosen at
    // run time), as RandomX's CMakeLists.txt does. On other processors they compile to nothing.
    for (file, extra) in [("argon2_ssse3.c", "-mssse3"), ("argon2_avx2.c", "-mavx2")] {
        let mut one = cc::Build::new();
        flag(&mut one);
        if arch == "x86_64" {
            one.flag(extra);
        }
        one.file(src.join(file)).compile(&format!("randomx_{}", file.trim_end_matches(".c")));
    }
    if let Some(a) = asm {
        c.file(src.join(a));
    }
    c.compile("randomx_c");
    let mut cpp = cc::Build::new();
    flag(&mut cpp);
    cpp.cpp(true).flag_if_supported("-std=c++11");
    for f in cpp_files {
        cpp.file(src.join(f));
    }
    cpp.compile("randomx_cpp");
    println!("cargo:rerun-if-changed=vendor/RandomX-1.2.1/src");
    println!("cargo:rerun-if-changed=build.rs");
}
