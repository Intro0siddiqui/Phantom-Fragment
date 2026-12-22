use std::path::Path;
use std::process::Command;

const MIN_ZIG_MINOR: u32 = 16;

fn check_zig_version() {
    let output = Command::new("zig")
        .arg("version")
        .output()
        .unwrap_or_else(|e| {
            eprintln!(
                "error: could not run `zig` ({e}).\n\
                 Phantom Fragment requires Zig 0.16 or newer to build its native libraries."
            );
            std::process::exit(1);
        });

    if !output.status.success() {
        eprintln!("error: `zig version` failed with status {}", output.status);
        std::process::exit(1);
    }

    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let mut parts = version.split('.');
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);

    if major == 0 && minor < MIN_ZIG_MINOR {
        eprintln!("error: Zig {version} is too old; requires Zig 0.16+");
        std::process::exit(1);
    }
}

fn build_pic_blob(out_dir: &Path, name: &str, zig_src: &str, ld_script: &str) {
    let obj_path = out_dir.join(format!("{name}.o"));
    let elf_path = out_dir.join(format!("{name}.elf"));
    let bin_path = out_dir.join(format!("{name}.bin"));

    let status = Command::new("zig")
        .args([
            "build-obj",
            "-target",
            "x86_64-freestanding",
            "-O",
            "ReleaseSmall",
            "-fPIC",
            "-fno-stack-check",
            "-fno-stack-protector",
            &format!("-femit-bin={}", obj_path.display()),
            zig_src,
        ])
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn zig for {name}: {e}"));
    assert!(status.success(), "zig build-obj failed for {name}");

    let status = Command::new("ld")
        .args([
            "-T",
            ld_script,
            "-o",
            elf_path.to_str().unwrap(),
            obj_path.to_str().unwrap(),
        ])
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn ld for {name}: {e}"));
    assert!(status.success(), "ld failed for {name}");

    let status = Command::new("objcopy")
        .args([
            "-O",
            "binary",
            "-j",
            ".text",
            "-j",
            ".rodata",
            elf_path.to_str().unwrap(),
            bin_path.to_str().unwrap(),
        ])
        .status()
        .unwrap_or_else(|e| panic!("failed to spawn objcopy for {name}: {e}"));
    assert!(status.success(), "objcopy failed for {name}");
}

fn main() {
    check_zig_version();
    let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());

    build_pic_blob(&out_dir, "parasite", "zig/parasite.zig", "zig/parasite.ld");
    build_pic_blob(&out_dir, "restorer", "zig/restorer.zig", "zig/restorer.ld");

    for file in [
        "zig/abi.zig",
        "zig/parasite.zig",
        "zig/parasite.ld",
        "zig/restorer.zig",
        "zig/restorer.ld",
    ] {
        println!("cargo:rerun-if-changed={file}");
    }
}
