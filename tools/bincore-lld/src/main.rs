use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let sysroot = match Command::new("rustc").args(["--print", "sysroot"]).output() {
        Ok(output) if output.status.success() => {
            PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
        }
        Ok(_) | Err(_) => return ExitCode::FAILURE,
    };
    let target_lib = sysroot
        .join("lib")
        .join("rustlib")
        .join("x86_64-pc-windows-gnu")
        .join("lib");
    let lld = sysroot
        .join("lib")
        .join("rustlib")
        .join("x86_64-pc-windows-gnu")
        .join("bin")
        .join("rust-lld.exe");
    let self_contained = target_lib.join("self-contained");

    let original: Vec<OsString> = env::args_os().skip(1).collect();
    let is_dll = original.iter().any(|arg| {
        let text = arg.to_string_lossy();
        text == "-shared"
            || text.starts_with("--out-implib")
            || response_file_contains(arg, "--out-implib")
            || response_file_contains(arg, "-shared")
    });
    let has_crt = original.iter().any(|arg| {
        matches!(
            PathBuf::from(arg).file_name().and_then(OsStr::to_str),
            Some("crt2.o" | "dllcrt2.o")
        ) || response_file_contains(arg, "crt2.o")
    });
    let has_rsbegin = original
        .iter()
        .any(|arg| arg == OsStr::new("rsbegin.o"))
        || original
            .iter()
            .any(|arg| response_file_contains(arg, "rsbegin.o"));
    let has_rsend = original.iter().any(|arg| arg == OsStr::new("rsend.o"))
        || original
            .iter()
            .any(|arg| response_file_contains(arg, "rsend.o"));

    let mut command = Command::new(lld);
    let mut start = 0;
    if original.first().is_some_and(|arg| arg == OsStr::new("-flavor")) {
        command.args(&original[..original.len().min(2)]);
        start = original.len().min(2);
    }
    if !has_crt {
        command.arg(self_contained.join(if is_dll { "dllcrt2.o" } else { "crt2.o" }));
    }
    if !has_rsbegin {
        command.arg(target_lib.join("rsbegin.o"));
    }
    command.args(&original[start..]);
    if !has_rsend {
        command.arg(target_lib.join("rsend.o"));
    }
    match command
        .arg("-L")
        .arg(&target_lib)
        .arg("-L")
        .arg(&self_contained)
        .status()
    {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(_) => ExitCode::FAILURE,
    }
}

fn response_file_contains(arg: &OsStr, needle: &str) -> bool {
    let Some(path) = arg.to_str().and_then(|text| text.strip_prefix('@')) else {
        return false;
    };
    fs::read_to_string(path)
        .map(|contents| contents.contains(needle))
        .unwrap_or(false)
}
