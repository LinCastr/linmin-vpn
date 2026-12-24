//! Cross-compiles the Windows pipe relay (`bridge/rvrelay.c`) so the supervisor
//! can embed it. The relay runs in the service's Wine prefix, the only place
//! from which the named pipe can be opened.
//!
//! Also links `bridge/tap_bridge.c` into the supervisor; see `src/tap.rs`.

use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

const SOURCE: &str = "../../bridge/rvrelay.c";
/// No build paths in the output.
const FLAGS: [&str; 3] = ["-O2", "-s", "-ffile-prefix-map=../../="];
/// No link time either. An option of GNU ld, which zig does not use.
const GNU_FLAGS: &[&str] = &["-Wl,--no-insert-timestamp"];

const TAP_SOURCE: &str = "../../bridge/tap_bridge.c";

fn main() {
    tap_bridge();
    relay();
}

/// An object file of its own, without the user's CFLAGS: distributions put link
/// time optimization there, which leaves nothing that Rust's linker can read.
fn tap_bridge() {
    println!("cargo:rerun-if-changed={TAP_SOURCE}");
    println!("cargo:rerun-if-env-changed=CC");
    let out = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("tap_bridge.o");
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let mut words = cc.split_whitespace();
    let status = Command::new(words.next().expect("CC is empty"))
        .args(words)
        .args(["-O2", "-fPIC", "-pthread", "-fno-lto", "-fstack-protector-strong"])
        .args(["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2", "-ffile-prefix-map=../../="])
        // The code stays as its author wrote it.
        .args(["-Dmain=linmin_tap_bridge", "-c", "-o"])
        .arg(&out)
        .arg(TAP_SOURCE)
        .status();
    match status {
        Ok(s) if s.success() => println!("cargo:rustc-link-arg={}", out.display()),
        Ok(s) => panic!("{cc} failed to build tap_bridge.c ({s})"),
        Err(e) => panic!("building tap_bridge.c needs a C compiler; could not run {cc}: {e}"),
    }
}

fn relay() {
    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-env-changed=LINMIN_RELAY_CC");
    let out = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("rvrelay.exe");

    let compilers: Vec<Vec<String>> = match std::env::var("LINMIN_RELAY_CC") {
        Ok(cc) => vec![cc.split_whitespace().map(String::from).collect()],
        Err(_) => vec![
            vec!["i686-w64-mingw32-gcc".into()],
            ["zig", "cc", "-target", "x86-windows-gnu"].map(String::from).to_vec(),
        ],
    };
    for cc in &compilers {
        let linker = if cc[0].ends_with("zig") { &[] } else { GNU_FLAGS };
        match Command::new(&cc[0]).args(&cc[1..]).args(FLAGS).args(linker).arg("-o").arg(&out).arg(SOURCE).status() {
            Ok(s) if s.success() => return,
            Ok(s) => panic!("{} failed to build rvrelay.exe ({s})", cc[0]),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => panic!("could not run {}: {e}", cc[0]),
        }
    }
    panic!("building rvrelay.exe needs mingw-w64 (i686-w64-mingw32-gcc) or zig");
}
