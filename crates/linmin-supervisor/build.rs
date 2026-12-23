//! Cross-compiles the Windows pipe relay (`bridge/rvrelay.c`) so the supervisor
//! can embed it. The relay runs in the service's Wine prefix, the only place
//! from which the named pipe can be opened.

use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

const SOURCE: &str = "../../bridge/rvrelay.c";
/// No build paths in the output.
const FLAGS: [&str; 3] = ["-O2", "-s", "-ffile-prefix-map=../../="];
/// No link time either. An option of GNU ld, which zig does not use.
const GNU_FLAGS: &[&str] = &["-Wl,--no-insert-timestamp"];

fn main() {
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
