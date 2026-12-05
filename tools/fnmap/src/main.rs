//! Print the Core function table of a Kamotsu package and optionally write its checked C.
//!
//! The C back end names each function `mk_fn<id>` after its index in the Core program, so this
//! table turns a native profile into source names. Load the same sources and use the same
//! compiler as the profiled build, or the ids will not match.
//!
//! usage: fnmap PACKAGE_DIR [CHECKED_C_OUT] > table.tsv
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 || args.len() > 3 {
        eprintln!("usage: fnmap PACKAGE_DIR [CHECKED_C_OUT]");
        std::process::exit(2);
    }
    let pkg = match kamotsu::load(std::path::Path::new(&args[1])) {
        Ok(p) => p,
        Err(_) => {
            eprintln!("the package did not load; run kamotsu check for its diagnostics");
            std::process::exit(1);
        }
    };
    let program = pkg.program();
    for (id, f) in program.fns.iter().enumerate() {
        let file = program.files.get(f.span.file.0 as usize).map(String::as_str).unwrap_or("-");
        println!("{id}\t{}::{}\t{file}\t{}", f.name.module, f.name.name, if f.test { "test" } else { "-" });
    }
    if let Some(out) = args.get(2) {
        match makoto_cgen::emit_c(program, makoto_cgen::Mode::Checked) {
            Ok(c) => std::fs::write(out, c).expect("write the checked C"),
            Err(_) => {
                eprintln!("C generation failed");
                std::process::exit(1);
            }
        }
    }
}
