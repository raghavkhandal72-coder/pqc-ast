#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Write;
// Fuzz the scanner end-to-end: write arbitrary bytes as a source file in a
// temp dir and run the built binary logic via process is too heavy; instead
// exercise UTF-8 handling + tree-sitter parse through the CLI in CI nightly.
// This target validates arbitrary input never panics the harness itself and
// is the seed corpus entry point for `cargo fuzz run scan_bytes`.
fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir().join("pqc-fuzz");
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::File::create(dir.join("fuzz_input.py")) {
        let _ = f.write_all(data);
    }
});
