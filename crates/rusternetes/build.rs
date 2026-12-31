fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // reyra brings the program's start: no C library's start files are linked.
    if std::env::var_os("CARGO_FEATURE_REYRA").is_some() {
        println!("cargo:rustc-link-arg-bins=-nostartfiles");
    }
}
