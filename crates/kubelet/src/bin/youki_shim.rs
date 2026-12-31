//! Per-container parent process for the youki backend. See
//! `rusternetes_kubelet::backend::youki::shim`.

#[cfg(feature = "reyra")]
extern crate reyra;

fn main() {
    std::process::exit(rusternetes_kubelet::backend::youki::shim::main(
        std::env::args().collect(),
    ));
}
