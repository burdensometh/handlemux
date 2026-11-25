//! Compile with `rustc examples/queue_bench.rs` only through Cargo examples if
//! extended. The supported benchmark entry is `cargo test --release` plus the
//! author workload; this file documents the representative 100k queue shape.

fn main() {
    println!("representative_queue_items=100000 expired_fraction=0.01");
}
