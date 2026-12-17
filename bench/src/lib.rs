//! Benchmarks and hash-quality tools for hihash; the code is in `benches/` and
//! `examples/`. Run from the repository root:
//!
//! ```text
//! tools/fetch-bench-data.sh                      # word and URL lists, once
//! cargo bench -p hihash-bench --bench lengths    # ns per hash by key length
//! cargo bench -p hihash-bench --bench compare    # criterion: hash and map workloads
//! cargo run -p hihash-bench --release --example spread   # bucket spread (chi-squared)
//! ```
