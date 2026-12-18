# hihash

A very fast, portable, non-cryptographic hasher for hash tables, for Rust.

hihash is built for peak hash-table performance on stable Rust: low latency for the lookup that waits on a hash, high throughput across mixed key lengths, identical output on every platform, and integer widths and write order kept distinct (`1u8` and `1u16` never collide).

hihash makes **no** claim of HashDoS resistance. Do not use it where an adversary chooses the keys and slow lookups would hurt you, and never for anything cryptographic.

## Usage

```toml
[dependencies]
hihash = "0.1"
```

```rust
use hihash::{HashMap, HashMapExt};

let mut map = HashMap::new();
map.insert("answer", 42);
assert_eq!(map["answer"], 42);
```

Any map that takes a `BuildHasher` works, for example hashbrown:

```rust
let mut map = hashbrown::HashMap::with_hasher(hihash::RandomState::default());
map.insert(7_u32, "seven");
```

### Which state to use

| State | Size | Seeds |
| --- | --- | --- |
| `RandomState` | 8 bytes | Fresh per-hasher seed, process-wide random secrets. The default choice. |
| `FixedState` | 8 bytes | Deterministic: the same hashes in every run and on every platform. |
| `SeedableRandomState` | 16 bytes | Both seeds from you, including your own `SharedSeed` (which changes which keys collide, not just where they land). |

No state is `Copy`: copying a state silently shares its seed, and filling one map from another with the same seed can degrade to quadratic time.

### Features

- `std` (default): `HashMap`/`HashSet` aliases, `HashMapExt`/`HashSetExt`, and per-thread seed streams. Without it the crate is `no_std`. hihash itself never allocates, so even a global allocator can use it.
- `getrandom`: seed the process-wide secrets and the per-hasher seed stream from the operating system's random source, in addition to address-space layout and the clock.

On targets without atomics, `RandomState` falls back to the fixed secrets and a per-hasher seed taken from the stack address.

MSRV: Rust 1.96.

## Performance

Nanoseconds per hash on an Apple M1 Max, Rust 1.100, `cargo bench -p hihash-bench --bench lengths` (best of 7). *Throughput* hashes independent keys; *latency* makes each key depend on the previous hash, as a chain of lookups does. Bold is the fastest of the three portable 64-bit hashers (FxHash is shown for reference: it is faster on some keys but spreads structured keys poorly). Versions: foldhash 0.2.0, rapidhash 4.5 (`fast`), rustc-hash 2.1.

Throughput first, then latency:

| Keys | hihash | foldhash | rapidhash | FxHash | Latency: | hihash | foldhash | rapidhash | FxHash |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| `u64` | 0.61 | **0.60** | **0.60** | 0.50 | | 4.16 | 4.16 | **4.15** | 3.41 |
| `(u32,u32)` | 0.61 | **0.60** | **0.60** | 0.67 | | 4.13 | 4.18 | **4.12** | 5.05 |
| `(u64,u64)` | **0.73** | 0.76 | 0.76 | 0.67 | | 4.80 | 4.81 | **4.80** | 5.01 |
| struct, 3 fields | **0.98** | **0.98** | **0.98** | 0.72 | | **6.30** | 6.36 | 6.41 | 6.25 |
| struct, 12 mixed fields | 13.53 | **12.75** | 12.82 | 4.12 | | 17.60 | 17.87 | **17.33** | 15.85 |
| struct, 12 fields + `[u32; 4]` | 17.52 | **16.53** | 16.95 | 3.95 | | **20.63** | 20.84 | 21.01 | 15.69 |
| str, 3 bytes | 1.75 | **1.72** | 1.73 | 1.52 | | 9.91 | 10.01 | **9.84** | 9.37 |
| str, 8 bytes | 1.34 | 1.32 | **1.30** | 1.16 | | 9.03 | **8.86** | 8.91 | 8.38 |
| str, 16 bytes | 1.32 | 1.33 | **1.30** | 1.16 | | 9.09 | 9.00 | **8.96** | 8.43 |
| str, 32 bytes | 2.19 | 3.02 | **2.12** | 1.96 | | **9.46** | 11.81 | 10.42 | 9.65 |
| str, 33 bytes | 3.14 | 3.12 | **2.53** | 2.54 | | **10.58** | 11.76 | 12.08 | 10.56 |
| str, 64 bytes | **3.05** | 4.03 | 3.74 | 3.18 | | **10.53** | 13.56 | 12.12 | 11.59 |
| str, 65 bytes | 5.02 | **4.03** | 4.37 | 3.69 | | **12.32** | 13.62 | 13.74 | 12.71 |
| str, 128 bytes | 6.78 | **6.43** | 7.50 | 7.19 | | **16.06** | 18.74 | 19.57 | 18.89 |
| str, 129 bytes | 7.91 | **6.95** | 7.05 | 6.81 | | **15.68** | 16.21 | 17.74 | 16.45 |
| str, 256 bytes | 11.02 | **9.67** | 10.34 | 10.68 | | **19.38** | 20.54 | 21.21 | 23.54 |
| str, 1024 bytes | 28.47 | **28.03** | 29.57 | 45.99 | | **39.95** | 42.97 | 40.88 | 68.96 |
| str, 1–16 bytes mixed | 5.67 | 5.62 | **5.51** | 5.57 | | 12.44 | 12.36 | **12.17** | 11.70 |
| English words | 4.59 | 4.61 | **4.41** | 4.57 | | 11.21 | **11.19** | **11.19** | 10.74 |
| URLs | 8.97 | **8.71** | 12.91 | 11.04 | | **15.29** | 15.71 | 19.97 | 17.18 |
| UUID strings | 3.10 | 3.10 | **2.59** | 2.57 | | **10.87** | 11.90 | 12.36 | 10.62 |
| str, 16–64 bytes mixed | 5.32 | **5.20** | 7.41 | 7.45 | | **11.85** | 12.55 | 15.06 | 14.30 |
| str, 65–128 bytes mixed | **5.49** | 7.16 | 11.15 | 9.88 | | **13.87** | 15.36 | 18.01 | 16.47 |
| str, 100–200 bytes mixed | 11.77 | **10.24** | 13.44 | 12.08 | | **17.71** | 18.93 | 19.91 | 18.92 |

The struct rows are `#[derive(Hash)]` keys: `(u32, u16, u8)`; twelve fields from `u8` to `u64` (43 bytes); and the same with an array field, which `Hash` writes as a length and one byte string.

In short: integers and strings up to 16 bytes match foldhash and rapidhash. From 17 bytes on, hihash has the lowest latency everywhere measured. Throughput is ahead at 32, 64 and mixed 65–128 bytes, and behind foldhash at exactly 65 bytes (hihash hashes 65–128 bytes with all eight lanes, which costs two multiplies at the low end but avoids a branch that mispredicts on mixed lengths) and at 129–256 bytes. On structs of many small fields hihash is level on latency and about 5% behind on throughput, which is what keeping integer widths apart costs: each buffer flush looks up its secret by how many bytes it holds. FxHash, which multiplies once per field and keeps no buffer, is far ahead there. Run `cargo bench -p hihash-bench --bench compare` for map workloads (lookups, inserts) with criterion.

## Design

- **Folded multiply.** Every mixing step is `fold(x, y)`: the full 64×64→128-bit product, halves XOR-ed, the construction foldhash and rapidhash also use. Data enters as `fold(lo ^ key, hi + secret)`: XOR on one side and addition on the other, so complementing the input (or any fixed XOR difference) does not cancel out, as it can with a plain `fold(lo ^ a, hi ^ b)`.
- **Integers** collect in a 16-byte buffer that is multiplied in only when the next write does not fit, so a key of up to 16 bytes of integers (`u64`, `(u32, u32)`, `(u64, u64)`, `u128`) costs one multiply. A full buffer waits for the next write rather than being absorbed at once, which spares each small write a branch where a large `Hash` impl is not inlined.
- **Byte strings** of 0 to 16 bytes take two overlapping reads and one multiply; 17 to 128 bytes take independent 16-byte lanes from both ends (one multiply of latency, however many lanes); longer strings run eight chained lanes per 128 bytes, with the tail hashed in parallel. Lanes that can read the same block (a forward and a backward lane, or a round and the tail) are keyed apart, so a shared block never enters two multiplies with the same multiplicand. The short path is inlined and everything longer is out of line, so `Hash` impls stay small.
- **Widths and order are part of the input.** Every operation takes its secret from a table indexed by how many integer bytes are pending, so `1u8` and `1u16`, a string written before an integer and after it, or a flushed buffer and an unflushed one hash differently, at no cost once inlined (the index is a constant).
- **No weak seeds.** A per-hasher seed you pass is mixed first, so `0`, `u64::MAX` and other patterned seeds are as good as any, and distinct seeds give unrelated hashers. Every accumulator start then has its top bit set (so zero-valued input never multiplies to zero) and differs from all of its own rotations (so strings of different lengths, whose reads are keyed by the accumulator rotated by the length, never share a key).
- **Screened fixed secrets.** For an integer key a secret is the multiplier, and `FixedState`'s secrets are the same in every program, so they were screened (`bench/examples/screen_fixed.rs`) against strided integers (aligned pointers, IDs in high bits) and tuple-shaped grids. Every single multiplier serves some such family poorly; by chi-squared, the screened one's worst family is about a tenth as uneven as a typical choice's.
- **Seeding.** Each thread's stream of per-hasher seeds starts lazily from fresh entropy, so short-lived threads that reuse a stack (as thread pools do) still get distinct states. One process-wide secret is shared by all random states. Every state is `Send + Sync + Clone`, so maps work as usual with rayon and across threads.

## Portability

For given seeds, a `HiHasher` produces the same `u64` on every target: 64- and 32-bit (`usize` and `isize` are hashed as 64-bit values), little- and big-endian (bytes are read little-endian), with or without a native 64×64→128-bit multiply (the 32-bit path computes the exact product). `tests/portability.rs` pins golden values; the commands under [Development](#development) run it natively, on wasm32 (32-bit, narrow multiply), and under Miri on s390x (big-endian) and i686.

This covers the hasher. A type's `Hash` impl decides what is fed to it, and the standard library does not promise that is the same across platforms or Rust versions (`[u32]`, for example, is hashed as its native-endian bytes). Output may change between hihash versions that are not semver-compatible.

## Quality

The test suite checks, under many seeds:

- every bit of every byte of strings of 0 to 600 bytes, and every bit of every integer width, changes the hash;
- distinct write streams (widths, orders, string boundaries, length extension) never collide for every seed;
- structured differences (complements, single-bit flips, half complements) on short inputs collide no more often than chance, with a control showing the test detects the `fold(lo ^ a, hi ^ b)` weakness;
- counters at every position of byte strings of every length up to 300 bytes give no full 64-bit collisions;
- patterned per-hasher seeds (`0`, `u64::MAX`, repeating bytes) keep strings of different lengths apart;
- structured key sets (sequential integers, strided integers, grids, padded numbers, paths, prefixes plus counters) spread uniformly over the low bits and top 7 bits that hashbrown uses, by chi-squared, with `FixedState` checked on its own under many per-hasher seeds.

`cargo run -p hihash-bench --release --example spread` prints the spread of hihash, foldhash, rapidhash and SipHash over these key sets side by side.

## Development

```sh
cargo test                                       # unit, structure, coverage, seeding, quality, portability
cargo test --release --lib -- --ignored          # 2^32-trial differential test (~1 min)
cargo +nightly miri test --target s390x-unknown-linux-gnu --test portability   # big-endian
cargo +nightly miri test --target i686-unknown-linux-gnu --test portability    # 32-bit
CARGO_TARGET_WASM32_WASIP1_RUNNER=wasmtime cargo test --target wasm32-wasip1 --test portability
cargo run --release -p hihash-bench --example screen_fixed 2048   # how FixedState's secrets were picked (~5 min)
tools/fetch-bench-data.sh                        # word and URL lists for benchmarks
cargo bench -p hihash-bench --bench lengths      # ns per hash by key length
cargo bench -p hihash-bench --bench compare      # criterion: hash and map workloads
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
