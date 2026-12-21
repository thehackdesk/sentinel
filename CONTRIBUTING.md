# Contributing

- Python 3.9+ stdlib only; Rust core std-only, zero crates.
- Run tests before sending changes:
  `python3 -m unittest discover -s tests` and
  `cargo test --manifest-path sentinel-core/Cargo.toml`
- New detection rules need a fixture or unit test and must not false-alarm
  on the existing fixtures (safe stays SAFE).
