# ask: build from source

## Building

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p ask-ui --target wasm32-unknown-unknown -- -D warnings
scripts/build-ui.sh       # web interface → ui/ (embedded by the server at build time)
scripts/build.sh          # ui/, then dist/: .deb, Windows executable, SHA256SUMS
docker build -t ask .     # Linux image (builds the interface too), non-root user, data in /data
```

The interface needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` at the exact version pinned in
`crates/ask-ui/Cargo.toml` (`cargo install wasm-bindgen-cli --version 0.2.130`). No Trunk, no Node.js:
`scripts/build-ui.sh` runs `cargo build` + `wasm-bindgen` and writes content-hashed file names.

The Windows executable is cross-compiled from Linux with [cargo-xwin](https://github.com/rust-cross/cargo-xwin)
(clang-cl, lld-link). TLS is pure Rust (rustls + ring, Mozilla root store embedded): no OpenSSL.

The web interface is embedded from the `ui/` folder (generated, not versioned) at build time. When `ui/` is empty,
the server shows the route list instead.

```sh
docker run -d -p 8137:8137 -e ASK_TOKEN=change-me -v ask-data:/data ask
```

## Workspace

- `crates/ask-msg` — every text of the engine, French and English (`messages.json`); shared by the three other crates.
- `crates/ask-core` — all the logic (network, SNMP/BER, LLDP/CDP, DHCP, AD, reports, mail…), no HTTP.
- `crates/ask-server` — the `ask` binary: CLI, HTTP server (axum/hyper), authentication, SSE, embedded UI.
- `crates/ask-ui` — the web interface (Leptos CSR → WebAssembly): screens, API client (fetch, `EventSource`,
  streamed `POST`), French/English dictionary (`src/i18n_en.json`).
