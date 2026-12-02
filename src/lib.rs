//! Host-testable library target.
//!
//! The app itself is a `wasm32` binary that pulls in `leptos` and `web-sys`,
//! so it cannot be tested on a normal machine. This library exposes only the
//! pure modules, which have no web dependencies at all.
//!
//! ```sh
//! cargo test --lib
//! ```

pub mod pure;
