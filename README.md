# rust-todo

A todo app written entirely in Rust, compiled to WebAssembly and rendered with
[Leptos](https://leptos.dev). No backend, no JavaScript bundle to maintain —
the browser runs the Rust binary, and todos persist in `localStorage`.

## What it does

- Add a todo with the Add button or Enter
- Toggle done with the checkbox
- Delete a single todo, or clear all completed ones
- Filter by All / Active / Done
- Survives a page reload, stored under the `rust-todo.v1` key

## Requirements

- [Rust](https://rustup.rs) (stable)
- The WebAssembly target:
  ```sh
  rustup target add wasm32-unknown-unknown
  ```
- [Trunk](https://trunkrs.dev), the WASM bundler:
  ```sh
  cargo install --locked trunk
  ```

`rust-toolchain.toml` pins the `wasm32-unknown-unknown` target, so `rustup`
installs it automatically on first use if you skip the step above.

## Run locally

```sh
trunk serve --open
```

Serves on <http://127.0.0.1:8080> with hot reload on save. The first build
compiles the whole Leptos dependency tree and takes a few minutes; later builds
are fast.

## Build for production

```sh
trunk build --release
```

Output lands in `dist/` — `index.html`, the hashed `.wasm` binary, the JS glue
and the stylesheet. That directory is the entire site.

## Deploy to Cloudflare Pages

| Setting | Value |
| --- | --- |
| Build command | `trunk build --release` |
| Output directory | `dist` |
| Environment variable | `CARGO_HOME` → leave default, or set to `.cargo` for caching |

Cloudflare's build image does not ship Rust or Trunk. Either add a build step
that installs them (`curl https://sh.rustup.rs -sSf | sh -s -- -y` plus
`cargo install --locked trunk`), or build locally and upload `dist/` with
`wrangler pages deploy dist`.

No SPA redirect rule is needed: the app is a single page with no client-side
routing.

## Project layout

```
Cargo.toml          dependencies and release profile (opt-level "z", LTO)
Trunk.toml          Trunk build config: index.html -> dist/
rust-toolchain.toml pins stable + wasm32-unknown-unknown
index.html          Trunk entry point, pulls in style.css and the Rust binary
style.css           all styling, light and dark via prefers-color-scheme
src/main.rs         mounts the App component, installs the panic hook
src/app.rs          the UI: signals, filtering, add/toggle/delete
src/todo.rs         Todo and Filter types, localStorage load/save
```

## How the state works

Three signals drive the whole app:

- `todos: RwSignal<Vec<Todo>>` — the source of truth, written to `localStorage`
  on every mutation
- `filter: RwSignal<Filter>` — which slice to show
- `visible: Memo<Vec<Todo>>` — derived from the two above, so the list only
  re-renders when the filtered result actually changes

`draft: RwSignal<String>` holds the input text so the field clears after adding.

## Possible next steps

- Drag to reorder
- Edit a todo in place
- Unit tests for `Filter::matches` and `next_id` in `src/todo.rs`
- Swap `localStorage` for IndexedDB if lists get long
