# rust-todo

**Private by design: end-to-end encrypted, tasks and files alike.** Everything
you write and attach is encrypted in your browser before it leaves the device.
The relay only ever holds ciphertext.

A todo app written entirely in Rust, compiled to WebAssembly and rendered with
[Leptos](https://leptos.dev). No backend, no JavaScript bundle to maintain —
the browser runs the Rust binary, and todos persist in `localStorage`.

Live: <https://rust-todo-8mg.pages.dev>

## Privacy is the point

This app was built privacy-first, not privacy-added-later.

- **End-to-end encrypted — tasks *and* files.** Every task, subtask, due date
  and attachment is encrypted in your browser with AES-256-GCM before it
  leaves the device. The key is derived with HKDF-SHA256 from a pairing token
  that never leaves your two devices.
- **The relay cannot read anything.** The broker receives a hashed room id and
  ciphertext. There is no account, no email, and no server-side copy of your
  list — whoever runs the broker has nothing to hand over.
- **Files are encrypted too.** Attachments are content-addressed (SHA-256) and
  published as separate encrypted blobs on a per-file topic. No plaintext file
  ever touches the network.
- **Encrypted at rest as well.** Your list is stored in `localStorage` as
  ciphertext, and each attachment blob has its own encrypted entry.
- **Tampering and replay are rejected.** Every frame binds the room, epoch,
  sender and sequence into the AEAD's associated data. A stale or altered
  frame is dropped, and a device on an old build is told so explicitly rather
  than silently failing.
- **Nothing to sign up for.** No account, no telemetry, no analytics, no
  third-party scripts. The page loads only its own assets.

Privacy is not the same as anonymity, though — read the next section for what
the broker can still observe.

---

> ## Read this first: sync uses a public link and a public broker
>
> There is no server, mine or yours. Two devices find each other on a **free,
> public MQTT broker** — `broker.emqx.io`, falling back to `broker.hivemq.com`.
> That is shared public infrastructure: no account, no SLA, no privacy
> agreement, and it could disappear tomorrow.
>
> What that means in practice:
>
> - **Content is end-to-end encrypted.** The broker holds AES-256-GCM
>   ciphertext under a hashed room id. It cannot read your tasks or your files.
> - **Metadata is not hidden.** The broker sees your IP address, when you
>   connect, and the size and timing of every message. Traffic analysis is
>   outside what encryption can fix here.
> - **The pairing link *is* the key.** It carries the room token in the URL
>   fragment, and the QR code encodes the same link. Anyone you send it to —
>   or anyone who photographs the QR — can read *and change* your list. Send
>   it only to your own devices.
> - **Retained attachments stay on the broker.** Files are published with the
>   retain flag so a device that was asleep can still fetch them, which means
>   that ciphertext rests on third-party storage until it is overwritten.
> - **Nothing is guaranteed.** Messages are QoS 0: the broker may drop, delay
>   or throttle them, and delivery is never acknowledged.
>
> **Intended use:** a personal task list shared between your own devices.
> **Not** suitable for anything sensitive, for sharing with other people, or
> as the only copy of your data — save a backup from the Backup panel, and
> keep in mind that clearing site data erases everything.
>
> Want to remove the public broker from the picture? Self-host a broker and
> point `BROKERS` in `src/sync.rs` at it.

## What it does

- Add, edit in place, complete and delete tasks, with undo on delete
- Subtasks and due dates, with overdue badges
- Attach files (96 KB each), previewed in the browser
- Two devices sync end to end encrypted, paired by link or QR code
- Works offline; edits and uploads flush when the connection returns
- Save and restore a complete backup file
- Installable as a PWA

## Running the tests

The wire format lives in `src/pure.rs` — base64, the MQTT length varint and
the attachment content hash. None of it touches the DOM, so it is unit tested
on a normal machine, no browser or wasm toolchain needed:

```sh
cargo test --lib
```

The app binary itself cannot be tested this way: it is a `wasm32` target built
on `leptos` and `web-sys`. Keeping the byte-level logic in a separate module is
what makes the tests possible at all — if a change to `pure.rs` needs
`window()`, it belongs somewhere else.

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
