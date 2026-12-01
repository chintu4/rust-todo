use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use wasm_bindgen::JsCast;

use crate::sync::{normalize_token_input, now_ms, token_is_valid, use_hardened_sync};
use crate::todo::{self, Filter, Todo};

/// A deletion we can still take back. Rows stay in the list as tombstones, so
/// undo is just flipping `deleted` back and bumping the timestamp.
#[derive(Clone, Debug)]
struct PendingUndo {
    ids: Vec<String>,
    label: String,
}

thread_local! {
    static UNDO_TIMERS: std::cell::RefCell<Vec<wasm_bindgen::closure::Closure<dyn FnMut()>>> =
        std::cell::RefCell::new(Vec::new());
}

/// Auto-dismiss the undo bar after a few seconds.
fn schedule_undo_expiry(pending: RwSignal<Option<PendingUndo>>) {
    let closure = wasm_bindgen::closure::Closure::<dyn FnMut()>::new(move || {
        pending.set(None);
    });
    if let Some(win) = web_sys::window() {
        let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
            closure.as_ref().unchecked_ref(),
            7000,
        );
    }
    UNDO_TIMERS.with(|t| {
        let mut t = t.borrow_mut();
        t.push(closure);
        if t.len() > 8 {
            t.remove(0);
        }
    });
}

/// Translate the sync engine's internal status into something a person can
/// read at a glance. The raw string is still logged to the console.
fn status_view(raw: &str) -> (&'static str, &'static str) {
    let s = raw.to_ascii_lowercase();
    if s.contains("synced") {
        ("Synced", "ok")
    } else if s.contains("waiting") || s.contains("connect") || s.contains("paired") {
        ("Linked — waiting", "wait")
    } else if s.contains("offline")
        || s.contains("disconnect")
        || s.contains("reconnect")
        || s.contains("blocked")
        || s.contains("error")
        || s.contains("refused")
    {
        ("Offline", "warn")
    } else {
        ("On this device", "idle")
    }
}

#[component]
pub fn App() -> impl IntoView {
    let todos = RwSignal::new(Vec::<Todo>::new());
    let filter = RwSignal::new(Filter::All);
    let draft = RwSignal::new(String::new());
    let pair_input = RwSignal::new(String::new());
    let copied = RwSignal::new(false);
    let show_token = RwSignal::new(false);
    let attach_target = RwSignal::new(None::<String>);
    let pending_undo = RwSignal::new(None::<PendingUndo>);

    let sync = use_hardened_sync(todos);
    let broadcast_add = sync.broadcast_upsert.clone();
    let broadcast_toggle = sync.broadcast_upsert.clone();
    let broadcast_delete = sync.broadcast_upsert.clone();
    let broadcast_clear = sync.broadcast_upsert.clone();
    let pair_fn = sync.pair_with_token.clone();
    let pair_fn_input = sync.pair_with_token.clone();
    let pair_fn_enter = sync.pair_with_token.clone();
    let unpair_fn = sync.unpair_and_reset.clone();

    // One hidden file input serves every row; the row button sets the target.
    let open_picker = move |id: String| {
        attach_target.set(Some(id));
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            if let Some(el) = doc.get_element_by_id("file-input") {
                if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() {
                    let _ = input.click();
                }
            }
        }
    };

    let add: std::rc::Rc<dyn Fn()> = {
        let broadcast_add = broadcast_add.clone();
        std::rc::Rc::new(move || {
            let text = draft.get().trim().to_string();
            if text.is_empty() {
                return;
            }
            let ts = now_ms();
            let mut created = None;
            todos.update(|list| {
                let id = todo::new_id();
                let item = Todo::new(id, text, ts);
                created = Some(item.clone());
                list.push(item);
            });
            draft.set(String::new());
            if let Some(item) = created {
                (*broadcast_add)(vec![item]);
            }
        })
    };

    let copy_token = move |_| {
        let tok = sync.token_hex.get_untracked();
        if let Some(win) = web_sys::window() {
            let nav = win.navigator();
            let clip = nav.clipboard();
            let promise = clip.write_text(&tok);
            spawn_local(async move {
                match wasm_bindgen_futures::JsFuture::from(promise).await {
                    Ok(_) => {
                        copied.set(true);
                        sync.pair_feedback
                            .set("Token copied — paste it on your other device.".into());
                    }
                    Err(_) => {
                        show_token.set(true);
                        sync.pair_feedback
                            .set("Clipboard blocked — copy the revealed token manually.".into());
                    }
                }
            });
        }
    };

    // A link is far friendlier than a 64-character token: send it, tap it.
    let copy_link = move |_| {
        let tok = sync.token_hex.get_untracked();
        if let Some(win) = web_sys::window() {
            let loc = win.location();
                let origin = loc.origin().unwrap_or_else(|_| String::new());
                let url = format!("{origin}/#pair={tok}");
                let clip = win.navigator().clipboard();
                let promise = clip.write_text(&url);
                spawn_local(async move {
                    match wasm_bindgen_futures::JsFuture::from(promise).await {
                        Ok(_) => {
                            copied.set(true);
                            sync.pair_feedback
                                .set("Link copied — send it to your other device.".into());
                        }
                        Err(_) => {
                            show_token.set(true);
                            sync.pair_feedback
                                .set("Clipboard blocked — copy the token under Advanced.".into());
                        }
                    }
                });
        }
    };

    // Opening a sync link pairs on its own: the token arrives in the fragment.
    {
        let pair_now = sync.pair_with_token.clone();
        if let Some(win) = web_sys::window() {
            let loc = win.location();
                let hash = loc.hash().unwrap_or_default();
                if hash.contains("pair=") {
                    let tok = normalize_token_input(&hash);
                    if token_is_valid(&tok) {
                        (*pair_now)(tok);
                        let _ = loc.set_hash("");
                    }
                }
        }
    }

    // Draw the pairing QR whenever the token changes. The canvas may not be
    // mounted on the first run, so pwa.js retries briefly.
    {
        let token_sig = sync.token_hex;
        Effect::new(move |_| {
            let tok = token_sig.get();
            if let Some(win) = web_sys::window() {
                let loc = win.location();
                let origin = loc.origin().unwrap_or_default();
                let url = format!("{origin}/#pair={tok}");
                let global = js_sys::global();
                if let Ok(f) =
                    js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("rustTodoQr"))
                {
                    if let Ok(func) = f.dyn_into::<js_sys::Function>() {
                        let _ = func.call2(
                            &wasm_bindgen::JsValue::NULL,
                            &wasm_bindgen::JsValue::from_str(&url),
                            &wasm_bindgen::JsValue::from_str("pair-qr"),
                        );
                    }
                }
            }
        });
    }

    let visible = Memo::new(move |_| {
        let current = filter.get();
        todos
            .get()
            .into_iter()
            .filter(|t| current.matches(t))
            .collect::<Vec<Todo>>()
    });

    let remaining = Memo::new(move |_| {
        todos
            .get()
            .iter()
            .filter(|t| !t.deleted && !t.completed)
            .count()
    });

    view! {
        <main class="app">
            <header class="app-header">
                <h1>"Your tasks"</h1>
                <span class=move || format!("pill {}", status_view(&sync.status.get()).1)>
                    {move || status_view(&sync.status.get()).0}
                </span>
            </header>

            <details class="panel">
                <summary>"Sync with another device"</summary>
                <div class="panel-body">
                    <p class="hint">
                        "Copy the link below and send it to your other phone or laptop — by message or email. Open it there, and both devices share these tasks."
                    </p>
                    <div class="qr-wrap">
                        <canvas
                            id="pair-qr"
                            width="220"
                            height="220"
                            aria-label="Pairing QR code"
                        ></canvas>
                        <p class="hint">"Or scan this with your other device's camera."</p>
                    </div>
                    <div class="sync-row">
                        <button class="primary" type="button" on:click=copy_link>
                            {move || if copied.get() { "Link copied ✓" } else { "Copy sync link" }}
                        </button>
                    </div>
                    <p class="hint">"Or, if you received a link from your other device, paste it here:"</p>
                    <details class="panel nested">
                        <summary>"Advanced"</summary>
                        <div class="panel-body">
                <div class="sync-row">
                    <input
                        type=move || if show_token.get() { "text" } else { "password" }
                        readonly=true
                        aria-label="256-bit pairing token"
                        prop:value=move || sync.token_hex.get()
                        on:click=move |ev| {
                            if let Some(t) = ev.target() {
                                if let Ok(el) = t.dyn_into::<web_sys::HtmlInputElement>() {
                                    el.select();
                                }
                            }
                        }
                    />
                    <button type="button" on:click=move |_| show_token.update(|v| *v = !*v)>
                        {move || if show_token.get() { "Hide" } else { "Show" }}
                    </button>
                    <button type="button" on:click=copy_token>
                        {move || if copied.get() { "Copied" } else { "Copy Token" }}
                    </button>
                    <button type="button" on:click=move |_| (*unpair_fn)()>
                        "Unlink this device"
                    </button>
                </div>
                        </div>
                    </details>
                <div class="sync-row">
                    <input
                        type="text"
                        placeholder="Paste the link from your other device"
                        prop:value=move || pair_input.get()
                        on:input=move |ev| {
                            let val = event_target_value(&ev);
                            let norm = normalize_token_input(&val);
                            if token_is_valid(&norm) {
                                if (*pair_fn_input)(norm) {
                                    pair_input.set(String::new());
                                }
                            } else {
                                pair_input.set(val);
                            }
                        }
                        on:keydown=move |ev: ev::KeyboardEvent| {
                            if ev.key() == "Enter" {
                                let val = pair_input.get_untracked();
                                if (*pair_fn_enter)(val) {
                                    pair_input.set(String::new());
                                }
                            }
                        }
                    />
                    <button
                        type="button"
                        on:click=move |_| {
                            let val = pair_input.get_untracked();
                            if (*pair_fn)(val) {
                                pair_input.set(String::new());
                            }
                        }
                    >
                        "Link device"
                    </button>
                </div>
                {move || {
                    let fb = sync.pair_feedback.get();
                    if fb.is_empty() {
                        None
                    } else {
                        Some(view! { <p class="subtitle">{fb}</p> })
                    }
                }}
                </div>
            </details>

            <div class="new-todo">
                <input
                    type="text"
                    placeholder="Add a task…"
                    prop:value=move || draft.get()
                    on:input=move |ev| draft.set(event_target_value(&ev))
                    on:keydown={
                        let add = add.clone();
                        move |ev: ev::KeyboardEvent| {
                            if ev.key() == "Enter" {
                                (*add)();
                            }
                        }
                    }
                />
                <button class="add" type="button" on:click={
                    let add = add.clone();
                    move |_| (*add)()
                }>"Add"</button>
            </div>

            <div class="filters">
                {Filter::ALL
                    .into_iter()
                    .map(|f| {
                        view! {
                            <button
                                type="button"
                                class:active=move || filter.get() == f
                                on:click=move |_| filter.set(f)
                            >
                                {f.label()}
                            </button>
                        }
                    })
                    .collect_view()}
            </div>

            <ul class="todos">
                {move || {
                    if visible.get().is_empty() {
                        Some(view! {
                            <li class="empty">
                                "No tasks yet. Type one above and press Enter."
                            </li>
                        })
                    } else {
                        None
                    }
                }}
                <For
                    each=move || visible.get()
                    key=|item| (item.id.clone(), item.completed, item.updated_at.to_bits())
                    children=move |item| {
                        let id_attach = item.id.clone();
                        let id_toggle = item.id.clone();
                        let id_delete = item.id.clone();
                        let chips = item
                            .attachments
                            .iter()
                            .map(|a| {
                                let data = a.data.clone();
                                let mime = a.mime.clone();
                                let name = a.name.clone();
                                let label: String = if a.name.chars().count() > 18 {
                                    a.name.chars().take(18).collect::<String>() + "…"
                                } else {
                                    a.name.clone()
                                };
                                let title = format!("{} — {}", name, mime);
                                view! {
                                    <button
                                        type="button"
                                        class="chip"
                                        title=title
                                        on:click=move |_| {
                                            todo::preview_attachment(&data, &mime, &name);
                                        }
                                    >
                                        {label}
                                    </button>
                                }
                            })
                            .collect_view();
                        let toggle_broadcast = broadcast_toggle.clone();
                        let delete_broadcast = broadcast_delete.clone();
                        view! {
                            <li class:completed=item.completed>
                                <label>
                                    <input
                                        type="checkbox"
                                        prop:checked=item.completed
                                        on:change=move |ev| {
                                            let checked = ev
                                                .target()
                                                .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
                                                .map(|el| el.checked())
                                                .unwrap_or(!item.completed);
                                            let ts = now_ms();
                                            let mut changed_item = None;
                                            todos.update(|list| {
                                                if let Some(t) = list.iter_mut().find(|t| t.id == id_toggle) {
                                                    t.completed = checked;
                                                    t.updated_at = ts;
                                                    changed_item = Some(t.clone());
                                                }
                                            });
                                            if let Some(up) = changed_item {
                                                (*toggle_broadcast)(vec![up]);
                                            }
                                        }
                                    />
                                    <span>{item.text}</span>
                                </label>
                                {chips}
                                <button
                                    type="button"
                                    class="attach-btn"
                                    title="Attach a file"
                                    on:click=move |_| open_picker(id_attach.clone())
                                >
                                    "📎"
                                </button>
                                <button
                                    type="button"
                                    class="delete"
                                    title="Delete"
                                    on:click=move |_| {
                                        let ts = now_ms();
                                        let mut tombstones = Vec::new();
                                        todos.update(|list| {
                                            if let Some(t) = list.iter_mut().find(|t| t.id == id_delete) {
                                                t.deleted = true;
                                                t.updated_at = ts;
                                                tombstones.push(t.clone());
                                            }
                                        });
                                        if !tombstones.is_empty() {
                                            pending_undo
                                                .set(
                                                    Some(PendingUndo {
                                                        ids: tombstones.iter().map(|t| t.id.clone()).collect(),
                                                        label: "Task deleted".to_string(),
                                                    }),
                                                );
                                            schedule_undo_expiry(pending_undo);
                                            (*delete_broadcast)(tombstones);
                                        }
                                    }
                                >
                                    "×"
                                </button>
                            </li>
                        }
                    }
                />
            </ul>

            <footer>
                <span>{move || format!("{} left", remaining.get())}</span>
                <button
                    type="button"
                    class="clear"
                    on:click=move |_| {
                        let ts = now_ms();
                        let mut cleared = Vec::new();
                        todos.update(|list| {
                            for t in list.iter_mut() {
                                if !t.deleted && t.completed {
                                    t.deleted = true;
                                    t.updated_at = ts;
                                    cleared.push(t.clone());
                                }
                            }
                        });
                        if !cleared.is_empty() {
                            let n = cleared.len();
                            pending_undo
                                .set(
                                    Some(PendingUndo {
                                        ids: cleared.iter().map(|t| t.id.clone()).collect(),
                                        label: if n == 1 {
                                            "1 task cleared".to_string()
                                        } else {
                                            format!("{n} tasks cleared")
                                        },
                                    }),
                                );
                            schedule_undo_expiry(pending_undo);
                            (*broadcast_clear)(cleared);
                        }
                    }
                >
                    "Clear completed"
                </button>
            </footer>

            {move || {
                let Some(p) = pending_undo.get() else { return None };
                let broadcast = broadcast_add.clone();
                let todos_sig = todos;
                Some(view! {
                    <div class="toast" role="status" aria-live="polite">
                        <span class="toast-text">{p.label.clone()}</span>
                        <button
                            type="button"
                            class="toast-undo"
                            on:click=move |_| {
                                let Some(cur) = pending_undo.get_untracked() else { return };
                                let ts = now_ms();
                                let mut restored = Vec::new();
                                todos_sig
                                    .update(|list| {
                                        for t in list.iter_mut() {
                                            if cur.ids.iter().any(|id| id == &t.id) {
                                                t.deleted = false;
                                                t.updated_at = ts;
                                                restored.push(t.clone());
                                            }
                                        }
                                        todo::save(list);
                                    });
                                if !restored.is_empty() {
                                    (*broadcast)(restored);
                                }
                                pending_undo.set(None);
                            }
                        >
                            "Undo"
                        </button>
                        <button
                            type="button"
                            class="toast-close"
                            aria-label="Dismiss"
                            on:click=move |_| pending_undo.set(None)
                        >
                            "×"
                        </button>
                    </div>
                })
            }}

            <input
                id="file-input"
                type="file"
                class="hidden-file"
                on:change=move |_| {
                    let Some(doc) = web_sys::window().and_then(|w| w.document()) else { return; };
                    let Some(el) = doc.get_element_by_id("file-input") else { return; };
                    let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() else { return; };
                    let Some(files) = input.files() else { return; };
                    let Some(file) = files.get(0) else { return; };
                    let name = file.name();
                    let mime = {
                        let t = file.type_();
                        if t.is_empty() { "application/octet-stream".to_string() } else { t }
                    };
                    let size = file.size() as u32;
                    let target = attach_target.get_untracked();
                    if (size as usize) > todo::MAX_ATTACH_BYTES {
                        sync.status.set("file too large — 96 KB max".into());
                        input.set_value("");
                        return;
                    }
                    let promise = file.array_buffer();
                    let broadcast = broadcast_add.clone();
                    let todos_sig = todos;
                    spawn_local(async move {
                        let Ok(buf) = wasm_bindgen_futures::JsFuture::from(promise).await else {
                            return;
                        };
                        let bytes = js_sys::Uint8Array::new(&buf).to_vec();
                        let att = todo::Attachment {
                            name,
                            mime,
                            size,
                            data: todo::b64_encode(&bytes),
                        };
                        let mut updated = None;
                        todos_sig.update(|list| {
                            if let Some(ref id) = target {
                                if let Some(t) = list.iter_mut().find(|t| t.id == *id) {
                                    t.attachments.push(att);
                                    t.updated_at = now_ms();
                                    updated = Some(t.clone());
                                }
                            }
                        });
                        if let Some(t) = updated {
                            (*broadcast)(vec![t]);
                        }
                        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                            if let Some(el) = doc.get_element_by_id("file-input") {
                                if let Ok(i2) = el.dyn_into::<web_sys::HtmlInputElement>() {
                                    i2.set_value("");
                                }
                            }
                        }
                    });
                }
            />
        </main>
    }
}
