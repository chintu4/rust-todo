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
    gen: u64,
    ids: Vec<String>,
    label: String,
}

/// Auto-dismiss the undo bar after 7s, ignoring stale timers from earlier deletes.
fn schedule_undo_expiry(pending: RwSignal<Option<PendingUndo>>, gen: u64) {
    let closure = wasm_bindgen::closure::Closure::once_into_js(move || {
        if pending.get_untracked().as_ref().map(|p| p.gen) == Some(gen) {
            pending.set(None);
        }
    });
    if let Some(win) = web_sys::window() {
        let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
            closure.as_ref().unchecked_ref(),
            7000,
        );
    }
}

/// Translate the sync engine's internal status into something a person can
/// read at a glance. The raw string is still logged to the console.
fn status_view(raw: &str) -> (&'static str, &'static str) {
    let s = raw.to_ascii_lowercase();
    if s.contains("synced") {
        ("Synced", "ok")
    } else if s.contains("sending") {
        ("Sending…", "wait")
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
    let copy_gen = RwSignal::new(0_u64);
    let notice = RwSignal::new(None::<String>);
    let notice_gen = RwSignal::new(0_u64);
    let show_token = RwSignal::new(false);
    let attach_target = RwSignal::new(None::<String>);
    let pending_undo = RwSignal::new(None::<PendingUndo>);
    let editing = RwSignal::new(None::<String>);
    let backup_msg = RwSignal::new(String::new());
    let edit_text = RwSignal::new(String::new());
    let undo_gen = RwSignal::new(0_u64);

    let sync = use_hardened_sync(todos);
    let broadcast_add = sync.broadcast_upsert.clone();
    let broadcast_undo = sync.broadcast_upsert.clone();
    let broadcast_edit = sync.broadcast_upsert.clone();
    let broadcast_import = sync.broadcast_upsert.clone();
    let upload_attachment = sync.upload_attachment.clone();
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

    let mark_copied = move || {
        let next = copy_gen.get_untracked().wrapping_add(1);
        copy_gen.set(next);
        copied.set(true);
        let reset_cb = wasm_bindgen::closure::Closure::once_into_js(move || {
            if copy_gen.get_untracked() == next {
                copied.set(false);
            }
        });
        if let Some(win) = web_sys::window() {
            let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                reset_cb.as_ref().unchecked_ref(),
                2500,
            );
        }
    };

    let show_notice = move |msg: String| {
        let next = notice_gen.get_untracked().wrapping_add(1);
        notice_gen.set(next);
        pending_undo.set(None);
        notice.set(Some(msg));
        let dismiss_cb = wasm_bindgen::closure::Closure::once_into_js(move || {
            if notice_gen.get_untracked() == next {
                notice.set(None);
            }
        });
        if let Some(win) = web_sys::window() {
            let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                dismiss_cb.as_ref().unchecked_ref(),
                5000,
            );
        }
    };

    {
        let storage_err = sync.storage_error;
        Effect::new(move |_| {
            if let Some(msg) = storage_err.get() {
                show_notice(msg);
                storage_err.set(None);
            }
        });
    }

    let copy_token = move |_| {
        let tok = sync.token_hex.get_untracked();
        if let Some(win) = web_sys::window() {
            let nav = win.navigator();
            let clip = nav.clipboard();
            let promise = clip.write_text(&tok);
            spawn_local(async move {
                match wasm_bindgen_futures::JsFuture::from(promise).await {
                    Ok(_) => {
                        mark_copied();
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

    let build_pair_url = |tok: &str| -> Option<String> {
        let win = web_sys::window()?;
        let loc = win.location();
        let origin = loc.origin().unwrap_or_default();
        let path = loc.pathname().unwrap_or_else(|_| "/".to_string());
        let base_path = if path.is_empty() { "/".to_string() } else { path };
        Some(format!("{origin}{base_path}#pair={tok}"))
    };

    // A link is far friendlier than a 64-character token: send it, tap it.
    let copy_link = move |_| {
        let tok = sync.token_hex.get_untracked();
        if let (Some(win), Some(url)) = (web_sys::window(), build_pair_url(&tok)) {
            let clip = win.navigator().clipboard();
            let clip = win.navigator().clipboard();
            let promise = clip.write_text(&url);
            spawn_local(async move {
                match wasm_bindgen_futures::JsFuture::from(promise).await {
                    Ok(_) => {
                        mark_copied();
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

    // Draw the pairing QR whenever the token changes. The canvas may not be
    // mounted on the first run, so pwa.js retries briefly.
    {
        let token_sig = sync.token_hex;
        Effect::new(move |_| {
            let tok = token_sig.get();
            if let Some(url) = build_pair_url(&tok) {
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

    // --- Backup ---------------------------------------------------------
    let do_export = {
        let todos_sig = todos;
        let token_sig = sync.token_hex;
        move |_| {
            let items = todos_sig.get_untracked();
            let token = token_sig.get_untracked();
            let mut atts: Vec<todo::BackupAttachment> = Vec::new();
            for t in &items {
                for a in &t.attachments {
                    if a.id.is_empty() || atts.iter().any(|x| x.id == a.id) {
                        continue;
                    }
                    if let Some(bytes) = crate::sync::load_att_blob(&token, &a.id) {
                        atts.push(todo::BackupAttachment {
                            id: a.id.clone(),
                            data: todo::b64_encode(&bytes),
                        });
                    }
                }
            }
            let n_tasks = items.len();
            let n_files = atts.len();
            let file = todo::BackupFile {
                version: todo::BACKUP_VERSION,
                exported_at: now_ms(),
                todos: items,
                attachments: atts,
            };
            match serde_json::to_string(&file) {
                Ok(json) => {
                    let name = format!("rust-todo-backup-{}.json", todo::today_iso());
                    todo::download_text(&name, &json);
                    backup_msg.set(format!("Saved {n_tasks} tasks and {n_files} files"));
                }
                Err(_) => backup_msg.set("Could not build the backup file".into()),
            }
        }
    };

    let open_import = move |_| {
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            if let Some(el) = doc.get_element_by_id("import-input") {
                if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() {
                    let _ = input.click();
                }
            }
        }
    };

    let do_import = {
        let todos_sig = todos;
        let token_sig = sync.token_hex;
        let broadcast = broadcast_import.clone();
        move |_| {
            let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
                return;
            };
            let Some(el) = doc.get_element_by_id("import-input") else {
                return;
            };
            let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() else {
                return;
            };
            let Some(files) = input.files() else {
                return;
            };
            let Some(file) = files.get(0) else {
                return;
            };
            let promise = file.text();
            // fresh clone per call: the async block consumes it, and the
            // handler itself has to stay callable more than once
            let broadcast = broadcast.clone();
            spawn_local(async move {
                let Ok(value) = wasm_bindgen_futures::JsFuture::from(promise).await else {
                    backup_msg.set("Could not read that file".into());
                    return;
                };
                let Some(text) = value.as_string() else {
                    backup_msg.set("Could not read that file".into());
                    return;
                };
                let Ok(backup) = serde_json::from_str::<todo::BackupFile>(&text) else {
                    backup_msg.set("That is not a rust-todo backup file".into());
                    return;
                };
                let token = token_sig.get_untracked();
                for a in &backup.attachments {
                    if let Some(bytes) = todo::b64_decode(&a.data) {
                        crate::sync::save_att_blob(&token, &a.id, &bytes);
                    }
                }
                let mut added = 0usize;
                let mut bumped = 0usize;
                todos_sig.update(|list| {
                    for incoming in backup.todos.clone() {
                        match list.iter_mut().find(|t| t.id == incoming.id) {
                            Some(existing) => {
                                if incoming.updated_at > existing.updated_at {
                                    *existing = incoming;
                                    bumped += 1;
                                }
                            }
                            None => {
                                list.push(incoming);
                                added += 1;
                            }
                        }
                    }
                });
                let all = todos_sig.get_untracked();
                (*broadcast)(all);
                backup_msg.set(format!("Restored: {added} new, {bumped} updated"));
            });
        }
    };

    // --- WebMCP: expose the list to browser agents ----------------------
    // pwa.js registers these as tools when document.modelContext exists. The
    // closures leak deliberately: the app lives as long as the page, and
    // forgetting them is what keeps the JS callbacks callable.
    {
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::JsValue;

        let todos_sig = todos;
        let agent_broadcast = sync.broadcast_upsert.clone();

        let list_fn = Closure::<dyn Fn() -> JsValue>::new(move || {
            let items = todos_sig.get_untracked();
            let json = serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string());
            JsValue::from_str(&json)
        });

        let add_fn = {
            let b = agent_broadcast.clone();
            Closure::<dyn Fn(String) -> JsValue>::new(move |text: String| {
                let text = text.trim().to_string();
                if text.is_empty() {
                    return JsValue::from_str("");
                }
                let id = todo::new_id();
                let item = Todo::new(id.clone(), text, now_ms());
                let mut created = None;
                todos_sig.update(|list| {
                    list.push(item.clone());
                    created = Some(item.clone());
                });
                if let Some(c) = created {
                    (*b)(vec![c]);
                }
                JsValue::from_str(&id)
            })
        };

        let complete_fn = {
            let b = agent_broadcast.clone();
            Closure::<dyn Fn(String, bool) -> JsValue>::new(move |id: String, done: bool| {
                let ts = now_ms();
                let mut updated = None;
                todos_sig.update(|list| {
                    if let Some(t) = list.iter_mut().find(|t| t.id == id) {
                        t.completed = done;
                        t.updated_at = ts;
                        updated = Some(t.clone());
                    }
                });
                match updated {
                    Some(u) => {
                        (*b)(vec![u]);
                        JsValue::TRUE
                    }
                    None => JsValue::FALSE,
                }
            })
        };

        let remove_fn = {
            let b = agent_broadcast.clone();
            Closure::<dyn Fn(String) -> JsValue>::new(move |id: String| {
                let ts = now_ms();
                let mut tombstoned = None;
                todos_sig.update(|list| {
                    if let Some(t) = list.iter_mut().find(|t| t.id == id) {
                        t.deleted = true;
                        t.updated_at = ts;
                        tombstoned = Some(t.clone());
                    }
                });
                match tombstoned {
                    Some(u) => {
                        (*b)(vec![u]);
                        JsValue::TRUE
                    }
                    None => JsValue::FALSE,
                }
            })
        };

        let api = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&api, &JsValue::from_str("list"), list_fn.as_ref().unchecked_ref());
        let _ = js_sys::Reflect::set(&api, &JsValue::from_str("add"), add_fn.as_ref().unchecked_ref());
        let _ = js_sys::Reflect::set(&api, &JsValue::from_str("complete"), complete_fn.as_ref().unchecked_ref());
        let _ = js_sys::Reflect::set(&api, &JsValue::from_str("remove"), remove_fn.as_ref().unchecked_ref());
        let _ = js_sys::Reflect::set(&js_sys::global(), &JsValue::from_str("rustTodoAgent"), &api);

        list_fn.forget();
        add_fn.forget();
        complete_fn.forget();
        remove_fn.forget();
    }

    let visible = Memo::new(move |_| {
        let current = filter.get();
        let mut items: Vec<Todo> = todos
            .get()
            .into_iter()
            .filter(|t| current.matches(t))
            .collect();
        items.sort_by(|a, b| {
            // Owned strings: a closure cannot tie the returned &str to its
            // argument's lifetime.
            let rank = |t: &Todo| -> (u8, String) {
                if t.completed {
                    (2, t.due.clone().unwrap_or_default())
                } else if let Some(ref d) = t.due {
                    (0, d.clone())
                } else {
                    (1, String::new())
                }
            };
            rank(a).cmp(&rank(b))
        });
        items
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
                <span
                    class="devices"
                    title="Devices active in the last 45 seconds, of every device seen"
                >
                    {move || {
                        let active = sync.active_devices.get();
                        let known = sync.known_devices.get().max(active);
                        format!("{active}/{known} devices")
                    }}
                </span>
            </header>

            {move || {
                let s = sync.status.get().to_ascii_lowercase();
                let busy = s.contains("sending")
                    || s.contains("connecting")
                    || s.contains("reconnecting");
                if busy {
                    Some(view! {
                        <div class="progress" role="progressbar" aria-label="Syncing">
                            <span></span>
                        </div>
                    })
                } else {
                    None
                }
            }}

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
                                <button
                                    type="button"
                                    on:click=move |_| {
                                        copied.set(false);
                                        (*unpair_fn)();
                                    }
                                >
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

            <details class="panel">
                <summary>"Backup"</summary>
                <div class="panel-body">
                    <p class="hint">
                        "Your tasks live only in this browser. Clearing site data, or switching browsers, loses them — save a backup file first."
                    </p>
                    <div class="sync-row">
                        <button class="primary" type="button" on:click=do_export>
                            "Save a backup"
                        </button>
                    </div>
                    <div class="sync-row">
                        <button type="button" on:click=open_import>"Restore from backup"</button>
                    </div>
                    {move || {
                        let m = backup_msg.get();
                        if m.is_empty() {
                            None
                        } else {
                            Some(view! { <p class="hint">{m}</p> })
                        }
                    }}
                    <input
                        id="import-input"
                        type="file"
                        accept=".json,application/json"
                        class="hidden-file"
                        on:change=do_import
                    />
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
                                "No tasks yet — type one above. When you have some, save a backup from the Backup panel."
                            </li>
                        })
                    } else {
                        None
                    }
                }}
                <For
                    each=move || visible.get()
                    key=|item| item.id.clone()
                    children=move |item| {
                        let id_completed = item.id.clone();
                        let id_checked = item.id.clone();
                        let id_text = item.id.clone();
                        let id_chips = item.id.clone();
                        let id_attach = item.id.clone();
                        let id_toggle = item.id.clone();
                        let id_delete = item.id.clone();
                        let toggle_broadcast = broadcast_toggle.clone();
                        let delete_broadcast = broadcast_delete.clone();
                        let edit_broadcast = broadcast_edit.clone();
                        let step_broadcast = broadcast_edit.clone();
                        let att_remove_broadcast = broadcast_edit.clone();
                        let id_due = item.id.clone();
                        let id_steps = item.id.clone();
                        let id_due_sum = item.id.clone();
                        let id_due_set = item.id.clone();
                        let id_steps_toggle = item.id.clone();
                        let id_steps_add = item.id.clone();
                        let due_broadcast_set = broadcast_edit.clone();
                        let step_add_broadcast = broadcast_edit.clone();

                        let save_edit = {
                            let broadcast = edit_broadcast.clone();
                            let todos_sig = todos;
                            move |id: String| {
                                let text = edit_text.get_untracked().trim().to_string();
                                editing.set(None);
                                if text.is_empty() {
                                    return;
                                }
                                let ts = now_ms();
                                let mut updated = None;
                                todos_sig
                                    .update(|list| {
                                        if let Some(t) = list.iter_mut().find(|t| t.id == id) {
                                            t.text = text.clone();
                                            t.updated_at = ts;
                                            updated = Some(t.clone());
                                        }
                                    });
                                if let Some(u) = updated {
                                    (*broadcast)(vec![u]);
                                }
                            }
                        };
                        let save_edit_blur = save_edit.clone();
                        let save_edit_key = save_edit.clone();

                        let id_overdue = item.id.clone();
                        let id_due_badge = item.id.clone();
                        let id_steps_badge = item.id.clone();

                        let is_completed = move || {
                            todos
                                .get()
                                .iter()
                                .find(|t| t.id == id_completed)
                                .map(|t| t.completed)
                                .unwrap_or(false)
                        };

                        let is_overdue = move || {
                            let today = todo::today_iso();
                            todos
                                .get()
                                .iter()
                                .find(|t| t.id == id_overdue)
                                .map(|t| {
                                    !t.completed
                                        && t.due
                                            .as_deref()
                                            .map(|d| d < today.as_str())
                                            .unwrap_or(false)
                                })
                                .unwrap_or(false)
                        };

                        view! {
                            <li class:completed=is_completed class:overdue=is_overdue>
                                <label>
                                    <input
                                        type="checkbox"
                                        prop:checked=move || {
                                            todos
                                                .get()
                                                .iter()
                                                .find(|t| t.id == id_checked)
                                                .map(|t| t.completed)
                                                .unwrap_or(false)
                                        }
                                        on:change=move |ev| {
                                            let checked = ev
                                                .target()
                                                .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
                                                .map(|el| el.checked())
                                                .unwrap_or(false);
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
                                </label>
                                {move || {
                                        let current = todos
                                            .get()
                                            .iter()
                                            .find(|t| t.id == id_text)
                                            .map(|t| t.text.clone())
                                            .unwrap_or_default();
                                        if editing.get().as_deref() == Some(id_text.as_str()) {
                                            view! {
                                                <input
                                                    class="edit-input"
                                                    prop:value=move || edit_text.get()
                                                    on:input=move |ev| edit_text.set(event_target_value(&ev))
                                                    on:blur={
                                                        let f = save_edit_blur.clone();
                                                        let id = id_text.clone();
                                                        move |_| f(id.clone())
                                                    }
                                                    on:keydown={
                                                        let f = save_edit_key.clone();
                                                        let id = id_text.clone();
                                                        move |ev: ev::KeyboardEvent| {
                                                            if ev.key() == "Enter" {
                                                                f(id.clone());
                                                            } else if ev.key() == "Escape" {
                                                                // clear first: the blur that follows the
                                                                // unmount would otherwise save the edit
                                                                edit_text.set(String::new());
                                                                editing.set(None);
                                                            }
                                                        }
                                                    }
                                                />
                                            }
                                                .into_any()
                                        } else {
                                            let for_click = current.clone();
                                            view! {
                                                <span
                                                    class="task-text"
                                                    title="Tap to edit"
                                                    on:click={
                                                        let id = id_text.clone();
                                                        move |_| {
                                                            edit_text.set(for_click.clone());
                                                            editing.set(Some(id.clone()));
                                                        }
                                                    }
                                                >
                                                    {current}
                                                </span>
                                            }
                                                .into_any()
                                        }
                                    }}
                                {move || {
                                    let atts = todos
                                        .get()
                                        .iter()
                                        .find(|t| t.id == id_chips)
                                        .map(|t| t.attachments.clone())
                                        .unwrap_or_default();
                                    atts.into_iter()
                                        .map(|a| {
                                            let att_id = a.id.clone();
                                            let legacy = a.data.clone();
                                            let token_sig = sync.token_hex;
                                            let status_sig = sync.status;
                                            let mime = a.mime.clone();
                                            let name = a.name.clone();
                                            let label: String = if a.name.chars().count() > 18 {
                                                a.name.chars().take(18).collect::<String>() + "…"
                                            } else {
                                                a.name.clone()
                                            };
                                            let title = format!("{} — {}", name, mime);
                                            let remove_id = att_id.clone();
                                            let remove_row = id_chips.clone();
                                            let remove_broadcast = att_remove_broadcast.clone();
                                            view! {
                                              <span class="att">
                                                <button
                                                    type="button"
                                                    class="chip"
                                                    title=title
                                                    on:click=move |_| {
                                                        let b64 = if !legacy.is_empty() {
                                                            Some(legacy.clone())
                                                        } else {
                                                            let token = token_sig.get_untracked();
                                                            crate::sync::load_att_blob(&token, &att_id)
                                                                .map(|b| todo::b64_encode(&b))
                                                        };
                                                        match b64 {
                                                            Some(data) => todo::preview_attachment(&data, &mime, &name),
                                                            None => {
                                                                status_sig
                                                                    .set("file not on this device yet — fetching".into());
                                                            }
                                                        }
                                                    }
                                                >
                                                    {label}
                                                </button>
                                                <button
                                                    type="button"
                                                    class="att-del"
                                                    title="Remove this file"
                                                    aria-label="Remove attachment"
                                                    on:click=move |_| {
                                                        let ts = now_ms();
                                                        let mut updated = None;
                                                        todos
                                                            .update(|list| {
                                                                if let Some(t) = list.iter_mut().find(|t| t.id == remove_row) {
                                                                    t.attachments.retain(|x| x.id != remove_id);
                                                                    t.updated_at = ts;
                                                                    updated = Some(t.clone());
                                                                }
                                                            });
                                                        if let Some(u) = updated {
                                                            (*remove_broadcast)(vec![u]);
                                                        }
                                                    }
                                                >
                                                    "×"
                                                </button>
                                              </span>
                                            }
                                        })
                                        .collect_view()
                                }}
                                {move || {
                                    let today = todo::today_iso();
                                    let info = todos
                                        .get()
                                        .iter()
                                        .find(|t| t.id == id_due_badge)
                                        .and_then(|t| {
                                            t.due.clone().map(|d| (d, t.completed))
                                        });
                                    info.map(|(d, done)| {
                                        let (cls, label) = if !done && d < today {
                                            ("due-badge overdue", format!("Overdue · {d}"))
                                        } else if !done && d == today {
                                            ("due-badge today", "Due today".to_string())
                                        } else {
                                            ("due-badge", format!("Due {d}"))
                                        };
                                        view! { <span class=cls>{label}</span> }
                                    })
                                }}
                                {move || {
                                    let steps = todos
                                        .get()
                                        .iter()
                                        .find(|t| t.id == id_steps_badge)
                                        .map(|t| t.subtasks.clone())
                                        .unwrap_or_default();
                                    if steps.is_empty() {
                                        return None;
                                    }
                                    let total = steps.len();
                                    let done = steps.iter().filter(|s| s.done).count();
                                    let cls = if done == total {
                                        "steps-badge complete"
                                    } else {
                                        "steps-badge"
                                    };
                                    Some(view! { <span class=cls>{format!("{done}/{total} steps")}</span> })
                                }}
                                <details class="row-more">
                                    <summary>
                                        {move || {
                                            todos
                                                .get()
                                                .iter()
                                                .find(|t| t.id == id_due_sum)
                                                .and_then(|t| t.due.clone())
                                                .map(|d| format!("Due {d}"))
                                                .unwrap_or_else(|| "Due & steps".to_string())
                                        }}
                                    </summary>
                                    <div class="row-more-body">
                                        <input
                                            type="date"
                                            class="due-input"
                                            aria-label="Due date"
                                            prop:value=move || {
                                                todos
                                                    .get()
                                                    .iter()
                                                    .find(|t| t.id == id_due)
                                                    .and_then(|t| t.due.clone())
                                                    .unwrap_or_default()
                                            }
                                            on:change=move |ev| {
                                                let raw = event_target_value(&ev);
                                                let due = if raw.is_empty() { None } else { Some(raw) };
                                                let ts = now_ms();
                                                let mut updated = None;
                                                todos
                                                    .update(|list| {
                                                        if let Some(t) = list.iter_mut().find(|t| t.id == id_due_set) {
                                                            t.due = due.clone();
                                                            t.updated_at = ts;
                                                            updated = Some(t.clone());
                                                        }
                                                    });
                                                if let Some(u) = updated {
                                                    (*due_broadcast_set)(vec![u]);
                                                }
                                            }
                                        />
                                        <ul class="subtasks">
                                            {move || {
                                                let toggle_id = id_steps_toggle.clone();
                                                let step_b = step_broadcast.clone();
                                                let steps = todos
                                                    .get()
                                                    .iter()
                                                    .find(|t| t.id == id_steps)
                                                    .map(|t| t.subtasks.clone())
                                                    .unwrap_or_default();
                                                steps
                                                    .into_iter()
                                                    .map(|st| {
                                                        let sid = st.id.clone();
                                                        let b = step_b.clone();
                                                        let tid = toggle_id.clone();
                                                        let done = st.done;
                                                        let text = st.text.clone();
                                                        view! {
                                                            <li class="subtask" class:done=done>
                                                                <input
                                                                    type="checkbox"
                                                                    prop:checked=done
                                                                    on:change=move |_| {
                                                                        let ts = now_ms();
                                                                        let mut updated = None;
                                                                        todos
                                                                            .update(|list| {
                                                                                if let Some(t) = list.iter_mut().find(|t| t.id == tid) {
                                                                                    if let Some(x) = t.subtasks.iter_mut().find(|x| x.id == sid) {
                                                                                        x.done = !x.done;
                                                                                    }
                                                                                    t.updated_at = ts;
                                                                                    updated = Some(t.clone());
                                                                                }
                                                                            });
                                                                        if let Some(u) = updated {
                                                                            (*b)(vec![u]);
                                                                        }
                                                                    }
                                                                />
                                                                <span>{text}</span>
                                                            </li>
                                                        }
                                                    })
                                                    .collect_view()
                                            }}
                                            <li class="add-step">
                                                <input
                                                    type="text"
                                                    placeholder="Add a step…"
                                                    on:keydown=move |ev: ev::KeyboardEvent| {
                                                        if ev.key() != "Enter" {
                                                            return;
                                                        }
                                                        let Some(el) = ev
                                                            .target()
                                                            .and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok())
                                                        else {
                                                            return;
                                                        };
                                                        let text = el.value().trim().to_string();
                                                        if text.is_empty() {
                                                            return;
                                                        }
                                                        let ts = now_ms();
                                                        let mut updated = None;
                                                        todos
                                                            .update(|list| {
                                                                if let Some(t) = list.iter_mut().find(|t| t.id == id_steps_add) {
                                                                    t.subtasks
                                                                        .push(todo::Subtask {
                                                                            id: todo::new_id(),
                                                                            text: text.clone(),
                                                                            done: false,
                                                                        });
                                                                    t.updated_at = ts;
                                                                    updated = Some(t.clone());
                                                                }
                                                            });
                                                        if let Some(u) = updated {
                                                            (*step_add_broadcast)(vec![u]);
                                                        }
                                                        el.set_value("");
                                                    }
                                                />
                                            </li>
                                        </ul>
                                    </div>
                                </details>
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
                                            let next_gen = undo_gen.get_untracked().wrapping_add(1);
                                            undo_gen.set(next_gen);
                                            notice.set(None);
                                            pending_undo.set(Some(PendingUndo {
                                                gen: next_gen,
                                                ids: tombstones.iter().map(|t| t.id.clone()).collect(),
                                                label: "Task deleted".to_string(),
                                            }));
                                            schedule_undo_expiry(pending_undo, next_gen);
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
                            let next_gen = undo_gen.get_untracked().wrapping_add(1);
                            undo_gen.set(next_gen);
                            notice.set(None);
                            pending_undo.set(Some(PendingUndo {
                                gen: next_gen,
                                ids: cleared.iter().map(|t| t.id.clone()).collect(),
                                label: if n == 1 {
                                    "1 task cleared".to_string()
                                } else {
                                    format!("{n} tasks cleared")
                                },
                            }));
                            schedule_undo_expiry(pending_undo, next_gen);
                            (*broadcast_clear)(cleared);
                        }
                    }
                >
                    "Clear completed"
                </button>
            </footer>

            {move || {
                let Some(p) = pending_undo.get() else { return None };
                let broadcast = broadcast_undo.clone();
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

            {move || {
                let Some(msg) = notice.get() else { return None };
                Some(view! {
                    <div class="toast" role="status" aria-live="polite">
                        <span class="toast-text">{msg}</span>
                        <button
                            type="button"
                            class="toast-close"
                            aria-label="Dismiss"
                            on:click=move |_| notice.set(None)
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
                        show_notice("File too large — 96 KB max".into());
                        input.set_value("");
                        return;
                    }
                    let promise = file.array_buffer();
                    let broadcast = broadcast_add.clone();
                    let upload_now = upload_attachment.clone();
                    let todos_sig = todos;
                    spawn_local(async move {
                        let Ok(buf) = wasm_bindgen_futures::JsFuture::from(promise).await else {
                            show_notice("Could not read file".into());
                            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                                if let Some(el) = doc.get_element_by_id("file-input") {
                                    if let Ok(i2) = el.dyn_into::<web_sys::HtmlInputElement>() {
                                        i2.set_value("");
                                    }
                                }
                            }
                            return;
                        };
                        let bytes = js_sys::Uint8Array::new(&buf).to_vec();
                        let att_id = crate::sync::att_id(&bytes);
                        if !(*upload_now)(att_id.clone(), bytes) {
                            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                                if let Some(el) = doc.get_element_by_id("file-input") {
                                    if let Ok(i2) = el.dyn_into::<web_sys::HtmlInputElement>() {
                                        i2.set_value("");
                                    }
                                }
                            }
                            return;
                        }
                        let att = todo::Attachment {
                            id: att_id,
                            name,
                            mime,
                            size,
                            data: String::new(),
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
