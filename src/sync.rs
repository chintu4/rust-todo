//! End-to-end encrypted sync over a public MQTT broker.
//!
//! Threat model, stated plainly:
//!   - the broker sees a hashed room name, ciphertext, your IP and timing
//!   - it never sees a todo, the token, or any key material
//!   - a device that learns the token can read the room; rotate to revoke
//!
//! Crypto: HKDF-SHA256 derives a 32-byte room id and a 32-byte AES-256-GCM
//! key from the pairing token, with a fixed domain-separating salt. Every
//! message binds room | epoch | sender | seq as AES-GCM additional data, so a
//! captured frame cannot be replayed into another context, and a per-sender
//! monotonic sequence number rejects replays outright.
//!
//! Transport: MQTT 3.1.1 over WebSocket, implemented here because there is no
//! WASM MQTT client worth the dependency. Publish uses the retain flag, so the
//! broker itself stores the last state — which is what lets a device that was
//! asleep catch up without a backend of ours.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use leptos::prelude::*;
use send_wrapper::SendWrapper;
use sha2::Sha256;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{BinaryType, WebSocket};

use crate::todo::{self, Todo};

const BROKER: &str = "wss://broker.emqx.io:8084/mqtt";
const SALT: &[u8] = b"rust-todo-v2";
const TOPIC_PREFIX: &str = "rust-todo/v1/";
const K_TOKEN: &str = "rust-todo.v2.token";
const K_EPOCH: &str = "rust-todo.v2.epoch";
const K_SEQ: &str = "rust-todo.v2.seq";
const K_NODE: &str = "rust-todo.v2.node";
const K_SEEN: &str = "rust-todo.v2.seen";
const MAX_TODOS: usize = 2000;

thread_local! {
    static KEEPALIVE: RefCell<Vec<Closure<dyn FnMut(web_sys::Event)>>> =
        RefCell::new(Vec::new());
    static TIMERS: RefCell<Vec<Closure<dyn FnMut()>>> = RefCell::new(Vec::new());
}

pub fn now_ms() -> f64 {
    js_sys::Date::now()
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
}

fn ls_get(key: &str) -> Option<String> {
    storage().and_then(|s| s.get_item(key).ok().flatten())
}

fn ls_set(key: &str, value: &str) {
    if let Some(s) = storage() {
        let _ = s.set_item(key, value);
    }
}

fn ls_del(key: &str) {
    if let Some(s) = storage() {
        let _ = s.remove_item(key);
    }
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if let Some(win) = web_sys::window() {
        if let Ok(crypto) = win.crypto() {
            let _ = crypto.get_random_values_with_u8_array(&mut buf);
        }
    }
    buf
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.chunks_exact(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

fn new_token_hex() -> String {
    hex_encode(&random_bytes(32))
}

fn token_is_valid(token: &str) -> bool {
    token.len() == 64 && hex_decode(token).is_some()
}

/// HKDF: one 32-byte room id, one 32-byte AES key.
fn derive(token_hex: &str) -> Option<([u8; 32], String)> {
    let ikm = hex_decode(token_hex)?;
    let hk = Hkdf::<Sha256>::new(Some(SALT), &ikm);
    let mut room = [0u8; 32];
    hk.expand(b"room-v2", &mut room).ok()?;
    let mut key = [0u8; 32];
    hk.expand(b"enc-v2", &mut key).ok()?;
    Some((key, hex_encode(&room)))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Wire {
    /// sender id, 8 hex chars
    s: String,
    /// per-sender monotonic sequence
    q: u64,
    /// epoch
    e: u64,
    /// 12-byte iv, hex
    n: String,
    /// ciphertext, hex
    c: String,
}

struct Inner {
    todos: RwSignal<Vec<Todo>>,
    token_hex: RwSignal<String>,
    status: RwSignal<String>,
    epoch: RwSignal<u64>,
    seq: Cell<u64>,
    sender: String,
    ws: RefCell<Option<WebSocket>>,
    last_seen: RefCell<HashMap<String, u64>>,
    retry: Cell<u32>,
}

impl Inner {
    fn room_and_key(&self) -> Option<([u8; 32], String)> {
        derive(&self.token_hex.get_untracked())
    }

    fn topic(&self) -> Option<String> {
        self.room_and_key()
            .map(|(_, room)| format!("{TOPIC_PREFIX}{room}"))
    }

    fn next_seq(&self) -> u64 {
        let next = self.seq.get() + 1;
        self.seq.set(next);
        ls_set(K_SEQ, &next.to_string());
        next
    }

    fn persist_seen(&self) {
        if let Ok(json) = serde_json::to_string(&*self.last_seen.borrow()) {
            ls_set(K_SEEN, &json);
        }
    }
}

fn keepalive(cb: impl FnMut(web_sys::Event) + 'static) {
    let closure = Closure::<dyn FnMut(web_sys::Event)>::new(cb);
    KEEPALIVE.with(|k| k.borrow_mut().push(closure));
}

fn after(ms: i32, cb: impl FnMut() + 'static) {
    let closure = Closure::<dyn FnMut()>::new(cb);
    if let Some(win) = web_sys::window() {
        let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
            closure.as_ref().unchecked_ref(),
            ms,
        );
    }
    TIMERS.with(|t| {
        let mut t = t.borrow_mut();
        t.push(closure);
        if t.len() > 32 {
            t.remove(0);
        }
    });
}

// ---------------------------------------------------------------- MQTT 3.1.1

fn encode_len(mut len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out
}

fn read_len(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let mut multiplier = 1usize;
    let mut value = 0usize;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        value += ((byte & 0x7f) as usize) * multiplier;
        if byte & 0x80 == 0 {
            break;
        }
        multiplier *= 128;
        if multiplier > 128 * 128 * 128 {
            return None;
        }
    }
    Some(value)
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn mqtt_connect(client_id: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    push_str(&mut payload, client_id);

    let mut body = Vec::new();
    push_str(&mut body, "MQTT");
    body.push(0x04); // protocol level 3.1.1
    body.push(0x02); // clean session
    body.extend_from_slice(&60u16.to_be_bytes()); // keepalive
    body.extend_from_slice(&payload);

    let mut pkt = vec![0x10];
    pkt.extend_from_slice(&encode_len(body.len()));
    pkt.extend_from_slice(&body);
    pkt
}

fn mqtt_subscribe(topic: &str, packet_id: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&packet_id.to_be_bytes());
    push_str(&mut body, topic);
    body.push(0x00); // qos 0

    let mut pkt = vec![0x82];
    pkt.extend_from_slice(&encode_len(body.len()));
    pkt.extend_from_slice(&body);
    pkt
}

fn mqtt_publish(topic: &str, payload: &[u8], retain: bool) -> Vec<u8> {
    let mut body = Vec::new();
    push_str(&mut body, topic);
    body.extend_from_slice(payload);

    let mut pkt = vec![if retain { 0x31 } else { 0x30 }];
    pkt.extend_from_slice(&encode_len(body.len()));
    pkt.extend_from_slice(&body);
    pkt
}

fn mqtt_ping() -> Vec<u8> {
    vec![0xc0, 0x00]
}

/// Returns (topic, payload) for an incoming PUBLISH, else None.
fn parse_publish(bytes: &[u8]) -> Option<(String, Vec<u8>)> {
    let header = *bytes.first()?;
    if header & 0xf0 != 0x30 {
        return None;
    }
    let qos = (header >> 1) & 0x03;
    let mut pos = 1usize;
    let remaining = read_len(bytes, &mut pos)?;
    let body = bytes.get(pos..pos + remaining)?;

    let mut p = 0usize;
    let topic_len = u16::from_be_bytes([*body.first()?, *body.get(1)?]) as usize;
    p += 2;
    let topic = String::from_utf8(body.get(p..p + topic_len)?.to_vec()).ok()?;
    p += topic_len;
    if qos > 0 {
        p += 2; // packet id
    }
    let payload = body.get(p..)?.to_vec();
    Some((topic, payload))
}

// ------------------------------------------------------------------ plumbing

fn send(inner: &Rc<Inner>, bytes: &[u8]) -> bool {
    let ws_ref = inner.ws.borrow();
    let Some(ws) = ws_ref.as_ref() else {
        return false;
    };
    if ws.ready_state() != WebSocket::OPEN {
        return false;
    }
    let arr = js_sys::Uint8Array::from(bytes);
    ws.send_with_array_buffer(&arr.buffer()).is_ok()
}

fn publish_state(inner: &Rc<Inner>) {
    let Some((key, room)) = inner.room_and_key() else {
        return;
    };
    let Some(topic) = inner.topic() else {
        return;
    };

    let items = inner.todos.get_untracked();
    let Ok(plain) = serde_json::to_vec(&items) else {
        return;
    };

    let iv = random_bytes(12);
    let seq = inner.next_seq();
    let epoch = inner.epoch.get_untracked();
    let aad = format!("{room}|{epoch}|{}|{seq}", inner.sender);

    let Ok(cipher) = Aes256Gcm::new_from_slice(&key) else {
        return;
    };
    let Ok(ct) = cipher.encrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: &plain,
            aad: aad.as_bytes(),
        },
    ) else {
        inner.status.set("encrypt failed".into());
        return;
    };

    let wire = Wire {
        s: inner.sender.clone(),
        q: seq,
        e: epoch,
        n: hex_encode(&iv),
        c: hex_encode(&ct),
    };
    let Ok(json) = serde_json::to_vec(&wire) else {
        return;
    };

    if send(inner, &mqtt_publish(&topic, &json, true)) {
        inner.status.set("synced".into());
    } else {
        inner.status.set("offline — queued locally".into());
    }
}

fn handle_publish(inner: &Rc<Inner>, payload: &[u8]) {
    let Ok(wire) = serde_json::from_slice::<Wire>(payload) else {
        return;
    };
    if wire.s == inner.sender {
        return; // our own retained echo
    }

    // Replay protection: strictly increasing per sender.
    {
        let mut seen = inner.last_seen.borrow_mut();
        let last = seen.get(&wire.s).copied().unwrap_or(0);
        if wire.q <= last {
            return;
        }
        seen.insert(wire.s.clone(), wire.q);
    }
    inner.persist_seen();

    let Some((key, room)) = inner.room_and_key() else {
        return;
    };
    let (Some(iv), Some(ct)) = (hex_decode(&wire.n), hex_decode(&wire.c)) else {
        return;
    };
    if iv.len() != 12 {
        return;
    }

    let aad = format!("{room}|{}|{}|{}", wire.e, wire.s, wire.q);
    let Ok(cipher) = Aes256Gcm::new_from_slice(&key) else {
        return;
    };
    let Ok(plain) = cipher.decrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: &ct,
            aad: aad.as_bytes(),
        },
    ) else {
        return; // wrong key or tampered frame: drop it
    };

    let Ok(incoming) = serde_json::from_slice::<Vec<Todo>>(&plain) else {
        return;
    };

    inner.todos.update(|list| {
        for item in incoming {
            match list.iter_mut().find(|t| t.id == item.id) {
                Some(existing) => {
                    if item.updated_at > existing.updated_at {
                        *existing = item;
                    }
                }
                None => list.push(item),
            }
        }
        if list.len() > MAX_TODOS {
            list.sort_by(|a, b| b.updated_at.partial_cmp(&a.updated_at).unwrap_or(std::cmp::Ordering::Equal));
            list.truncate(MAX_TODOS);
        }
        todo::save(list);
    });
    inner.status.set("synced".into());
}

fn schedule_reconnect(inner: Rc<Inner>) {
    let attempt = inner.retry.get().saturating_add(1);
    inner.retry.set(attempt);
    let delay = std::cmp::min(30_000i32, 500 * (1 << attempt.min(6)));
    inner.status.set(format!("reconnecting in {}s", delay / 1000));
    after(delay, move || connect(inner.clone()));
}

fn connect(inner: Rc<Inner>) {
    let Some(topic) = inner.topic() else {
        inner.status.set("no token".into());
        return;
    };

    // Drop any previous socket first.
    if let Some(old) = inner.ws.borrow_mut().take() {
        old.set_onopen(None);
        old.set_onmessage(None);
        old.set_onclose(None);
        old.set_onerror(None);
        let _ = old.close();
    }

    let ws = match WebSocket::new_with_str(BROKER, "mqtt") {
        Ok(ws) => ws,
        Err(_) => {
            inner.status.set("cannot open socket".into());
            return;
        }
    };
    ws.set_binary_type(BinaryType::Arraybuffer);

    let client_id = format!("rt-{}", inner.sender);

    {
        let inner_open = inner.clone();
        keepalive(move |_| {
            if send(&inner_open, &mqtt_connect(&client_id)) {
                let _ = send(&inner_open, &mqtt_subscribe(&topic, 1));
                inner_open.retry.set(0);
                inner_open.status.set("connected".into());
            }
        });
        let cb = KEEPALIVE.with(|k| {
            let v = k.borrow();
            v.last().map(|c| c.as_ref().unchecked_ref::<js_sys::Function>().clone())
        });
        if let Some(f) = cb {
            ws.set_onopen(Some(&f));
        }
    }

    {
        let inner_msg = inner.clone();
        keepalive(move |ev: web_sys::Event| {
            let Ok(msg) = ev.dyn_into::<web_sys::MessageEvent>() else {
                return;
            };
            let data = msg.data();
            let Some(buf) = data.dyn_ref::<js_sys::ArrayBuffer>() else {
                return;
            };
            let bytes = js_sys::Uint8Array::new(buf).to_vec();
            if let Some((_, payload)) = parse_publish(&bytes) {
                handle_publish(&inner_msg, &payload);
            }
        });
        let cb = KEEPALIVE.with(|k| {
            let v = k.borrow();
            v.last().map(|c| c.as_ref().unchecked_ref::<js_sys::Function>().clone())
        });
        if let Some(f) = cb {
            ws.set_onmessage(Some(&f));
        }
    }

    {
        let inner_close = inner.clone();
        keepalive(move |_| {
            inner_close.status.set("disconnected".into());
            schedule_reconnect(inner_close.clone());
        });
        let cb = KEEPALIVE.with(|k| {
            let v = k.borrow();
            v.last().map(|c| c.as_ref().unchecked_ref::<js_sys::Function>().clone())
        });
        if let Some(f) = cb {
            ws.set_onclose(Some(&f));
        }
    }

    *inner.ws.borrow_mut() = Some(ws);
    inner.status.set("connecting".into());
}

/// Keepalive ping so the broker does not drop an idle socket.
fn start_ping(inner: Rc<Inner>) {
    let closure = Closure::<dyn FnMut()>::new(move || {
        let _ = send(&inner, &mqtt_ping());
    });
    if let Some(win) = web_sys::window() {
        let _ = win.set_interval_with_callback_and_timeout_and_arguments_0(
            closure.as_ref().unchecked_ref(),
            45_000,
        );
    }
    TIMERS.with(|t| t.borrow_mut().push(closure));
}

pub struct SyncHandle {
    pub token_hex: RwSignal<String>,
    pub status: RwSignal<String>,
    pub epoch: RwSignal<u64>,
    pub broadcast_upsert: SendWrapper<Rc<dyn Fn(Vec<Todo>)>>,
    pub pair_with_token: SendWrapper<Rc<dyn Fn(String)>>,
    pub unpair_and_reset: SendWrapper<Rc<dyn Fn()>>,
}

pub fn use_hardened_sync(todos: RwSignal<Vec<Todo>>) -> SyncHandle {
    let token = ls_get(K_TOKEN).filter(|t| token_is_valid(t)).unwrap_or_else(|| {
        let fresh = new_token_hex();
        ls_set(K_TOKEN, &fresh);
        fresh
    });
    let epoch = ls_get(K_EPOCH)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1);
    let seq = ls_get(K_SEQ)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let sender = ls_get(K_NODE).unwrap_or_else(|| {
        let id = hex_encode(&random_bytes(4));
        ls_set(K_NODE, &id);
        id
    });
    let last_seen: HashMap<String, u64> = ls_get(K_SEEN)
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();

    let token_hex = RwSignal::new(token);
    let status = RwSignal::new("idle".to_string());
    let epoch_sig = RwSignal::new(epoch);

    let inner = Rc::new(Inner {
        todos,
        token_hex,
        status,
        epoch: epoch_sig,
        seq: Cell::new(seq),
        sender,
        ws: RefCell::new(None),
        last_seen: RefCell::new(last_seen),
        retry: Cell::new(0),
    });

    // Connect on first paint.
    {
        let inner = inner.clone();
        after(0, move || connect(inner.clone()));
    }
    start_ping(inner.clone());

    // Resume when the tab comes back: mobile browsers suspend sockets.
    {
        let inner = inner.clone();
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            let doc_for_cb = doc.clone();
            keepalive(move |_| {
                let hidden = doc_for_cb.hidden();
                if !hidden {
                    connect(inner.clone());
                }
            });
            let cb = KEEPALIVE.with(|k| {
                let v = k.borrow();
                v.last().map(|c| c.as_ref().unchecked_ref::<js_sys::Function>().clone())
            });
            if let Some(f) = cb {
                doc.add_event_listener_with_callback("visibilitychange", &f).ok();
            }
        }
    }

    let broadcast = {
        let inner = inner.clone();
        Rc::new(move |_changed: Vec<Todo>| publish_state(&inner)) as Rc<dyn Fn(Vec<Todo>)>
    };

    let pair = {
        let inner = inner.clone();
        Rc::new(move |token: String| {
            let token = token.trim().to_string();
            if !token_is_valid(&token) {
                inner.status.set("token must be 64 hex chars".into());
                return;
            }
            ls_set(K_TOKEN, &token);
            inner.token_hex.set(token);
            inner.last_seen.borrow_mut().clear();
            inner.persist_seen();
            inner.status.set("paired".into());
            connect(inner.clone());
        }) as Rc<dyn Fn(String)>
    };

    let unpair = {
        let inner = inner.clone();
        Rc::new(move || {
            let fresh = new_token_hex();
            ls_set(K_TOKEN, &fresh);
            ls_del(K_SEEN);
            ls_set(K_SEQ, "0");
            inner.token_hex.set(fresh);
            inner.seq.set(0);
            inner.last_seen.borrow_mut().clear();
            inner.retry.set(0);
            inner.status.set("reset — new token".into());
            connect(inner.clone());
        }) as Rc<dyn Fn()>
    };

    SyncHandle {
        token_hex: inner.token_hex,
        status: inner.status,
        epoch: inner.epoch,
        broadcast_upsert: SendWrapper::new(broadcast),
        pair_with_token: SendWrapper::new(pair),
        unpair_and_reset: SendWrapper::new(unpair),
    }
}
