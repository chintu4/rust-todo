//! End-to-end encrypted sync over a public MQTT broker with encrypted
//! local persistence, broker failover, and generation-guarded auto-reconnect.
//!
//! Threat model:
//!   - Public brokers see a 256-bit HKDF-derived room topic, ciphertext, IP,
//!     and packet timing/length. They never see todos, attachments, or tokens.
//!   - Messages use non-retained MQTT PUBLISH (QoS 0) so no ciphertext rests
//!     on public broker storage; peers converge via encrypted SyncReq/State.
//!   - Local storage is encrypted at rest with an HKDF-derived storage key.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use leptos::prelude::*;
use send_wrapper::SendWrapper;
use sha2::{Digest, Sha256};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{BinaryType, WebSocket};

use crate::todo::{self, Todo};

// ------------------------------------------------------------- diagnostics

/// Anything that fails silently should leave a line in the console, so a
/// blank page or a dead button always has an explanation somewhere.
pub fn log_info(msg: &str) {
    web_sys::console::log_1(&format!("[rust-todo] {msg}").into());
}

pub fn log_err(msg: &str) {
    web_sys::console::error_1(&format!("[rust-todo] {msg}").into());
}

const BROKERS: &[&str] = &[
    "wss://broker.emqx.io:8084/mqtt",
    "wss://broker.hivemq.com:8884/mqtt",
];
const SALT: &[u8] = b"rust-todo-v2";
const TOPIC_PREFIX: &str = "rust-todo/v2/";
/// Bump when the envelope or payload shape changes incompatibly. A device
/// speaking a different version is told so, instead of failing to decrypt
/// and looking like "sync is broken".
const WIRE_VERSION: u8 = 3;
const K_TOKEN: &str = "rust-todo.v2.token";
const K_EPOCH: &str = "rust-todo.v2.epoch";
const K_SEQ: &str = "rust-todo.v2.seq";
const K_NODE: &str = "rust-todo.v2.node";
const K_SEEN: &str = "rust-todo.v2.seen";
const K_ENC_TODOS: &str = "rust-todo.v2.todos.enc";
const K_PENDING_ATTS: &str = "rust-todo.v2.pending_atts";
const K_KNOWN_PEERS: &str = "rust-todo.v2.known_peers";
/// A device counts as active if heard from within this window. Two missed
/// 15s heartbeats before it disappears from the count.
const PEER_WINDOW_MS: f64 = 45_000.0;
const ATT_PREFIX: &str = "rust-todo.v2.att.";
const MAX_TODOS: usize = 2000;
const TOMBSTONE_TTL_MS: f64 = 7.0 * 24.0 * 60.0 * 60.0 * 1000.0;

pub fn now_ms() -> f64 {
    js_sys::Date::now()
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window().and_then(|w| w.local_storage().ok().flatten())
}

fn ls_get(key: &str) -> Option<String> {
    storage().and_then(|s| s.get_item(key).ok().flatten())
}

fn ls_set(key: &str, value: &str) -> bool {
    let Some(s) = storage() else {
        return false;
    };
    match s.set_item(key, value) {
        Ok(()) => true,
        Err(_) => {
            log_err(&format!("localStorage write failed for {key} (quota exceeded?)"));
            false
        }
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

/// Normalize pasted input: supports raw 64-hex strings, whitespace-wrapped strings,
/// or URL fragments containing `#pair=<token>`.
pub fn normalize_token_input(raw: &str) -> String {
    let trimmed = raw.trim();
    let candidate = if let Some((_, after)) = trimmed.rsplit_once("#pair=") {
        after
    } else if let Some((_, after)) = trimmed.rsplit_once("pair=") {
        after
    } else {
        trimmed
    };
    candidate
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
}

pub fn token_is_valid(token: &str) -> bool {
    token.len() == 64 && hex_decode(token).is_some()
}

/// Extract a valid `#pair=<64-hex>` token from `window.location.hash` at boot
/// and scrub the URL via `history.replaceState` so the secret does not linger
/// in browser history or leave a trailing `#`.
fn consume_url_pair_token() -> Option<String> {
    let win = web_sys::window()?;
    let loc = win.location();
    let hash = loc.hash().ok()?;
    if !hash.contains("pair=") {
        return None;
    }
    let tok = normalize_token_input(&hash);
    if !token_is_valid(&tok) {
        return None;
    }
    if let Ok(history) = win.history() {
        let pathname = loc.pathname().unwrap_or_else(|_| "/".to_string());
        let search = loc.search().unwrap_or_default();
        let clean_url = format!("{pathname}{search}");
        let _ = history.replace_state_with_url(&JsValue::NULL, "", Some(&clean_url));
    } else {
        let _ = loc.set_hash("");
    }
    Some(tok)
}

struct DerivedKeys {
    room_hex: String,
    net_key: [u8; 32],
    storage_key: [u8; 32],
}

/// HKDF-SHA256: separate 256-bit keys for room id, wire encryption, and local storage.
fn derive(token_hex: &str) -> Option<DerivedKeys> {
    let ikm = hex_decode(token_hex)?;
    let hk = Hkdf::<Sha256>::new(Some(SALT), &ikm);
    let mut room = [0u8; 32];
    hk.expand(b"room-v2", &mut room).ok()?;
    let mut net_key = [0u8; 32];
    hk.expand(b"enc-v2", &mut net_key).ok()?;
    let mut storage_key = [0u8; 32];
    hk.expand(b"local-storage-v2", &mut storage_key).ok()?;
    Some(DerivedKeys {
        room_hex: hex_encode(&room),
        net_key,
        storage_key,
    })
}

/// Remove encrypted attachment blobs in localStorage that are no longer
/// referenced by any todo (tombstones stay referenced until pruned so Undo works).
pub fn gc_orphaned_attachments(todos: &[Todo]) -> usize {
    let Some(s) = storage() else {
        return 0;
    };
    let live: HashSet<&str> = todos
        .iter()
        .flat_map(|t| t.attachments.iter().map(|a| a.id.as_str()))
        .filter(|id| !id.is_empty())
        .collect();
    let len = s.length().unwrap_or(0);
    let mut stale = Vec::new();
    for i in 0..len {
        if let Ok(Some(key)) = s.key(i) {
            if let Some(id) = key.strip_prefix(ATT_PREFIX) {
                if !live.contains(id) {
                    stale.push(key);
                }
            }
        }
    }
    let count = stale.len();
    for key in stale {
        let _ = s.remove_item(&key);
    }
    if count > 0 {
        log_info(&format!("gc removed {count} orphaned attachment blob(s)"));
    }
    count
}

fn save_encrypted_todos(token_hex: &str, todos: &[Todo]) -> bool {
    let Some(keys) = derive(token_hex) else {
        return false;
    };
    let Ok(plain) = serde_json::to_vec(todos) else {
        return false;
    };
    let iv = random_bytes(12);
    let Ok(cipher) = Aes256Gcm::new_from_slice(&keys.storage_key) else {
        return false;
    };
    let Ok(ct) = cipher.encrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: &plain,
            aad: b"rust-todo.local.v2",
        },
    ) else {
        return false;
    };
    let mut blob = iv;
    blob.extend_from_slice(&ct);
    let encoded = hex_encode(&blob);
    if ls_set(K_ENC_TODOS, &encoded) {
        return true;
    }
    // Quota recovery: purge orphaned attachment blobs and retry once.
    if gc_orphaned_attachments(todos) > 0 && ls_set(K_ENC_TODOS, &encoded) {
        return true;
    }
    false
}

fn load_encrypted_todos(token_hex: &str) -> Vec<Todo> {
    if let Some(raw_hex) = ls_get(K_ENC_TODOS) {
        if let (Some(keys), Some(blob)) = (derive(token_hex), hex_decode(&raw_hex)) {
            if blob.len() > 12 {
                if let Ok(cipher) = Aes256Gcm::new_from_slice(&keys.storage_key) {
                    if let Ok(plain) = cipher.decrypt(
                        Nonce::from_slice(&blob[..12]),
                        Payload {
                            msg: &blob[12..],
                            aad: b"rust-todo.local.v2",
                        },
                    ) {
                        if let Ok(list) = serde_json::from_slice::<Vec<Todo>>(&plain) {
                            return list;
                        }
                    }
                }
            }
        }
    }
    let legacy = todo::load_legacy();
    if !legacy.is_empty() {
        save_encrypted_todos(token_hex, &legacy);
        todo::clear_legacy();
    }
    legacy
}

#[derive(serde::Serialize, serde::Deserialize)]
enum SyncPayload {
    SyncReq,
    State(Vec<Todo>),
    /// Presence heartbeat: "I am here". Carries nothing else.
    Ping,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Wire {
    /// Envelope version. Missing (0) means a build from before versioning.
    #[serde(default)]
    v: u8,
    /// sender id, 8 hex chars
    s: String,
    /// per-sender monotonic sequence
    q: u64,
    /// epoch
    e: u64,
    /// 12-byte iv, base64
    n: String,
    /// ciphertext, base64
    c: String,
}

struct SocketClosures {
    _onopen: Closure<dyn FnMut()>,
    _onmessage: Closure<dyn FnMut(web_sys::MessageEvent)>,
    _onclose: Closure<dyn FnMut()>,
    _onerror: Closure<dyn FnMut()>,
}

struct Inner {
    todos: RwSignal<Vec<Todo>>,
    token_hex: RwSignal<String>,
    status: RwSignal<String>,
    pair_feedback: RwSignal<String>,
    storage_error: RwSignal<Option<String>>,
    peer_seen: RwSignal<bool>,
    epoch: RwSignal<u64>,
    seq: Cell<u64>,
    sender: String,
    ws: RefCell<Option<WebSocket>>,
    closures: RefCell<Option<SocketClosures>>,
    last_seen: RefCell<HashMap<String, u64>>,
    /// sender id -> last heartbeat time
    peers: RefCell<HashMap<String, f64>>,
    /// every sender id ever seen, so "of N devices" survives a reload
    known_peers: RefCell<Vec<String>>,
    active_devices: RwSignal<usize>,
    known_devices: RwSignal<usize>,
    pending_atts: RefCell<HashSet<String>>,
    requested_atts: RefCell<HashSet<String>>,
    sub_pkt_id: Cell<u16>,
    retry: Cell<u32>,
    broker_idx: Cell<usize>,
    generation: Cell<u64>,
    reconnect_pending: Cell<bool>,
    dirty: Cell<bool>,
    _vis_cb: RefCell<Option<Closure<dyn FnMut(web_sys::Event)>>>,
    _online_cb: RefCell<Option<Closure<dyn FnMut(web_sys::Event)>>>,
    _ping_cb: RefCell<Option<Closure<dyn FnMut()>>>,
}

impl Inner {
    fn keys(&self) -> Option<DerivedKeys> {
        derive(&self.token_hex.get_untracked())
    }

    fn topic(&self) -> Option<String> {
        self.keys().map(|k| format!("{TOPIC_PREFIX}{}", k.room_hex))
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

    fn persist_pending_atts(&self) {
        let items: Vec<String> = self.pending_atts.borrow().iter().cloned().collect();
        if let Ok(json) = serde_json::to_string(&items) {
            ls_set(K_PENDING_ATTS, &json);
        }
    }

    fn persist_todos(&self, list: &[Todo]) -> bool {
        let ok = save_encrypted_todos(&self.token_hex.get_untracked(), list);
        if !ok {
            self.storage_error.set(Some(
                "Storage full — delete old tasks or files to free space".into(),
            ));
        }
        ok
    }

    fn store_att_blob(&self, id: &str, bytes: &[u8]) -> bool {
        let token = self.token_hex.get_untracked();
        if save_att_blob(&token, id, bytes) {
            return true;
        }
        let todos_snap = self.todos.get_untracked();
        if gc_orphaned_attachments(&todos_snap) > 0 && save_att_blob(&token, id, bytes) {
            return true;
        }
        self.storage_error.set(Some(
            "Storage full — remove old files to attach more".into(),
        ));
        false
    }
}

fn schedule_after(ms: i32, cb: impl FnOnce() + 'static) {
    let closure = Closure::once_into_js(cb);
    if let Some(win) = web_sys::window() {
        let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
            closure.as_ref().unchecked_ref(),
            ms,
        );
    }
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
    body.extend_from_slice(&30u16.to_be_bytes()); // 30s keepalive (pinged every 15s)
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

fn mqtt_publish(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    push_str(&mut body, topic);
    body.extend_from_slice(payload);

    // Non-retained QoS 0 (0x30): public broker never stores ciphertext at rest.
    let mut pkt = vec![0x30];
    pkt.extend_from_slice(&encode_len(body.len()));
    pkt.extend_from_slice(&body);
    pkt
}

fn mqtt_ping() -> Vec<u8> {
    vec![0xc0, 0x00]
}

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
        p += 2;
    }
    let payload = body.get(p..)?.to_vec();
    Some((topic, payload))
}

// ------------------------------------------------------------------ plumbing

fn send_raw(inner: &Rc<Inner>, bytes: &[u8]) -> bool {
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

fn send_encrypted(inner: &Rc<Inner>, msg: &SyncPayload) -> bool {
    let Some(keys) = inner.keys() else {
        return false;
    };
    let topic = format!("{TOPIC_PREFIX}{}", keys.room_hex);
    let Ok(plain) = serde_json::to_vec(msg) else {
        return false;
    };

    let iv = random_bytes(12);
    let seq = inner.next_seq();
    let epoch = inner.epoch.get_untracked();
    let aad = format!("{}|{epoch}|{}|{seq}", keys.room_hex, inner.sender);

    let Ok(cipher) = Aes256Gcm::new_from_slice(&keys.net_key) else {
        return false;
    };
    let Ok(ct) = cipher.encrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: &plain,
            aad: aad.as_bytes(),
        },
    ) else {
        log_err("encrypt failed: AES-GCM rejected the payload");
        inner.status.set("encrypt failed".into());
        return false;
    };

    let wire = Wire {
        v: WIRE_VERSION,
        s: inner.sender.clone(),
        q: seq,
        e: epoch,
        // base64, not hex: hex doubles the ciphertext, and with a 96 KB
        // attachment inside the state that is the difference between a
        // 170 KB frame and a 340 KB one.
        n: crate::todo::b64_encode(&iv),
        c: crate::todo::b64_encode(&ct),
    };
    let Ok(json) = serde_json::to_vec(&wire) else {
        return false;
    };

    let pkt = match msg {
        SyncPayload::State(_) => {
            let kb = json.len().div_ceil(1024);
            if kb >= 2 {
                inner.status.set(format!("sending {kb} KB…"));
            }
            // Retained QoS 0 (0x31) lets sleeping peers catch up immediately on reconnect.
            mqtt_publish_retained(&topic, &json)
        }
        // Presence and handshake are fire-and-forget: nothing to retain, and
        // retaining a Ping would leave a stale "I am here" on the broker.
        SyncPayload::SyncReq | SyncPayload::Ping => mqtt_publish(&topic, &json),
    };
    send_raw(inner, &pkt)
}

fn publish_state(inner: &Rc<Inner>) {
    let items = inner.todos.get_untracked();
    inner.persist_todos(&items);
    if send_encrypted(inner, &SyncPayload::State(items)) {
        inner.dirty.set(false);
        if inner.peer_seen.get_untracked() {
            inner.status.set("synced with peer (E2EE)".into());
        } else {
            inner.status.set("connected — waiting for peer".into());
        }
    } else {
        inner.dirty.set(true);
        inner.status.set("offline — saved encrypted locally".into());
    }
}

/// Retries SyncReq at +2.5s and +6s after SUBACK until a peer replies, so two
/// devices pairing a few seconds apart always discover each other.
fn schedule_sync_handshake(inner: Rc<Inner>, gen: u64) {
    let _ = send_encrypted(&inner, &SyncPayload::SyncReq);
    let items = inner.todos.get_untracked();
    if inner.dirty.get() || !items.is_empty() {
        if send_encrypted(&inner, &SyncPayload::State(items)) {
            inner.dirty.set(false);
        }
    }

    for delay_ms in [2_500i32, 6_000i32] {
        let inner_retry = inner.clone();
        schedule_after(delay_ms, move || {
            if inner_retry.generation.get() != gen || inner_retry.peer_seen.get_untracked() {
                return;
            }
            let _ = send_encrypted(&inner_retry, &SyncPayload::SyncReq);
            let snap = inner_retry.todos.get_untracked();
            if !snap.is_empty() {
                if send_encrypted(&inner_retry, &SyncPayload::State(snap)) {
                    inner_retry.dirty.set(false);
                }
            }
        });
    }
}

fn handle_publish(inner: &Rc<Inner>, payload: &[u8]) {
    let Ok(wire) = serde_json::from_slice::<Wire>(payload) else {
        return;
    };
    if wire.v != WIRE_VERSION {
        log_err(&format!(
            "ignoring frame: wire version {} but this build speaks {}",
            wire.v, WIRE_VERSION
        ));
        inner
            .status
            .set("Other device is on a different version — reload both".into());
        return;
    }
    if wire.s == inner.sender {
        return;
    }

    let Some(keys) = inner.keys() else {
        return;
    };
    let (Some(iv), Some(ct)) = (
        crate::todo::b64_decode(&wire.n),
        crate::todo::b64_decode(&wire.c),
    ) else {
        return;
    };
    if iv.len() != 12 {
        return;
    }

    let aad = format!("{}|{}|{}|{}", keys.room_hex, wire.e, wire.s, wire.q);
    let Ok(cipher) = Aes256Gcm::new_from_slice(&keys.net_key) else {
        log_err("decrypt failed: room key has the wrong length");
        return;
    };
    let Ok(plain) = cipher.decrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: &ct,
            aad: aad.as_bytes(),
        },
    ) else {
        log_err(&format!(
            "decrypt failed for sender {} seq {} — wrong token, or a tampered frame",
            wire.s, wire.q
        ));
        return;
    };

    // Replay check only after AEAD authentication succeeds so unauthenticated
    // noise packets on a public topic cannot poison sequence counters.
    {
        let mut seen = inner.last_seen.borrow_mut();
        let last = seen.get(&wire.s).copied().unwrap_or(0);
        if wire.q <= last {
            return;
        }
        seen.insert(wire.s.clone(), wire.q);
    }
    inner.persist_seen();

    let Ok(sync_msg) = serde_json::from_slice::<SyncPayload>(&plain) else {
        return;
    };

    let first_contact = !inner.peer_seen.get_untracked();
    inner.peer_seen.set(true);
    inner
        .pair_feedback
        .set(format!("Paired · peer {} active", wire.s));

    match sync_msg {
        SyncPayload::Ping => {
            mark_peer(inner, &wire.s);
            return;
        }
        SyncPayload::SyncReq => {
            let items = inner.todos.get_untracked();
            if send_encrypted(inner, &SyncPayload::State(items)) {
                inner.dirty.set(false);
            }
            inner.status.set("synced with peer (E2EE)".into());
        }
        SyncPayload::State(incoming) => {
            let cutoff = now_ms() - TOMBSTONE_TTL_MS;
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
                let before = list.len();
                list.retain(|t| !(t.deleted && t.updated_at < cutoff));
                if list.len() < before {
                    gc_orphaned_attachments(list);
                }
                if list.len() > MAX_TODOS {
                    list.sort_by(|a, b| {
                        b.updated_at
                            .partial_cmp(&a.updated_at)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    });
                    list.truncate(MAX_TODOS);
                }
                inner.persist_todos(list);
            });
            if first_contact || inner.dirty.get() {
                let items = inner.todos.get_untracked();
                if !items.is_empty() && send_encrypted(inner, &SyncPayload::State(items)) {
                    inner.dirty.set(false);
                }
            }
            inner.status.set("synced with peer (E2EE)".into());
        }
    }
}

fn schedule_reconnect(inner: Rc<Inner>) {
    if inner.reconnect_pending.replace(true) {
        return;
    }
    let attempt = inner.retry.get().saturating_add(1);
    inner.retry.set(attempt);
    if attempt > 1 {
        let next_broker = (inner.broker_idx.get() + 1) % BROKERS.len();
        inner.broker_idx.set(next_broker);
    }
    let delay = std::cmp::min(20_000i32, 400 * (1 << attempt.min(5)));
    inner
        .status
        .set(format!("reconnecting in {:.1}s", (delay as f64) / 1000.0));
    let gen = inner.generation.get();
    schedule_after(delay, move || {
        inner.reconnect_pending.set(false);
        if inner.generation.get() == gen {
            connect(inner);
        }
    });
}

fn connect(inner: Rc<Inner>) {
    let Some(topic) = inner.topic() else {
        inner.status.set("no token".into());
        return;
    };

    let gen = inner.generation.get().wrapping_add(1);
    inner.generation.set(gen);
    inner.reconnect_pending.set(false);
    inner.requested_atts.borrow_mut().clear();

    if let Some(old) = inner.ws.borrow_mut().take() {
        old.set_onopen(None);
        old.set_onmessage(None);
        old.set_onclose(None);
        old.set_onerror(None);
        let _ = old.close();
    }
    *inner.closures.borrow_mut() = None;

    let broker = BROKERS[inner.broker_idx.get() % BROKERS.len()];
    let ws = match WebSocket::new_with_str(broker, "mqtt") {
        Ok(ws) => ws,
        Err(_) => {
            log_err(&format!("cannot open socket to {broker}"));
            inner.status.set("socket blocked".into());
            schedule_reconnect(inner);
            return;
        }
    };
    ws.set_binary_type(BinaryType::Arraybuffer);

    let client_id = format!("rt-{}-{}", inner.sender, gen & 0xffff);

    let inner_open = inner.clone();
    let onopen = Closure::<dyn FnMut()>::new(move || {
        if inner_open.generation.get() != gen {
            return;
        }
        let _ = send_raw(&inner_open, &mqtt_connect(&client_id));
    });

    let inner_msg = inner.clone();
    let topic_sub = topic.clone();
    let onmessage = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |ev: web_sys::MessageEvent| {
        if inner_msg.generation.get() != gen {
            return;
        }
        let Ok(buf) = ev.data().dyn_into::<js_sys::ArrayBuffer>() else {
            return;
        };
        let bytes = js_sys::Uint8Array::new(&buf).to_vec();

        // A WebSocket frame may carry several MQTT packets; walk them all.
        let mut pos = 0usize;
        while pos < bytes.len() {
            let mut len_pos = pos + 1;
            let Some(remaining) = read_len(&bytes, &mut len_pos) else {
                break;
            };
            let end = len_pos + remaining;
            if end > bytes.len() {
                break;
            }
            handle_packet(&inner_msg, &bytes[pos..end], &topic_sub, gen);
            pos = end;
        }
    });

    let inner_close = inner.clone();
    let onclose = Closure::<dyn FnMut()>::new(move || {
        if inner_close.generation.get() != gen {
            return;
        }
        inner_close.status.set("disconnected".into());
        schedule_reconnect(inner_close.clone());
    });

    let inner_err = inner.clone();
    let onerror = Closure::<dyn FnMut()>::new(move || {
        if inner_err.generation.get() != gen {
            return;
        }
        inner_err.status.set("relay error".into());
        log_err("websocket error — reconnect scheduled");
    });

    ws.set_onopen(Some(onopen.as_ref().unchecked_ref()));
    ws.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));
    ws.set_onclose(Some(onclose.as_ref().unchecked_ref()));
    ws.set_onerror(Some(onerror.as_ref().unchecked_ref()));

    *inner.closures.borrow_mut() = Some(SocketClosures {
        _onopen: onopen,
        _onmessage: onmessage,
        _onclose: onclose,
        _onerror: onerror,
    });
    *inner.ws.borrow_mut() = Some(ws);
    inner.status.set("connecting...".into());
}

fn ensure_connected(inner: &Rc<Inner>) {
    let active = inner
        .ws
        .borrow()
        .as_ref()
        .map(|w| {
            let s = w.ready_state();
            s == WebSocket::OPEN || s == WebSocket::CONNECTING
        })
        .unwrap_or(false);
    if active {
        flush_pending_attachments(inner);
        request_missing_attachments(inner);
        let _ = send_encrypted(inner, &SyncPayload::SyncReq);
    } else {
        inner.retry.set(0);
        connect(inner.clone());
    }
}

/// 15s keepalive ping prevents public MQTT brokers from dropping idle WSS tabs.
fn start_ping(inner: Rc<Inner>) {
    let inner_ping = inner.clone();
    let closure = Closure::<dyn FnMut()>::new(move || {
        if !send_raw(&inner_ping, &mqtt_ping()) {
            ensure_connected(&inner_ping);
        } else {
            // Presence: tell the room we are still here, and age out anyone
            // who has gone quiet.
            let _ = send_encrypted(&inner_ping, &SyncPayload::Ping);
            refresh_device_counts(&inner_ping);
        }
    });
    if let Some(win) = web_sys::window() {
        let _ = win.set_interval_with_callback_and_timeout_and_arguments_0(
            closure.as_ref().unchecked_ref(),
            15_000,
        );
    }
    *inner._ping_cb.borrow_mut() = Some(closure);
}


// --------------------------------------------------------- attachment blobs

/// Content address: 16 hex chars of SHA-256 of the bytes, so identical files
/// dedupe and the id binds the ciphertext to the content.
pub fn att_id(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    hex_encode(&digest[..8])
}

fn att_topic(room_hex: &str, id: &str) -> String {
    format!("{TOPIC_PREFIX}{room_hex}/att/{id}")
}

fn att_id_from_topic(topic: &str, room_topic: &str) -> Option<String> {
    let id = topic.strip_prefix(room_topic)?.strip_prefix("/att/")?;
    if id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(id.to_string())
    } else {
        None
    }
}

/// Attachments live in their own localStorage entry, encrypted with the same
/// storage key as the list, so a checkbox tap never re-serialises them.
pub fn save_att_blob(token_hex: &str, id: &str, bytes: &[u8]) -> bool {
    let Some(keys) = derive(token_hex) else {
        return false;
    };
    let iv = random_bytes(12);
    let aad = format!("rust-todo.att.v2|{id}");
    let Ok(cipher) = Aes256Gcm::new_from_slice(&keys.storage_key) else {
        return false;
    };
    let Ok(ct) = cipher.encrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: bytes,
            aad: aad.as_bytes(),
        },
    ) else {
        return false;
    };
    let mut blob = iv;
    blob.extend_from_slice(&ct);
    ls_set(&format!("{ATT_PREFIX}{id}"), &hex_encode(&blob))
}

pub fn load_att_blob(token_hex: &str, id: &str) -> Option<Vec<u8>> {
    let keys = derive(token_hex)?;
    let raw = ls_get(&format!("rust-todo.v2.att.{id}"))?;
    let blob = hex_decode(&raw)?;
    if blob.len() < 13 {
        return None;
    }
    let (iv, ct) = blob.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(&keys.storage_key).ok()?;
    let aad = format!("rust-todo.att.v2|{id}");
    cipher
        .decrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .ok()
}

fn mqtt_publish_retained(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    push_str(&mut body, topic);
    body.extend_from_slice(payload);
    // 0x31: PUBLISH with the retain flag, so the broker holds the blob for a
    // device that was asleep when it was uploaded.
    let mut pkt = vec![0x31];
    pkt.extend_from_slice(&encode_len(body.len()));
    pkt.extend_from_slice(&body);
    pkt
}

fn subscribe_topic(inner: &Rc<Inner>, topic: &str, packet_id: u16) {
    let _ = send_raw(inner, &mqtt_subscribe(topic, packet_id));
}

fn publish_attachment(inner: &Rc<Inner>, id: &str, bytes: &[u8]) -> bool {
    let Some(keys) = inner.keys() else {
        return false;
    };
    let topic = att_topic(&keys.room_hex, id);
    let iv = random_bytes(12);
    let aad = format!("{}|att|{}", keys.room_hex, id);
    let Ok(cipher) = Aes256Gcm::new_from_slice(&keys.net_key) else {
        return false;
    };
    let Ok(ct) = cipher.encrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: bytes,
            aad: aad.as_bytes(),
        },
    ) else {
        return false;
    };
    let mut blob = iv;
    blob.extend_from_slice(&ct);
    send_raw(inner, &mqtt_publish_retained(&topic, &blob))
}

fn handle_attachment(inner: &Rc<Inner>, id: &str, payload: &[u8]) {
    let Some(keys) = inner.keys() else {
        return;
    };
    if payload.len() < 13 {
        return;
    }
    let (iv, ct) = payload.split_at(12);
    let aad = format!("{}|att|{}", keys.room_hex, id);
    let Ok(cipher) = Aes256Gcm::new_from_slice(&keys.net_key) else {
        return;
    };
    let Ok(plain) = cipher.decrypt(
        Nonce::from_slice(iv),
        Payload {
            msg: ct,
            aad: aad.as_bytes(),
        },
    ) else {
        log_err(&format!("attachment {id} failed to decrypt"));
        return;
    };
    if inner.store_att_blob(id, &plain) {
        inner.requested_atts.borrow_mut().remove(id);
        log_info(&format!("attachment {id} stored ({} bytes)", plain.len()));
    }
}

/// Retry any attachment blobs that were attached while offline.
fn flush_pending_attachments(inner: &Rc<Inner>) {
    let ids: Vec<String> = inner.pending_atts.borrow().iter().cloned().collect();
    if ids.is_empty() {
        return;
    }
    let token = inner.token_hex.get_untracked();
    let mut done = Vec::new();
    let mut sent_count = 0usize;
    for id in ids {
        match load_att_blob(&token, &id) {
            Some(bytes) => {
                if publish_attachment(inner, &id, &bytes) {
                    done.push(id);
                    sent_count += 1;
                }
            }
            None => {
                done.push(id);
            }
        }
    }
    if !done.is_empty() {
        {
            let mut pending = inner.pending_atts.borrow_mut();
            for id in &done {
                pending.remove(id);
            }
        }
        inner.persist_pending_atts();
        if sent_count > 0 {
            log_info(&format!("flushed {sent_count} pending attachment(s)"));
        }
    }
}

/// Re-encrypt locally cached attachment blobs when switching tokens (pair/unpair).
fn reencrypt_local_attachments(old_token: &str, new_token: &str, todos: &[Todo]) -> Vec<String> {
    let mut moved = Vec::new();
    let mut seen = HashSet::new();
    for t in todos {
        for a in &t.attachments {
            if a.id.is_empty() || !seen.insert(a.id.clone()) {
                continue;
            }
            if let Some(bytes) = load_att_blob(old_token, &a.id) {
                if save_att_blob(new_token, &a.id, &bytes) {
                    moved.push(a.id.clone());
                }
            }
        }
    }
    moved
}

/// Ask the broker for any attachment the incoming state references but this
/// device does not hold yet, without re-subscribing to already requested ids.
fn request_missing_attachments(inner: &Rc<Inner>) {
    let Some(keys) = inner.keys() else {
        return;
    };
    let token = inner.token_hex.get_untracked();
    let mut wanted: Vec<String> = Vec::new();
    {
        let requested = inner.requested_atts.borrow();
        for t in inner.todos.get_untracked() {
            for a in &t.attachments {
                if !a.id.is_empty()
                    && !requested.contains(&a.id)
                    && !wanted.contains(&a.id)
                    && load_att_blob(&token, &a.id).is_none()
                {
                    wanted.push(a.id.clone());
                }
            }
        }
    }
    for id in wanted {
        let pkt_id = inner.sub_pkt_id.get().wrapping_add(1).max(10);
        inner.sub_pkt_id.set(pkt_id);
        inner.requested_atts.borrow_mut().insert(id.clone());
        subscribe_topic(inner, &att_topic(&keys.room_hex, &id), pkt_id);
    }
}

/// Record a heartbeat and refresh the device counters.
fn mark_peer(inner: &Rc<Inner>, sender: &str) {
    let now = now_ms();
    {
        let mut peers = inner.peers.borrow_mut();
        peers.insert(sender.to_string(), now);
        peers.retain(|_, t| now - *t < PEER_WINDOW_MS);
    }
    {
        let mut known = inner.known_peers.borrow_mut();
        if !known.iter().any(|k| k == sender) {
            known.push(sender.to_string());
            if let Ok(json) = serde_json::to_string(&*known) {
                ls_set(K_KNOWN_PEERS, &json);
            }
        }
    }
    refresh_device_counts(inner);
}

fn refresh_device_counts(inner: &Rc<Inner>) {
    let now = now_ms();
    let active = inner
        .peers
        .borrow()
        .values()
        .filter(|t| now - **t < PEER_WINDOW_MS)
        .count();
    // +1: this device is always active on its own screen
    inner.active_devices.set(active + 1);
    inner.known_devices.set(inner.known_peers.borrow().len() + 1);
}

/// One MQTT packet. Coalesced frames arrive here repeatedly.
fn handle_packet(inner: &Rc<Inner>, packet: &[u8], topic_sub: &str, gen: u64) {
    let Some(&first) = packet.first() else {
        return;
    };
    match first & 0xf0 {
        0x20 => {
            if packet.get(3).copied() == Some(0x00) {
                log_info("broker accepted CONNECT — subscribing");
                let _ = send_raw(inner, &mqtt_subscribe(topic_sub, 1));
            } else {
                log_err("broker refused the MQTT CONNECT");
                inner.status.set("broker refused connection".into());
                schedule_reconnect(inner.clone());
            }
        }
        0x90 => {
            inner.retry.set(0);
            if inner.peer_seen.get_untracked() {
                inner.status.set("synced with peer (E2EE)".into());
            } else {
                inner.status.set("connected — waiting for peer".into());
            }
            flush_pending_attachments(inner);
            request_missing_attachments(inner);
            schedule_sync_handshake(inner.clone(), gen);
        }
        0x30 => {
            if let Some((msg_topic, payload)) = parse_publish(packet) {
                if msg_topic == topic_sub {
                    handle_publish(inner, &payload);
                    request_missing_attachments(inner);
                } else if let Some(id) = att_id_from_topic(&msg_topic, topic_sub) {
                    handle_attachment(inner, &id, &payload);
                }
            }
        }
        _ => {}
    }
}

pub struct SyncHandle {
    pub token_hex: RwSignal<String>,
    pub status: RwSignal<String>,
    pub pair_feedback: RwSignal<String>,
    pub storage_error: RwSignal<Option<String>>,
    pub epoch: RwSignal<u64>,
    pub broadcast_upsert: SendWrapper<Rc<dyn Fn(Vec<Todo>)>>,
    pub pair_with_token: SendWrapper<Rc<dyn Fn(String) -> bool>>,
    pub unpair_and_reset: SendWrapper<Rc<dyn Fn()>>,
    /// Devices heard from within the presence window, including this one.
    pub active_devices: RwSignal<usize>,
    /// Every device this one has ever seen, including this one.
    pub known_devices: RwSignal<usize>,
    /// (content id, raw bytes) -> store locally and publish (or queue if offline); false if quota full
    pub upload_attachment: SendWrapper<Rc<dyn Fn(String, Vec<u8>) -> bool>>,
}

pub fn use_hardened_sync(todos: RwSignal<Vec<Todo>>) -> SyncHandle {
    let stored_token = ls_get(K_TOKEN).filter(|t| token_is_valid(t));
    let url_pair_token = consume_url_pair_token();

    // Load any existing local encrypted todos under the prior stored token first
    // so pairing via #pair=<token> preserves and merges local offline tasks.
    let mut initial_todos = stored_token
        .as_deref()
        .map(load_encrypted_todos)
        .unwrap_or_default();
    if initial_todos.is_empty() {
        let legacy = todo::load_legacy();
        if !legacy.is_empty() {
            todo::clear_legacy();
            initial_todos = legacy;
        }
    }

    let paired_on_boot = url_pair_token.is_some();
    let token = url_pair_token
        .or(stored_token.clone())
        .unwrap_or_else(|| {
            let fresh = new_token_hex();
            ls_set(K_TOKEN, &fresh);
            fresh
        });

    if paired_on_boot {
        ls_set(K_TOKEN, &token);
        ls_del(K_SEEN);
    }
    if paired_on_boot {
        if let Some(ref old_tok) = stored_token {
            if old_tok != &token {
                let _ = reencrypt_local_attachments(old_tok, &token, &initial_todos);
            }
        }
    }
    gc_orphaned_attachments(&initial_todos);
    if !initial_todos.is_empty() {
        save_encrypted_todos(&token, &initial_todos);
        todos.set(initial_todos);
    }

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
    let known_peers: Vec<String> = ls_get(K_KNOWN_PEERS)
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();

    let last_seen: HashMap<String, u64> = if paired_on_boot {
        HashMap::new()
    } else {
        ls_get(K_SEEN)
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default()
    };

    let token_hex = RwSignal::new(token);
    let status = RwSignal::new(if paired_on_boot {
        "connecting to paired room...".to_string()
    } else {
        "connecting...".to_string()
    });
    let pair_feedback = RwSignal::new(if paired_on_boot {
        "Sync link detected — connecting to room...".to_string()
    } else {
        String::new()
    });
    let storage_error = RwSignal::new(None::<String>);
    let peer_seen = RwSignal::new(false);
    let epoch_sig = RwSignal::new(epoch);
    let boot_dirty = paired_on_boot && !todos.get_untracked().is_empty();
    let pending_atts: HashSet<String> = ls_get(K_PENDING_ATTS)
        .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default();

    let active_devices = RwSignal::new(1usize);
    let known_devices = RwSignal::new(1usize);

    let inner = Rc::new(Inner {
        todos,
        token_hex,
        status,
        pair_feedback,
        storage_error,
        peer_seen,
        epoch: epoch_sig,
        seq: Cell::new(seq),
        sender,
        ws: RefCell::new(None),
        closures: RefCell::new(None),
        last_seen: RefCell::new(last_seen),
        peers: RefCell::new(HashMap::new()),
        known_peers: RefCell::new(known_peers),
        active_devices,
        known_devices,
        pending_atts: RefCell::new(pending_atts),
        requested_atts: RefCell::new(HashSet::new()),
        sub_pkt_id: Cell::new(10),
        retry: Cell::new(0),
        broker_idx: Cell::new(0),
        generation: Cell::new(0),
        reconnect_pending: Cell::new(false),
        dirty: Cell::new(boot_dirty),
        _vis_cb: RefCell::new(None),
        _online_cb: RefCell::new(None),
        _ping_cb: RefCell::new(None),
    });

    // Connect on boot.
    {
        let inner_boot = inner.clone();
        schedule_after(0, move || connect(inner_boot));
    }
    start_ping(inner.clone());

    // Auto-reconnect across tab/PWA backgrounding and network changes.
    if let Some(win) = web_sys::window() {
        if let Some(doc) = win.document() {
            let doc_cb = doc.clone();
            let inner_vis = inner.clone();
            let vis_cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
                if !doc_cb.hidden() {
                    ensure_connected(&inner_vis);
                }
            });
            let _ = doc.add_event_listener_with_callback(
                "visibilitychange",
                vis_cb.as_ref().unchecked_ref(),
            );
            *inner._vis_cb.borrow_mut() = Some(vis_cb);
        }

        let inner_online = inner.clone();
        let online_cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            ensure_connected(&inner_online);
        });
        let _ = win.add_event_listener_with_callback("online", online_cb.as_ref().unchecked_ref());
        *inner._online_cb.borrow_mut() = Some(online_cb);
    }

    let broadcast = {
        let inner = inner.clone();
        Rc::new(move |_changed: Vec<Todo>| publish_state(&inner)) as Rc<dyn Fn(Vec<Todo>)>
    };

    let pair = {
        let inner = inner.clone();
        Rc::new(move |raw_input: String| -> bool {
            let token = normalize_token_input(&raw_input);
            if !token_is_valid(&token) {
                let len = token.len();
                let msg = if len == 0 {
                    "Paste a sync link or 64-character hex token first.".to_string()
                } else {
                    format!("Invalid token: expected 64 hex chars (got {len}).")
                };
                inner.pair_feedback.set(msg);
                return false;
            }
            if token == inner.token_hex.get_untracked() {
                inner
                    .pair_feedback
                    .set("Already using this token — requesting sync...".into());
                ensure_connected(&inner);
                return true;
            }
            let old_token = inner.token_hex.get_untracked();
            let current_todos = inner.todos.get_untracked();
            let moved_atts = reencrypt_local_attachments(&old_token, &token, &current_todos);
            if !moved_atts.is_empty() {
                inner.pending_atts.borrow_mut().extend(moved_atts);
                inner.persist_pending_atts();
            }
            ls_set(K_TOKEN, &token);
            inner.token_hex.set(token);
            inner.peer_seen.set(false);
            inner.dirty.set(!current_todos.is_empty());
            inner.last_seen.borrow_mut().clear();
            inner.persist_seen();
            inner.persist_todos(&current_todos);
            inner.retry.set(0);
            inner
                .pair_feedback
                .set("Token applied — connecting to room...".into());
            inner.status.set("connecting to paired room...".into());
            connect(inner.clone());
            true
        }) as Rc<dyn Fn(String) -> bool>
    };

    let unpair = {
        let inner = inner.clone();
        Rc::new(move || {
            let old_token = inner.token_hex.get_untracked();
            let current_todos = inner.todos.get_untracked();
            let fresh = new_token_hex();
            let _ = reencrypt_local_attachments(&old_token, &fresh, &current_todos);
            let next_epoch = inner.epoch.get_untracked() + 1;
            ls_set(K_TOKEN, &fresh);
            ls_set(K_EPOCH, &next_epoch.to_string());
            ls_del(K_SEEN);
            ls_set(K_SEQ, "0");
            inner.token_hex.set(fresh);
            inner.epoch.set(next_epoch);
            inner.seq.set(0);
            inner.peer_seen.set(false);
            inner.dirty.set(false);
            inner.last_seen.borrow_mut().clear();
            inner.retry.set(0);
            inner.persist_todos(&inner.todos.get_untracked());
            inner
                .pair_feedback
                .set("Rotated to a new private token & room.".into());
            inner.status.set("rotated — new private room".into());
            connect(inner.clone());
        }) as Rc<dyn Fn()>
    };

    let upload_attachment = {
        let inner = inner.clone();
        Rc::new(move |id: String, bytes: Vec<u8>| -> bool {
            if !inner.store_att_blob(&id, &bytes) {
                return false;
            }
            let kb = bytes.len() as f64 / 1024.0;
            if publish_attachment(&inner, &id, &bytes) {
                inner.pending_atts.borrow_mut().remove(&id);
                inner.persist_pending_atts();
                inner.status.set(format!("sent file ({kb:.0} KB)"));
            } else {
                inner.pending_atts.borrow_mut().insert(id);
                inner.persist_pending_atts();
                inner.status.set("file saved here — will send when online".into());
            }
            true
        }) as Rc<dyn Fn(String, Vec<u8>) -> bool>
    };

    SyncHandle {
        token_hex: inner.token_hex,
        status: inner.status,
        pair_feedback: inner.pair_feedback,
        storage_error: inner.storage_error,
        epoch: inner.epoch,
        broadcast_upsert: SendWrapper::new(broadcast),
        pair_with_token: SendWrapper::new(pair),
        unpair_and_reset: SendWrapper::new(unpair),
        active_devices: inner.active_devices,
        known_devices: inner.known_devices,
        upload_attachment: SendWrapper::new(upload_attachment),
    }
}
