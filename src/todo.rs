use serde::{Deserialize, Serialize};
use wasm_bindgen::JsCast;
use web_sys::window;

const STORAGE_KEY: &str = "rust-todo.v1";

/// Attachments are capped so the encrypted state stays inside a public MQTT
/// broker's packet limit. Base64 inflates by 4/3, so 96 KB of file becomes
/// about 128 KB on the wire — enough for a receipt, a photo, a small PDF.
pub const MAX_ATTACH_BYTES: usize = 96 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    /// Content hash (16 hex). The bytes live in their own encrypted
    /// localStorage entry and travel on a separate MQTT topic, so editing a
    /// task never re-sends the file.
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u32,
    /// Legacy inline bytes from older builds; never written now.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Subtask {
    #[serde(default)]
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub done: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Todo {
    /// Collision-resistant 64-bit random ID (16 hex chars) so concurrent offline
    /// edits across devices never collide during LWW merge.
    pub id: String,
    pub text: String,
    pub completed: bool,
    /// Tombstone. Deleted items stay in the list so the deletion can be
    /// synced; the UI filters them out.
    #[serde(default)]
    pub deleted: bool,
    /// Millisecond timestamp of the last change, used for last-write-wins.
    #[serde(default)]
    pub updated_at: f64,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// Due date as YYYY-MM-DD, so it is timezone-free and sorts as text.
    #[serde(default)]
    pub due: Option<String>,
    #[serde(default)]
    pub subtasks: Vec<Subtask>,
}

impl Todo {
    pub fn new(id: impl Into<String>, text: impl Into<String>, updated_at: f64) -> Self {
        Self {
            id: id.into(),
            text: text.into(),
            completed: false,
            deleted: false,
            updated_at,
            attachments: Vec::new(),
            due: None,
            subtasks: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    All,
    Active,
    Completed,
}

impl Filter {
    pub const ALL: [Filter; 3] = [Filter::All, Filter::Active, Filter::Completed];

    pub fn label(self) -> &'static str {
        match self {
            Filter::All => "All",
            Filter::Active => "To do",
            Filter::Completed => "Done",
        }
    }

    pub fn matches(self, todo: &Todo) -> bool {
        if todo.deleted {
            return false;
        }
        match self {
            Filter::All => true,
            Filter::Active => !todo.completed,
            Filter::Completed => todo.completed,
        }
    }
}

/// Local calendar date as `YYYY-MM-DD`, matching `<input type="date">` values.
pub fn today_iso() -> String {
    let d = js_sys::Date::new_0();
    let y = d.get_full_year();
    let m = d.get_month() + 1;
    let day = d.get_date();
    format!("{y:04}-{m:02}-{day:02}")
}

/// Generates a collision-free 64-bit random hex ID using Web Crypto CSPRNG.
pub fn new_id() -> String {
    let mut buf = [0u8; 8];
    let mut ok = false;
    if let Some(win) = window() {
        if let Ok(crypto) = win.crypto() {
            ok = crypto.get_random_values_with_u8_array(&mut buf).is_ok();
        }
    }
    // Without CSPRNG every id would be "0000000000000000", and two tasks
    // created in the same session would merge into one on every sync. Fall
    // back to time mixed with Math.random rather than shipping duplicates.
    if !ok || buf.iter().all(|b| *b == 0) {
        let now = js_sys::Date::now() as u64;
        let rnd = (js_sys::Math::random() * 1e16) as u64;
        buf.copy_from_slice(&(now ^ rnd).to_be_bytes());
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ------------------------------------------------------------------- base64
// Hand-rolled to avoid a dependency for one function.

// Base64 lives in pure.rs so it can be unit tested without a browser.
pub use crate::pure::{b64_decode, b64_encode};

pub fn preview_attachment(b64: &str, mime: &str, name: &str) {
    let global = js_sys::global();
    let Ok(f) = js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("rustTodoPreview"))
    else {
        return;
    };
    let Ok(func) = f.dyn_into::<js_sys::Function>() else {
        return;
    };
    let _ = func.call3(
        &wasm_bindgen::JsValue::NULL,
        &wasm_bindgen::JsValue::from_str(b64),
        &wasm_bindgen::JsValue::from_str(mime),
        &wasm_bindgen::JsValue::from_str(name),
    );
}


// --------------------------------------------------------------- backups

/// Bump when the backup shape changes incompatibly.
pub const BACKUP_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupAttachment {
    pub id: String,
    /// base64 of the raw bytes
    pub data: String,
}

/// A complete, self-contained copy of everything: tasks plus every file they
/// reference. Without this, clearing site data loses the lot.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupFile {
    pub version: u32,
    pub exported_at: f64,
    pub todos: Vec<Todo>,
    #[serde(default)]
    pub attachments: Vec<BackupAttachment>,
}

/// Hand a text file to the browser to save. pwa.js owns the Blob plumbing.
pub fn download_text(name: &str, text: &str) {
    let global = js_sys::global();
    let Ok(f) = js_sys::Reflect::get(&global, &wasm_bindgen::JsValue::from_str("rustTodoDownload"))
    else {
        return;
    };
    let Ok(func) = f.dyn_into::<js_sys::Function>() else {
        return;
    };
    let _ = func.call2(
        &wasm_bindgen::JsValue::NULL,
        &wasm_bindgen::JsValue::from_str(name),
        &wasm_bindgen::JsValue::from_str(text),
    );
}

fn storage() -> Option<web_sys::Storage> {
    window().and_then(|w| w.local_storage().ok().flatten())
}

/// Legacy plaintext loader (used only for one-time migration to encrypted storage).
pub fn load_legacy() -> Vec<Todo> {
    let Some(store) = storage() else {
        return Vec::new();
    };
    let Ok(Some(raw)) = store.get_item(STORAGE_KEY) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn clear_legacy() {
    if let Some(store) = storage() {
        let _ = store.remove_item(STORAGE_KEY);
    }
}
