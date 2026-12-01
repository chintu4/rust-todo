use serde::{Deserialize, Serialize};
use web_sys::window;

const STORAGE_KEY: &str = "rust-todo.v1";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Todo {
    pub id: u32,
    pub text: String,
    pub completed: bool,
    /// Tombstone. Deleted items stay in the list so the deletion can be
    /// synced; the UI filters them out.
    #[serde(default)]
    pub deleted: bool,
    /// Millisecond timestamp of the last change, used for last-write-wins.
    #[serde(default)]
    pub updated_at: f64,
}

impl Todo {
    pub fn new(id: u32, text: impl Into<String>, updated_at: f64) -> Self {
        Self {
            id,
            text: text.into(),
            completed: false,
            deleted: false,
            updated_at,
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
            Filter::Active => "Active",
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

/// Next free id. Ids are only used as keys in the UI, so reusing the
/// highest id after a delete is fine.
pub fn next_id(todos: &[Todo]) -> u32 {
    todos.iter().map(|t| t.id).max().unwrap_or(0) + 1
}

fn storage() -> Option<web_sys::Storage> {
    window().and_then(|w| w.local_storage().ok().flatten())
}

pub fn load() -> Vec<Todo> {
    let Some(store) = storage() else {
        return Vec::new();
    };
    let Ok(Some(raw)) = store.get_item(STORAGE_KEY) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save(todos: &[Todo]) {
    let Some(store) = storage() else {
        return;
    };
    if let Ok(raw) = serde_json::to_string(todos) {
        let _ = store.set_item(STORAGE_KEY, &raw);
    }
}
