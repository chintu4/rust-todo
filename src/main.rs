mod app;
mod pure;
mod sync;
mod todo;

use app::App;

fn main() {
    console_error_panic_hook::set_once();
    web_sys::console::log_1(&"[rust-todo] booting".into());
    leptos::mount::mount_to_body(App);
    web_sys::console::log_1(&"[rust-todo] mounted".into());
}
