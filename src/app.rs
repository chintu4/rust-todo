use leptos::prelude::*;

use crate::todo::{self, Filter, Todo};

#[component]
pub fn App() -> impl IntoView {
    let todos = RwSignal::new(todo::load());
    let filter = RwSignal::new(Filter::All);
    let draft = RwSignal::new(String::new());

    let add = move || {
        let text = draft.get().trim().to_string();
        if text.is_empty() {
            return;
        }
        todos.update(|list| {
            let id = todo::next_id(list);
            list.push(Todo::new(id, text));
            todo::save(list);
        });
        draft.set(String::new());
    };

    let visible = Memo::new(move |_| {
        let current = filter.get();
        todos
            .get()
            .into_iter()
            .filter(|t| current.matches(t))
            .collect::<Vec<Todo>>()
    });

    let remaining = Memo::new(move |_| todos.get().iter().filter(|t| !t.completed).count());

    view! {
        <main class="app">
            <h1>"Rust Todo"</h1>
            <p class="subtitle">"Leptos + WebAssembly. Saved in this browser."</p>

            <div class="new-todo">
                <input
                    type="text"
                    placeholder="What needs doing?"
                    prop:value=move || draft.get()
                    on:input=move |ev| draft.set(event_target_value(&ev))
                    on:keydown=move |ev| {
                        if ev.key() == "Enter" {
                            add();
                        }
                    }
                />
                <button class="add" on:click=move |_| add()>"Add"</button>
            </div>

            <div class="filters">
                {Filter::ALL
                    .into_iter()
                    .map(|f| {
                        view! {
                            <button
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
                    visible
                        .get()
                        .into_iter()
                        .map(|item| {
                            let id = item.id;
                            view! {
                                <li class:completed=item.completed>
                                    <label>
                                        <input
                                            type="checkbox"
                                            prop:checked=item.completed
                                            on:change=move |_| {
                                                todos
                                                    .update(|list| {
                                                        if let Some(t) = list.iter_mut().find(|t| t.id == id) {
                                                            t.completed = !t.completed;
                                                            todo::save(list);
                                                        }
                                                    });
                                            }
                                        />
                                        <span>{item.text}</span>
                                    </label>
                                    <button
                                        class="delete"
                                        title="Delete"
                                        on:click=move |_| {
                                            todos
                                                .update(|list| {
                                                    list.retain(|t| t.id != id);
                                                    todo::save(list);
                                                });
                                        }
                                    >
                                        "×"
                                    </button>
                                </li>
                            }
                        })
                        .collect_view()
                }}
            </ul>

            <footer>
                <span>{move || format!("{} left", remaining.get())}</span>
                <button
                    class="clear"
                    on:click=move |_| {
                        todos
                            .update(|list| {
                                list.retain(|t| !t.completed);
                                todo::save(list);
                            });
                    }
                >
                    "Clear completed"
                </button>
            </footer>
        </main>
    }
}
