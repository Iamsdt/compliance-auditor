# rust_axum_app planted issues

- SQL injection: `sqlx::query_as(&format!(...))` with user input in `src/main.rs`.
- Detection: rust, axum, sqlx, postgresql, cargo.
