use axum::{extract::Path, routing::get, Router};
use sqlx::PgPool;

async fn find_user(pool: PgPool, Path(name): Path<String>) -> String {
    // Raw query built with format!: SQL injection.
    let query = format!("SELECT email FROM users WHERE name = '{}'", name);
    let row: (String,) = sqlx::query_as(&query).fetch_one(&pool).await.unwrap();
    row.0
}

#[tokio::main]
async fn main() {
    let _app: Router = Router::new().route("/", get(|| async { "ok" }));
    let _ = find_user;
}
