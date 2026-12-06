// Near misses: each line looks like a finding and is not one.
use std::process::Command;

pub fn first(buf: &[u8]) -> Option<u8> {
    if buf.is_empty() { return None; }
    // SAFETY: buf is not empty, checked on the line above.
    Some(unsafe { *buf.get_unchecked(0) })
}

pub async fn user(pool: &sqlx::PgPool, id: i64) -> sqlx::Result<()> {
    sqlx::query("SELECT * FROM users WHERE id = $1").bind(id).fetch_all(pool).await?;
    let table = "users";
    let _ = format!("SELECT * FROM {table} WHERE id = $1");
    Ok(())
}

pub fn tools(name: &str) {
    // No shell: the value is one argument, whatever it holds.
    let _ = Command::new("git").arg(format!("--author={}", name)).output();
    let _ = Command::new("sh").arg("-c").arg("echo ready").output();
    let _ = format!("No active or archived session found matching '{name}'.");
    let _ = reqwest::Client::builder().danger_accept_invalid_certs(false);
    let _ = tower_http::cors::CorsLayer::permissive();
    let etag = md5::compute(name.as_bytes());
    println!("etag {:x} token set: {}", etag, name.is_empty());
}
