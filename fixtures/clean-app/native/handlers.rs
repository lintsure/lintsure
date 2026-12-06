// Near misses: the same work written the careful way.
use axum::extract::Path;

/// Reads the first byte.
///
/// # Safety
/// `p` must point to at least one readable byte.
pub unsafe fn first_byte(p: *const u8) -> u8 { *p }

fn bits(x: u32) -> f32 { f32::from_bits(x) }

async fn download(Path(name): Path<String>) -> Result<Vec<u8>, Error> {
    let base = std::path::Path::new("/srv/files");
    let full = base.join(&name).canonicalize()?;
    if !full.starts_with(base) { return Err(Error::Forbidden); }
    let data = std::fs::read(full)?;
    {
        let mut guard = STATE.lock().unwrap();
        guard.count += 1;
    }
    record(&data).await;
    Ok(data)
}

fn lock_down(f: &std::fs::File) -> std::io::Result<()> {
    f.set_permissions(std::fs::Permissions::from_mode(0o640))
}
