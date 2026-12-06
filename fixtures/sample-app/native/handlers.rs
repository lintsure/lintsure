// Planted: memory calls, an unsafe function with no safety section, and a handler that can crash or hang.
use axum::extract::Path;

pub unsafe fn first_byte(p: *const u8) -> u8 { *p }

fn bits(x: u32) -> f32 {
    // SAFETY: both are four bytes.
    unsafe { std::mem::transmute(x) }
}

async fn download(Path(name): Path<String>) -> Vec<u8> {
    let full = std::path::Path::new("/srv/files").join(name);
    let data = std::fs::read(full).unwrap();
    let guard = STATE.lock().unwrap();
    record(&data).await;
    todo!()
}

fn open_up(f: &std::fs::File) {
    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o777));
}
