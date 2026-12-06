// Planted for rust.unsafe-unexplained: no note above the block.
pub fn first(buf: &[u8]) -> u8 {
    unsafe { *buf.get_unchecked(0) }
}
